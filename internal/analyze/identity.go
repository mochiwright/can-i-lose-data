package analyze

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/mochiwright/can-i-lose-data/internal/inventory"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// Identity is a subject the analysed credential can act as, and how.
type Identity struct {
	Subject rbac.Subject
	// Path is the chain of hops from the analysed credential, one step per
	// line. It is empty for the analysed credential itself.
	Path []string
}

// Limits that keep the closure bounded on very large clusters. They are
// variables so that tests can lower them.
var (
	maxIdentities = 5000
	maxPasses     = 10
)

// closure finds every identity reachable from a root subject through
// RBAC hops, and the RBAC objects as they would be after any bind or
// escalate hop. The returned evaluator reflects those changes.
type closure struct {
	inv  *inventory.Inventory
	ids  []Identity
	seen map[string]bool

	roles []rbacv1.Role
	crs   []rbacv1.ClusterRole
	rbs   []rbacv1.RoleBinding
	crbs  []rbacv1.ClusterRoleBinding
	added map[string]bool // synthetic bindings already applied

	ev *rbac.Evaluator
	// rootBindings are the root subject's own bindings as they exist.
	rootBindings []rbac.Grant

	// Derived from the inventory once.
	nsList       []string
	saByNS       map[string]map[string]bool // ServiceAccounts known to exist
	referencedSA map[string]map[string]bool // ServiceAccounts named in bindings
	saObjects    map[string]corev1.ServiceAccount
	workloadsBy  map[string][]inventory.Workload

	// execVerbs are the verbs on pods/exec and pods/attach that allow running
	// commands: "create", and also "get" before Kubernetes 1.35.
	execVerbs []string

	// allPowerful is set once some identity can do everything; nothing
	// more can be gained after that.
	allPowerful bool
	truncated   bool
}

func buildClosure(inv *inventory.Inventory, root rbac.Subject, execVerbs []string) (*closure, error) {
	c := &closure{
		inv:          inv,
		execVerbs:    execVerbs,
		seen:         map[string]bool{},
		roles:        cloneRoles(inv.Roles),
		crs:          cloneClusterRoles(inv.ClusterRoles),
		rbs:          slices.Clone(inv.RoleBindings),
		crbs:         slices.Clone(inv.ClusterRoleBindings),
		added:        map[string]bool{},
		saByNS:       map[string]map[string]bool{},
		referencedSA: map[string]map[string]bool{},
		saObjects:    map[string]corev1.ServiceAccount{},
		workloadsBy:  map[string][]inventory.Workload{},
	}
	c.index()
	// Each round rebuilds the evaluator, so that bindings and roles changed
	// by bind and escalate hops in the last round take effect.
	for round := 0; ; round++ {
		if err := c.rebuild(); err != nil {
			return nil, err
		}
		if round == 0 {
			c.add(Identity{Subject: root})
			// Read before bind and escalate hops change the RBAC objects.
			c.rootBindings = c.ev.Bindings(root)
		}
		if c.allPowerful {
			return c, nil
		}
		if round == maxPasses {
			c.truncated = true
			return c, nil
		}
		changed := false
		for i := 0; i < len(c.ids) && !c.allPowerful; i++ {
			if c.hops(c.ids[i]) {
				changed = true
			}
		}
		if !changed {
			return c, nil
		}
	}
}

func (c *closure) rebuild() error {
	ev, err := rbac.NewEvaluator(c.roles, c.crs, c.rbs, c.crbs)
	if err != nil {
		return err
	}
	c.ev = ev
	// A bind or escalate change may have made an earlier identity
	// all-powerful.
	for _, id := range c.ids {
		if c.canDoEverything(id.Subject) {
			c.allPowerful = true
		}
	}
	return nil
}

func (c *closure) index() {
	set := map[string]bool{}
	mark := func(m map[string]map[string]bool, ns, name string) {
		if m[ns] == nil {
			m[ns] = map[string]bool{}
		}
		m[ns][name] = true
	}
	for _, n := range c.inv.Namespaces {
		set[n.Name] = true
	}
	for _, sa := range c.inv.ServiceAccounts {
		set[sa.Namespace] = true
		mark(c.saByNS, sa.Namespace, sa.Name)
		c.saObjects[sa.Namespace+"/"+sa.Name] = sa
	}
	for _, p := range c.inv.PVCs {
		set[p.Namespace] = true
	}
	for _, p := range c.inv.Pods {
		set[p.Namespace] = true
	}
	for _, r := range c.roles {
		set[r.Namespace] = true
	}
	for _, rb := range c.rbs {
		set[rb.Namespace] = true
	}
	for _, w := range c.inv.Workloads {
		c.workloadsBy[w.Namespace] = append(c.workloadsBy[w.Namespace], w)
	}
	for _, subjects := range c.allSubjects() {
		for _, s := range subjects {
			if s.Kind == rbacv1.ServiceAccountKind && s.Namespace != "" {
				set[s.Namespace] = true
				mark(c.referencedSA, s.Namespace, s.Name)
			}
		}
	}
	for ns := range set {
		mark(c.saByNS, ns, "default") // every namespace has one
	}
	c.nsList = sortedKeys(set)
}

func (c *closure) add(id Identity) bool {
	key := id.Subject.User + "|" + strings.Join(id.Subject.Groups, ",")
	if c.seen[key] {
		return false
	}
	if len(c.ids) >= maxIdentities {
		c.truncated = true
		return false
	}
	c.seen[key] = true
	c.ids = append(c.ids, id)
	if c.canDoEverything(id.Subject) {
		c.allPowerful = true
	}
	return true
}

// canDoEverything is true for superusers and for subjects with a
// cluster-wide "*" rule: a made-up verb on a made-up resource is only
// allowed by wildcards.
func (c *closure) canDoEverything(s rbac.Subject) bool {
	probe := rbac.Request{Verb: "can-i-lose-data-probe", Group: "probe.can-i-lose-data", Resource: "probes"}
	return c.ev.Allowed(s, probe) != nil
}

// first returns the first identity, in discovery order, that may perform the
// request with one of the verbs.
func (c *closure) first(req rbac.Request, verbs ...string) (Identity, string, []rbac.Grant) {
	for _, id := range c.ids {
		if verb, g := c.ev.AllowedAny(id.Subject, req, verbs...); g != nil {
			return id, verb, g
		}
	}
	return Identity{}, "", nil
}

func (c *closure) allowed(id Identity, req rbac.Request, verbs ...string) (string, []rbac.Grant) {
	return c.ev.AllowedAny(id.Subject, req, verbs...)
}

// next extends id's path with one hop.
func next(id Identity, step string, to rbac.Subject) Identity {
	path := append(slices.Clone(id.Path), step)
	return Identity{Subject: to, Path: path}
}

// hops adds every identity and RBAC change reachable from id in one step.
// It reports whether anything new was found. Hops that can reach any
// identity (impersonation, bind, escalate) run before the per-namespace
// fan-out, so a size cap drops the least valuable results first.
//
// A superuser never gets here: it can do everything, so the search stops
// as soon as one is found.
func (c *closure) hops(id Identity) bool {
	changed := c.impersonateHops(id)
	changed = c.csrHops(id) || changed
	changed = c.bindHops(id, "") || changed
	changed = c.escalateHops(id) || changed
	who := id.Subject.String()

	for _, ns := range c.nsList {
		changed = c.bindHops(id, ns) || changed
		_, canCreateSA := c.allowed(id, rbac.Request{Resource: "serviceaccounts", Namespace: ns}, "create")
		howPod := c.podCreation(id, ns)
		_, canMakeSecret := c.allowed(id, rbac.Request{Resource: "secrets", Namespace: ns}, "create")
		readVerb, readSecret := c.allowed(id, rbac.Request{Resource: "secrets", Namespace: ns}, "list", "watch")

		for _, sa := range c.candidateSAs(ns) {
			to := rbac.ForServiceAccount(ns, sa)
			// Impersonation does not check that the ServiceAccount exists.
			if _, g := c.allowed(id, rbac.Request{Resource: "serviceaccounts", Namespace: ns, Name: sa}, "impersonate"); g != nil {
				step := fmt.Sprintf("%s can impersonate serviceaccount %s/%s (%s)", who, ns, sa, g[0])
				changed = c.add(next(id, step, to)) || changed
			}
			// Pods and token requests need the ServiceAccount to exist; the
			// credential may be able to create it first.
			prefix := ""
			if !c.saExists(ns, sa) {
				if canCreateSA == nil {
					continue
				}
				prefix = fmt.Sprintf("%s can create serviceaccount %s/%s (%s); then ", who, ns, sa, canCreateSA[0])
			}
			if howPod != "" {
				step := fmt.Sprintf("%s%s %s, and such a pod can run as serviceaccount %s/%s", prefix, who, howPod, ns, sa)
				changed = c.add(next(id, step, to)) || changed
			}
			if verb, g := c.allowed(id, rbac.Request{Resource: "serviceaccounts", Subresource: "token", Namespace: ns, Name: sa}, "create"); g != nil {
				step := fmt.Sprintf("%s%s can %s serviceaccounts/token for %s/%s (%s) and get its token", prefix, who, verb, ns, sa, g[0])
				changed = c.add(next(id, step, to)) || changed
			}
			// The token controller fills in token Secrets created by hand.
			if canMakeSecret != nil && readSecret != nil {
				step := fmt.Sprintf("%s%s can create a kubernetes.io/service-account-token Secret for %s/%s (%s) and %s it back (%s)",
					prefix, who, ns, sa, canMakeSecret[0], readVerb, readSecret[0])
				changed = c.add(next(id, step, to)) || changed
			}
		}
	}

	// Code run inside an existing pod has that pod's token.
	mutation := c.podMutation(id)
	host, _ := c.hostAccess(id)
	for _, pod := range c.inv.Pods {
		if !c.mountsToken(pod) {
			continue
		}
		sa := podSA(pod)
		how := c.podCodeExecution(id, pod)
		if how == "" && pod.Spec.NodeName != "" {
			if verb, g := c.allowed(id, rbac.Request{Resource: "nodes", Subresource: "proxy", Name: pod.Spec.NodeName}, "get", "create"); g != nil {
				how = fmt.Sprintf("can %s nodes/proxy on node %s (%s) and run commands in pod %s/%s through the kubelet", verb, pod.Spec.NodeName, g[0], pod.Namespace, pod.Name)
			}
		}
		step := ""
		switch {
		case how != "":
			step = fmt.Sprintf("%s %s, which runs as serviceaccount %s/%s and has its token", who, how, pod.Namespace, sa)
		case host != "" && pod.Spec.NodeName != "":
			// A pod's token is a file on its node, readable from the host.
			step = fmt.Sprintf("%s; on node %s it can read the token of pod %s/%s, which runs as serviceaccount %s/%s", host, pod.Spec.NodeName, pod.Namespace, pod.Name, pod.Namespace, sa)
		case mutation != "":
			step = fmt.Sprintf("%s, including the next pod like %s/%s, which runs as serviceaccount %s/%s", mutation, pod.Namespace, pod.Name, pod.Namespace, sa)
		}
		if step != "" {
			changed = c.add(next(id, step, rbac.ForServiceAccount(pod.Namespace, sa))) || changed
		}
	}

	// Legacy token Secrets hold a long-lived token for their ServiceAccount.
	for _, s := range c.inv.TokenSecrets {
		if s.ServiceAccount == "" {
			continue
		}
		verb, g := c.allowed(id, rbac.Request{Resource: "secrets", Namespace: s.Namespace, Name: s.Name}, "get", "list", "watch")
		if g == nil {
			continue
		}
		step := fmt.Sprintf("%s can %s secrets in %s (%s) and read Secret %s, a token for serviceaccount %s/%s",
			who, verb, s.Namespace, g[0], s.Name, s.Namespace, s.ServiceAccount)
		changed = c.add(next(id, step, rbac.ForServiceAccount(s.Namespace, s.ServiceAccount))) || changed
	}
	return changed
}

// podCreation describes how id can get a pod with a chosen ServiceAccount
// into ns, or returns "".
func (c *closure) podCreation(id Identity, ns string) string {
	if _, g := c.allowed(id, rbac.Request{Resource: "pods", Namespace: ns}, "create"); g != nil {
		return fmt.Sprintf("can create pods in %s (%s)", ns, g[0])
	}
	for _, pc := range podControllers {
		if _, g := c.allowed(id, rbac.Request{Group: pc.group, Resource: pc.resource, Namespace: ns}, "create"); g != nil {
			return fmt.Sprintf("can create %s in %s (%s)", pc.resource, ns, g[0])
		}
	}
	for _, w := range c.workloadsBy[ns] {
		if !templateMutable(w) {
			continue
		}
		if verb, g := c.allowed(id, rbac.Request{Group: w.Group, Resource: w.Resource, Namespace: ns, Name: w.Name}, modifyVerbs...); g != nil {
			return fmt.Sprintf("can %s %s/%s in %s (%s) and change its pod template", verb, w.Resource, w.Name, ns, g[0])
		}
	}
	return ""
}

// podCodeExecution describes how id can run its own code in an existing pod,
// or returns "".
func (c *closure) podCodeExecution(id Identity, pod corev1.Pod) string {
	req := rbac.Request{Resource: "pods", Namespace: pod.Namespace, Name: pod.Name}
	for _, sub := range []string{"exec", "attach"} {
		req.Subresource = sub
		if verb, g := c.allowed(id, req, c.execVerbs...); g != nil {
			return fmt.Sprintf("can %s pods/%s on pod %s/%s (%s)", verb, sub, pod.Namespace, pod.Name, g[0])
		}
	}
	req.Subresource = "ephemeralcontainers"
	if verb, g := c.allowed(id, req, modifyVerbs...); g != nil {
		return fmt.Sprintf("can %s pods/ephemeralcontainers on pod %s/%s (%s) and add a debug container that mounts its token", verb, pod.Namespace, pod.Name, g[0])
	}
	req.Subresource = ""
	if verb, g := c.allowed(id, req, modifyVerbs...); g != nil {
		return fmt.Sprintf("can %s pod %s/%s (%s) and replace a container image", verb, pod.Namespace, pod.Name, g[0])
	}
	return ""
}

// mountsToken reports whether a pod has its ServiceAccount token. Live pods
// show it as a projected serviceAccountToken volume added at admission.
// Manifests are not admitted yet, so the automount settings decide.
func (c *closure) mountsToken(pod corev1.Pod) bool {
	for _, v := range pod.Spec.Volumes {
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if src.ServiceAccountToken != nil {
				return true
			}
		}
	}
	if c.inv.Live {
		return false
	}
	if p := pod.Spec.AutomountServiceAccountToken; p != nil {
		return *p
	}
	if sa, ok := c.saObjects[pod.Namespace+"/"+podSA(pod)]; ok && sa.AutomountServiceAccountToken != nil {
		return *sa.AutomountServiceAccountToken
	}
	return true
}

func podSA(pod corev1.Pod) string {
	if pod.Spec.ServiceAccountName != "" {
		return pod.Spec.ServiceAccountName
	}
	return "default"
}

// templateMutable reports whether changing the workload can change the pods
// it runs. A Job's pod template is immutable.
func templateMutable(w inventory.Workload) bool {
	return w.Group != "batch" || w.Resource != "jobs"
}

// candidateSAs lists ServiceAccounts in ns that hops may target: those that
// exist, and those that bindings name (which may not exist yet).
func (c *closure) candidateSAs(ns string) []string {
	set := map[string]bool{}
	for name := range c.saByNS[ns] {
		set[name] = true
	}
	for name := range c.referencedSA[ns] {
		set[name] = true
	}
	return sortedKeys(set)
}

// saExists reports whether a ServiceAccount exists. A live inventory lists
// them all; manifests often do not, so there a ServiceAccount that a binding
// names is assumed to exist.
func (c *closure) saExists(ns, name string) bool {
	if c.saByNS[ns][name] {
		return true
	}
	return !c.inv.Live && c.referencedSA[ns][name]
}

// csrHops: an identity that can create CertificateSigningRequests, approve
// them and use the kube-apiserver-client signer can mint a client
// certificate for any user, ServiceAccount user name or group, except
// system:masters, which the CertificateSubjectRestriction admission plugin
// rejects for that signer.
func (c *closure) csrHops(id Identity) bool {
	const (
		group  = "certificates.k8s.io"
		signer = "kubernetes.io/kube-apiserver-client"
		probe  = "can-i-lose-data-csr"
	)
	_, create := c.allowed(id, rbac.Request{Group: group, Resource: "certificatesigningrequests"}, "create")
	if create == nil {
		return false
	}
	_, approval := c.allowed(id, rbac.Request{Group: group, Resource: "certificatesigningrequests", Subresource: "approval", Name: probe}, modifyVerbs...)
	if approval == nil {
		return false
	}
	_, sign := c.allowed(id, rbac.Request{Group: group, Resource: "signers", Name: signer}, "approve")
	if sign == nil {
		_, sign = c.allowed(id, rbac.Request{Group: group, Resource: "signers", Name: "kubernetes.io/*"}, "approve")
	}
	if sign == nil {
		return false
	}
	how := fmt.Sprintf("%s can create and approve certificatesigningrequests (%s; %s) for signer %s (%s), so it can mint a client certificate",
		id.Subject, create[0], approval[0], signer, sign[0])
	changed := false
	users, groups := c.knownUsersAndGroups()
	for _, u := range users {
		changed = c.add(next(id, fmt.Sprintf("%s for user %s", how, u), rbac.Subject{User: u, Groups: []string{"system:authenticated"}})) || changed
	}
	// One certificate can carry a user name and several groups at once, so
	// the strongest minted identity combines them.
	var minted []string
	for _, g := range groups {
		if g != rbac.SuperuserGroup {
			minted = append(minted, g)
		}
	}
	if len(minted) > 0 || len(users) > 0 {
		user := "a minted user"
		if len(users) > 0 {
			user = users[0]
		}
		to := rbac.Subject{User: user, Groups: append(minted, "system:authenticated")}
		changed = c.add(next(id, fmt.Sprintf("%s for user %s with groups %s", how, user, strings.Join(minted, ", ")), to)) || changed
	}
	for _, ns := range c.nsList {
		for _, sa := range c.candidateSAs(ns) {
			changed = c.add(next(id, fmt.Sprintf("%s for serviceaccount %s/%s (its user name)", how, ns, sa), rbac.ForServiceAccount(ns, sa))) || changed
		}
	}
	return changed
}

// impersonateHops handles users and groups. Impersonating a group also
// requires impersonating a user, which may be a ServiceAccount's user name.
func (c *closure) impersonateHops(id Identity) bool {
	who := id.Subject.String()
	users, groups := c.knownUsersAndGroups()
	changed := false

	type base struct {
		step    string
		subject rbac.Subject
	}
	var bases []base
	for _, u := range users {
		if _, g := c.allowed(id, rbac.Request{Resource: "users", Name: u}, "impersonate"); g != nil {
			b := base{fmt.Sprintf("%s can impersonate user %s (%s)", who, u, g[0]), rbac.Subject{User: u, Groups: []string{"system:authenticated"}}}
			changed = c.add(next(id, b.step, b.subject)) || changed
			bases = append(bases, b)
		}
	}
	// An unrestricted rule allows any name, including one nobody uses.
	const probe = "can-i-lose-data:any-user"
	if _, g := c.allowed(id, rbac.Request{Resource: "users", Name: probe}, "impersonate"); g != nil {
		bases = append(bases, base{fmt.Sprintf("%s can impersonate any user (%s)", who, g[0]), rbac.Subject{User: "an impersonated user"}})
	}
	if len(bases) == 0 {
		// A ServiceAccount's user name also works as the impersonated user.
	search:
		for _, ns := range c.nsList {
			for _, sa := range c.candidateSAs(ns) {
				if _, g := c.allowed(id, rbac.Request{Resource: "serviceaccounts", Namespace: ns, Name: sa}, "impersonate"); g != nil {
					s := rbac.ForServiceAccount(ns, sa)
					bases = append(bases, base{fmt.Sprintf("%s can impersonate serviceaccount %s/%s (%s)", who, ns, sa, g[0]), rbac.Subject{User: s.User, ServiceAccount: s.ServiceAccount}})
					break search
				}
			}
		}
	}
	if len(bases) == 0 {
		return changed
	}
	b := bases[0]
	for _, grp := range groups {
		if _, g := c.allowed(id, rbac.Request{Resource: "groups", Name: grp}, "impersonate"); g != nil {
			step := fmt.Sprintf("%s; it can also impersonate group %s (%s)", b.step, grp, g[0])
			to := b.subject
			to.Groups = []string{grp, "system:authenticated"}
			changed = c.add(next(id, step, to)) || changed
		}
	}
	return changed
}

// bindHops adds a binding id could create to any role it may bind. ns is the
// namespace for RoleBindings, or "" for ClusterRoleBindings.
func (c *closure) bindHops(id Identity, ns string) bool {
	who := id.Subject.String()
	const group = rbacv1.GroupName
	bindingResource := "rolebindings"
	if ns == "" {
		bindingResource = "clusterrolebindings"
	}
	verb, bg := c.allowed(id, rbac.Request{Group: group, Resource: bindingResource, Namespace: ns}, "create")
	how := fmt.Sprintf("can %s %s", verb, bindingResource)
	if bg == nil {
		// Changing an existing binding's subjects works the same way.
		verb, bg = c.existingBindingChange(id, ns)
		if bg == nil {
			return false
		}
		how = fmt.Sprintf("can %s an existing %s", verb, strings.TrimSuffix(bindingResource, "s"))
	}
	type target struct {
		kind, name string
	}
	var targets []target
	for _, cr := range c.crs {
		if _, g := c.allowed(id, rbac.Request{Group: group, Resource: "clusterroles", Namespace: ns, Name: cr.Name}, "bind"); g != nil {
			targets = append(targets, target{"ClusterRole", cr.Name})
		}
	}
	if ns != "" {
		for _, r := range c.roles {
			if r.Namespace != ns {
				continue
			}
			if _, g := c.allowed(id, rbac.Request{Group: group, Resource: "roles", Namespace: ns, Name: r.Name}, "bind"); g != nil {
				targets = append(targets, target{"Role", r.Name})
			}
		}
	}
	changed := false
	for _, t := range targets {
		key := fmt.Sprintf("bind|%s|%s|%s|%s", id.Subject.User, ns, t.kind, t.name)
		if c.added[key] {
			continue
		}
		c.added[key] = true
		changed = true
		name := fmt.Sprintf("%s: %s %s (%s) and bind %s %s>", rbac.HypotheticalMarker, who, how, bg[0], t.kind, t.name)
		ref := rbacv1.RoleRef{APIGroup: group, Kind: t.kind, Name: t.name}
		subjects := []rbacv1.Subject{subjectFor(id.Subject)}
		if ns == "" {
			c.crbs = append(c.crbs, rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, Subjects: subjects, RoleRef: ref})
		} else {
			c.rbs = append(c.rbs, rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Subjects: subjects, RoleRef: ref})
		}
	}
	return changed
}

func (c *closure) existingBindingChange(id Identity, ns string) (string, []rbac.Grant) {
	const group = rbacv1.GroupName
	if ns == "" {
		for _, b := range c.crbs {
			if verb, g := c.allowed(id, rbac.Request{Group: group, Resource: "clusterrolebindings", Name: b.Name}, modifyVerbs...); g != nil {
				return verb, g
			}
		}
		return "", nil
	}
	for _, b := range c.rbs {
		if b.Namespace != ns {
			continue
		}
		if verb, g := c.allowed(id, rbac.Request{Group: group, Resource: "rolebindings", Namespace: ns, Name: b.Name}, modifyVerbs...); g != nil {
			return verb, g
		}
	}
	return "", nil
}

// escalateHops finds roles that id may change and escalate and that are
// bound to any identity in the closure. Such a role can be given any rule,
// so it is widened to everything. The role is renamed in the working copy so
// that every grant through it says why.
func (c *closure) escalateHops(id Identity) bool {
	who := id.Subject.String()
	const group = rbacv1.GroupName
	changed := false
	for i := range c.crs {
		cr := &c.crs[i]
		if grantsEverything(cr.Rules) || !c.boundToAny("ClusterRole", "", cr.Name) {
			continue
		}
		if !c.canEscalate(id, rbac.Request{Group: group, Resource: "clusterroles", Name: cr.Name}) {
			continue
		}
		old := cr.Name
		cr.Name = fmt.Sprintf("%s %s %s, which can escalate and update it>", old, rbac.WidenedMarker, who)
		// Removing the aggregation rule stops the controller from
		// overwriting the change.
		cr.AggregationRule = nil
		cr.Rules = append(cr.Rules, everything)
		c.renameRef("ClusterRole", "", old, cr.Name)
		changed = true
	}
	for i := range c.roles {
		r := &c.roles[i]
		if grantsEverything(r.Rules) || !c.boundToAny("Role", r.Namespace, r.Name) {
			continue
		}
		if !c.canEscalate(id, rbac.Request{Group: group, Resource: "roles", Namespace: r.Namespace, Name: r.Name}) {
			continue
		}
		old := r.Name
		r.Name = fmt.Sprintf("%s %s %s, which can escalate and update it>", old, rbac.WidenedMarker, who)
		r.Rules = append(r.Rules, everything)
		c.renameRef("Role", r.Namespace, old, r.Name)
		changed = true
	}
	return changed
}

var everything = rbacv1.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}

// grantsEverything reports whether rules already allow every action, in
// which case widening the role changes nothing. A widened role always
// matches, so it is never widened twice.
func grantsEverything(rules []rbacv1.PolicyRule) bool {
	for _, r := range rules {
		if slices.Contains(r.APIGroups, "*") && slices.Contains(r.Resources, "*") && slices.Contains(r.Verbs, "*") && len(r.ResourceNames) == 0 {
			return true
		}
	}
	return false
}

func (c *closure) canEscalate(id Identity, req rbac.Request) bool {
	_, esc := c.allowed(id, req, "escalate")
	_, mod := c.allowed(id, req, modifyVerbs...)
	return esc != nil && mod != nil
}

// renameRef points bindings at a renamed role. ns is only used for Roles.
func (c *closure) renameRef(kind, ns, from, to string) {
	for i := range c.crbs {
		if ref := &c.crbs[i].RoleRef; ref.Kind == kind && ref.Name == from {
			ref.Name = to
		}
	}
	for i := range c.rbs {
		if kind == "Role" && c.rbs[i].Namespace != ns {
			continue
		}
		if ref := &c.rbs[i].RoleRef; ref.Kind == kind && ref.Name == from {
			ref.Name = to
		}
	}
}

// boundToAny reports whether a role is bound to any identity in the closure.
func (c *closure) boundToAny(kind, ns, name string) bool {
	for _, id := range c.ids {
		if c.boundTo(id.Subject, kind, ns, name) {
			return true
		}
	}
	return false
}

func (c *closure) boundTo(s rbac.Subject, kind, ns, name string) bool {
	for _, crb := range c.crbs {
		if crb.RoleRef.Kind == kind && crb.RoleRef.Name == name && rbac.Binds(crb.Subjects, "", s) {
			return true
		}
	}
	for _, rb := range c.rbs {
		if rb.RoleRef.Kind != kind || rb.RoleRef.Name != name {
			continue
		}
		if kind == "Role" && rb.Namespace != ns {
			continue
		}
		if rbac.Binds(rb.Subjects, rb.Namespace, s) {
			return true
		}
	}
	return false
}

func subjectFor(s rbac.Subject) rbacv1.Subject {
	if s.ServiceAccount != nil {
		return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: s.ServiceAccount.Namespace, Name: s.ServiceAccount.Name}
	}
	return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: s.User}
}

func (c *closure) allSubjects() [][]rbacv1.Subject {
	var out [][]rbacv1.Subject
	for _, b := range c.crbs {
		out = append(out, b.Subjects)
	}
	for _, b := range c.rbs {
		out = append(out, b.Subjects)
	}
	return out
}

// knownUsersAndGroups lists user and group names worth trying to
// impersonate: those named in bindings and in impersonate rules.
func (c *closure) knownUsersAndGroups() (users, groups []string) {
	u := map[string]bool{}
	g := map[string]bool{rbac.SuperuserGroup: true}
	addUser := func(name string) {
		// ServiceAccount user names are reached through the serviceaccounts
		// resource instead.
		if !strings.HasPrefix(name, "system:serviceaccount:") {
			u[name] = true
		}
	}
	for _, subjects := range c.allSubjects() {
		for _, s := range subjects {
			switch s.Kind {
			case rbacv1.UserKind:
				addUser(s.Name)
			case rbacv1.GroupKind:
				g[s.Name] = true
			}
		}
	}
	collect := func(rules []rbacv1.PolicyRule) {
		for _, r := range rules {
			if !slices.Contains(r.Verbs, "impersonate") && !slices.Contains(r.Verbs, "*") {
				continue
			}
			for _, name := range r.ResourceNames {
				if slices.Contains(r.Resources, "users") {
					addUser(name)
				}
				if slices.Contains(r.Resources, "groups") {
					g[name] = true
				}
			}
		}
	}
	for _, r := range c.roles {
		collect(r.Rules)
	}
	for _, r := range c.crs {
		collect(r.Rules)
	}
	return sortedKeys(u), sortedKeys(g)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The working copies are changed by escalate hops, so they must not share
// rule slices with the inventory.
func cloneRoles(in []rbacv1.Role) []rbacv1.Role {
	out := make([]rbacv1.Role, len(in))
	for i, r := range in {
		out[i] = r
		out[i].Rules = slices.Clone(r.Rules)
	}
	return out
}

func cloneClusterRoles(in []rbacv1.ClusterRole) []rbacv1.ClusterRole {
	out := make([]rbacv1.ClusterRole, len(in))
	for i, r := range in {
		out[i] = r
		out[i].Rules = slices.Clone(r.Rules)
	}
	return out
}
