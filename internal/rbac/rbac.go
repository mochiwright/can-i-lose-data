// Package rbac evaluates Kubernetes RBAC for one subject, offline, and says
// which binding and role granted each permission.
//
// It follows the semantics of the API server's RBAC authorizer
// (k8s.io/kubernetes/plugin/pkg/auth/authorizer/rbac). Other authorizers are
// not modelled.
package rbac

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// SuperuserGroup is the group the API server authorizes for everything,
// before RBAC is consulted.
const SuperuserGroup = "system:masters"

// Subject is the identity being analysed.
type Subject struct {
	User   string
	Groups []string
	// ServiceAccount is set when the subject is a ServiceAccount.
	ServiceAccount *ServiceAccountRef
}

// ServiceAccountRef names a ServiceAccount.
type ServiceAccountRef struct {
	Namespace string
	Name      string
}

// ForServiceAccount returns the subject the API server builds for a
// ServiceAccount token.
func ForServiceAccount(namespace, name string) Subject {
	return Subject{
		User: "system:serviceaccount:" + namespace + ":" + name,
		Groups: []string{
			"system:serviceaccounts",
			"system:serviceaccounts:" + namespace,
			"system:authenticated",
		},
		ServiceAccount: &ServiceAccountRef{Namespace: namespace, Name: name},
	}
}

// String returns a short, human-readable name.
func (s Subject) String() string {
	if s.ServiceAccount != nil {
		return "serviceaccount " + s.ServiceAccount.Namespace + "/" + s.ServiceAccount.Name
	}
	return "user " + s.User
}

// Request is one API action. Namespace is empty for cluster-scoped objects,
// except Namespace objects, whose requests carry their own name as namespace.
type Request struct {
	Verb        string
	Group       string
	Resource    string
	Subresource string
	Namespace   string
	Name        string // empty means "any object"
}

// Grant explains why a request is allowed.
type Grant struct {
	Binding string // e.g. "RoleBinding shop/agent-edit"
	Role    string // e.g. "ClusterRole edit"
}

func (g Grant) String() string { return g.Binding + " -> " + g.Role }

// HypotheticalMarker starts the name of a binding that does not exist yet
// but that the subject could create.
const HypotheticalMarker = "<would be created"

// WidenedMarker is part of the name of a role that the subject could widen
// with escalate.
const WidenedMarker = "<widened by"

// Hypothetical reports whether the grant depends on a change the subject
// would make first: creating a binding or widening a role.
func (g Grant) Hypothetical() bool {
	return strings.Contains(g.Binding, HypotheticalMarker) || strings.Contains(g.Role, WidenedMarker)
}

// Evaluator answers RBAC questions for a fixed set of RBAC objects. It is
// not safe for concurrent use.
type Evaluator struct {
	roles        map[string]rbacv1.Role // key namespace/name
	clusterRoles map[string][]rbacv1.PolicyRule
	rbs          []rbacv1.RoleBinding
	crbs         []rbacv1.ClusterRoleBinding

	// bySubject caches the bindings that name each subject, because the
	// same subjects are asked about many times.
	bySubject map[string]*subjectBindings
}

type subjectBindings struct {
	crbs []*rbacv1.ClusterRoleBinding
	rbs  map[string][]*rbacv1.RoleBinding // by namespace
}

func (e *Evaluator) bindingsFor(subj Subject) *subjectBindings {
	key := subj.User + "|" + strings.Join(subj.Groups, ",")
	if subj.ServiceAccount != nil {
		key += "|sa:" + subj.ServiceAccount.Namespace + "/" + subj.ServiceAccount.Name
	}
	if sb, ok := e.bySubject[key]; ok {
		return sb
	}
	sb := &subjectBindings{rbs: map[string][]*rbacv1.RoleBinding{}}
	for i := range e.crbs {
		if bindsSubject(e.crbs[i].Subjects, "", subj) {
			sb.crbs = append(sb.crbs, &e.crbs[i])
		}
	}
	for i := range e.rbs {
		rb := &e.rbs[i]
		if bindsSubject(rb.Subjects, rb.Namespace, subj) {
			sb.rbs[rb.Namespace] = append(sb.rbs[rb.Namespace], rb)
		}
	}
	e.bySubject[key] = sb
	return sb
}

// NewEvaluator indexes the RBAC objects. ClusterRole aggregation rules are
// resolved here so that manifests behave like a live cluster.
func NewEvaluator(roles []rbacv1.Role, clusterRoles []rbacv1.ClusterRole, rbs []rbacv1.RoleBinding, crbs []rbacv1.ClusterRoleBinding) (*Evaluator, error) {
	e := &Evaluator{
		roles:        map[string]rbacv1.Role{},
		clusterRoles: map[string][]rbacv1.PolicyRule{},
		rbs:          rbs,
		crbs:         crbs,
		bySubject:    map[string]*subjectBindings{},
	}
	for _, r := range roles {
		e.roles[r.Namespace+"/"+r.Name] = r
	}
	agg, err := newAggregator(clusterRoles)
	if err != nil {
		return nil, err
	}
	for _, cr := range clusterRoles {
		e.clusterRoles[cr.Name] = agg.rules(cr.Name, map[string]bool{})
	}
	return e, nil
}

// aggregator resolves ClusterRole aggregation the way the
// clusterrole-aggregation controller converges: an aggregated role's rules
// are replaced by the rules of every other ClusterRole its selectors match,
// and those may be aggregated roles themselves (admin -> edit -> view).
type aggregator struct {
	byName    map[string]rbacv1.ClusterRole
	selectors map[string][]labels.Selector
	memo      map[string][]rbacv1.PolicyRule
}

func newAggregator(clusterRoles []rbacv1.ClusterRole) (*aggregator, error) {
	a := &aggregator{
		byName:    map[string]rbacv1.ClusterRole{},
		selectors: map[string][]labels.Selector{},
		memo:      map[string][]rbacv1.PolicyRule{},
	}
	for _, cr := range clusterRoles {
		a.byName[cr.Name] = cr
		if cr.AggregationRule == nil {
			continue
		}
		for _, sel := range cr.AggregationRule.ClusterRoleSelectors {
			s, err := metav1.LabelSelectorAsSelector(&sel)
			if err != nil {
				return nil, fmt.Errorf("ClusterRole %s: invalid aggregation selector: %w", cr.Name, err)
			}
			a.selectors[cr.Name] = append(a.selectors[cr.Name], s)
		}
	}
	return a, nil
}

// rules returns the effective rules of a ClusterRole. visiting breaks
// aggregation cycles, which the controller also tolerates.
func (a *aggregator) rules(name string, visiting map[string]bool) []rbacv1.PolicyRule {
	if r, ok := a.memo[name]; ok {
		return r
	}
	cr := a.byName[name]
	if cr.AggregationRule == nil {
		return cr.Rules
	}
	if visiting[name] {
		return nil
	}
	visiting[name] = true
	defer delete(visiting, name)

	var names []string
	for other, ocr := range a.byName {
		// The controller never aggregates a role into itself.
		if other == name {
			continue
		}
		for _, s := range a.selectors[name] {
			if s.Matches(labels.Set(ocr.Labels)) {
				names = append(names, other)
				break
			}
		}
	}
	sort.Strings(names)
	var out []rbacv1.PolicyRule
	for _, n := range names {
		out = append(out, a.rules(n, visiting)...)
	}
	// Only cache results that did not depend on a cycle being cut.
	if len(visiting) == 1 {
		a.memo[name] = slices.Clip(out)
	}
	return out
}

// Allowed reports whether subj may perform req, with every grant that allows
// it, sorted for stable output. An empty result means "denied".
func (e *Evaluator) Allowed(subj Subject, req Request) []Grant {
	// Collection requests never carry an object name, so a rule limited by
	// resourceNames cannot allow them.
	if req.Verb == "deletecollection" || req.Verb == "list" {
		req.Name = ""
	}
	// Members of system:masters are authorized before RBAC runs.
	if slices.Contains(subj.Groups, SuperuserGroup) {
		return []Grant{superuserGrant}
	}
	var grants []Grant
	sb := e.bindingsFor(subj)
	for _, crb := range sb.crbs {
		if crb.RoleRef.Kind != "ClusterRole" {
			continue // the API rejects anything else
		}
		if rulesAllow(e.clusterRoles[crb.RoleRef.Name], req) {
			grants = append(grants, Grant{
				Binding: "ClusterRoleBinding " + crb.Name,
				Role:    "ClusterRole " + crb.RoleRef.Name,
			})
		}
	}
	// RoleBindings only apply to requests inside their namespace.
	if req.Namespace != "" {
		for _, rb := range sb.rbs[req.Namespace] {
			var rules []rbacv1.PolicyRule
			var role string
			switch rb.RoleRef.Kind {
			case "ClusterRole":
				rules, role = e.clusterRoles[rb.RoleRef.Name], "ClusterRole "+rb.RoleRef.Name
			case "Role":
				r, ok := e.roles[rb.Namespace+"/"+rb.RoleRef.Name]
				if !ok {
					continue
				}
				rules, role = r.Rules, "Role "+rb.Namespace+"/"+rb.RoleRef.Name
			default:
				continue
			}
			if rulesAllow(rules, req) {
				grants = append(grants, Grant{Binding: "RoleBinding " + rb.Namespace + "/" + rb.Name, Role: role})
			}
		}
	}
	// Grants through existing bindings come before ones that would first
	// have to be created, so the simplest explanation is shown first.
	sort.SliceStable(grants, func(i, j int) bool {
		hi, hj := grants[i].Hypothetical(), grants[j].Hypothetical()
		if hi != hj {
			return !hi
		}
		return grants[i].String() < grants[j].String()
	})
	return grants
}

// superuserGrant is what members of system:masters are allowed by.
var superuserGrant = Grant{Binding: "group " + SuperuserGroup, Role: "superuser, RBAC does not apply"}

// Bindings returns a grant for every existing binding that names subj,
// whether or not it allows anything, sorted. Bindings that would first have
// to be created are left out. Members of system:masters get the superuser
// grant that Allowed reports for them.
func (e *Evaluator) Bindings(subj Subject) []Grant {
	if slices.Contains(subj.Groups, SuperuserGroup) {
		return []Grant{superuserGrant}
	}
	var out []Grant
	sb := e.bindingsFor(subj)
	for _, crb := range sb.crbs {
		if crb.RoleRef.Kind == "ClusterRole" {
			out = append(out, Grant{Binding: "ClusterRoleBinding " + crb.Name, Role: "ClusterRole " + crb.RoleRef.Name})
		}
	}
	for ns, rbs := range sb.rbs {
		for _, rb := range rbs {
			var role string
			switch rb.RoleRef.Kind {
			case "ClusterRole":
				role = "ClusterRole " + rb.RoleRef.Name
			case "Role":
				role = "Role " + ns + "/" + rb.RoleRef.Name
			default:
				continue
			}
			out = append(out, Grant{Binding: "RoleBinding " + ns + "/" + rb.Name, Role: role})
		}
	}
	out = slices.DeleteFunc(out, Grant.Hypothetical)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// AllowedAny is Allowed for several verbs at once (for example delete and
// deletecollection). It returns the first verb that is allowed.
func (e *Evaluator) AllowedAny(subj Subject, req Request, verbs ...string) (string, []Grant) {
	for _, v := range verbs {
		req.Verb = v
		if g := e.Allowed(subj, req); len(g) > 0 {
			return v, g
		}
	}
	return "", nil
}

// Binds reports whether a binding's subjects include subj. bindingNamespace
// is the RoleBinding's namespace, or "" for a ClusterRoleBinding.
func Binds(subjects []rbacv1.Subject, bindingNamespace string, subj Subject) bool {
	return bindsSubject(subjects, bindingNamespace, subj)
}

func bindsSubject(subjects []rbacv1.Subject, bindingNamespace string, subj Subject) bool {
	for _, s := range subjects {
		switch s.Kind {
		case rbacv1.ServiceAccountKind:
			if subj.ServiceAccount == nil {
				continue
			}
			ns := s.Namespace
			if ns == "" {
				ns = bindingNamespace
			}
			if s.Name == subj.ServiceAccount.Name && ns == subj.ServiceAccount.Namespace {
				return true
			}
		case rbacv1.UserKind:
			if s.Name == subj.User {
				return true
			}
		case rbacv1.GroupKind:
			if slices.Contains(subj.Groups, s.Name) {
				return true
			}
		}
	}
	return false
}

func rulesAllow(rules []rbacv1.PolicyRule, req Request) bool {
	for _, r := range rules {
		if ruleAllows(r, req) {
			return true
		}
	}
	return false
}

func ruleAllows(r rbacv1.PolicyRule, req Request) bool {
	if !matches(r.Verbs, req.Verb) || !matches(r.APIGroups, req.Group) {
		return false
	}
	resource := req.Resource
	if req.Subresource != "" {
		resource += "/" + req.Subresource
	}
	if !resourceMatches(r.Resources, resource, req.Subresource) {
		return false
	}
	if len(r.ResourceNames) == 0 {
		return true
	}
	// A rule limited to names cannot grant "any object" requests.
	return req.Name != "" && slices.Contains(r.ResourceNames, req.Name)
}

func matches(list []string, v string) bool {
	return slices.Contains(list, rbacv1.VerbAll) || slices.Contains(list, v)
}

// resourceMatches follows the API server: "*" matches everything, "*/sub"
// matches that subresource of any resource, and "res" never matches "res/sub".
func resourceMatches(list []string, resource, subresource string) bool {
	for _, r := range list {
		if r == rbacv1.ResourceAll || r == resource {
			return true
		}
		if subresource != "" && r == "*/"+subresource {
			return true
		}
	}
	return false
}
