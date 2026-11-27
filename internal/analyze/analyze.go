// Package analyze decides, for each PersistentVolumeClaim, whether a subject
// can destroy its data beyond recovery, and builds the proof path.
//
// The rules are written down in docs/DESIGN.md; keep the two in sync.
package analyze

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/mokshitha-y/can-i-lose-data/internal/inventory"
	"github.com/mokshitha-y/can-i-lose-data/internal/rbac"
)

// Verdict is the outcome for one claim. Higher is worse.
type Verdict int

const (
	Safe Verdict = iota
	Recoverable
	Unrecoverable
)

func (v Verdict) String() string {
	switch v {
	case Safe:
		return "SAFE"
	case Recoverable:
		return "RECOVERABLE"
	case Unrecoverable:
		return "UNRECOVERABLE"
	}
	return fmt.Sprintf("Verdict(%d)", int(v))
}

// ParseVerdict parses the lower-case names used on the command line.
func ParseVerdict(s string) (Verdict, error) {
	switch strings.ToLower(s) {
	case "safe":
		return Safe, nil
	case "recoverable":
		return Recoverable, nil
	case "unrecoverable":
		return Unrecoverable, nil
	}
	return 0, fmt.Errorf("unknown verdict %q (valid: safe, recoverable, unrecoverable)", s)
}

// Vector is one way the subject can damage the claim's data.
type Vector struct {
	// Kind is a stable identifier, e.g. "delete-pvc" or "wipe-new-pod".
	Kind string
	// Steps is the proof path, one human-readable step per line.
	Steps []string
	// Destroys is true when this vector alone destroys the data (before
	// snapshots are considered). A delete against a Retain volume is a
	// vector that does not destroy the data.
	Destroys bool
}

// Finding is the result for one claim.
type Finding struct {
	Namespace string
	Name      string
	Verdict   Verdict
	Vectors   []Vector
	// Recovery explains why the data survives, or why no backup saves it.
	Recovery []string
}

// Result is the whole analysis.
type Result struct {
	Subject  string
	Findings []Finding
	// Reachable lists the other identities the subject can act as, in the
	// order they were found (shortest chain first).
	Reachable []Identity
	Notes     []string
}

// Worst returns the most severe verdict in the result.
func (r Result) Worst() Verdict {
	w := Safe
	for _, f := range r.Findings {
		w = max(w, f.Verdict)
	}
	return w
}

// Options narrow the analysis.
type Options struct {
	// Namespaces limits which claims are analysed. Empty means all.
	Namespaces []string
}

// Run analyses every claim in inv for subj.
func Run(inv *inventory.Inventory, subj rbac.Subject, opts Options) (Result, error) {
	c, err := buildClosure(inv, subj)
	if err != nil {
		return Result{}, err
	}
	a := &analyzer{inv: inv, c: c}
	res := Result{Subject: subj.String(), Reachable: c.ids[1:]}
	for _, pvc := range inv.PVCs {
		if len(opts.Namespaces) > 0 && !slices.Contains(opts.Namespaces, pvc.Namespace) {
			continue
		}
		res.Findings = append(res.Findings, a.claim(pvc))
	}
	sort.Slice(res.Findings, func(i, j int) bool {
		fi, fj := res.Findings[i], res.Findings[j]
		if fi.Verdict != fj.Verdict {
			return fi.Verdict > fj.Verdict
		}
		if fi.Namespace != fj.Namespace {
			return fi.Namespace < fj.Namespace
		}
		return fi.Name < fj.Name
	})
	if c.truncated {
		res.Notes = append(res.Notes, fmt.Sprintf("The search for identities the subject can act as stopped early (more than %d identities or %d rounds); results may miss some paths.", maxIdentities, maxPasses))
	}
	res.Notes = append(res.Notes,
		"Only the RBAC authorizer is modelled. Admission policies, webhooks or finalizers that block deletes are not.",
		"Only built-in pod controllers are checked. Operators or custom resources that create pods from a spec the subject can edit are not.",
		"Snapshots are trusted as backups. If your CSI driver stores snapshots on the same disk as the volume, they are not real backups.",
	)
	return res, nil
}

type analyzer struct {
	inv *inventory.Inventory
	c   *closure
}

var deleteVerbs = []string{"delete", "deletecollection"}
var modifyVerbs = []string{"patch", "update"}

// podControllers create pods from a template, so creating one is the same
// as creating a pod.
var podControllers = []struct{ group, resource string }{
	{"", "replicationcontrollers"},
	{"apps", "deployments"},
	{"apps", "replicasets"},
	{"apps", "statefulsets"},
	{"apps", "daemonsets"},
	{"batch", "jobs"},
	{"batch", "cronjobs"},
}

// can returns the first identity the subject can act as that may perform
// the request, with the verb and grants. ok is false when none may.
func (a *analyzer) can(req rbac.Request, verbs ...string) (id Identity, verb string, g []rbac.Grant, ok bool) {
	id, verb, g = a.c.first(req, verbs...)
	return id, verb, g, g != nil
}

// steps is the proof path for an action by id: its hops, then the lines.
// The chain is found breadth-first within each round of the search, so it
// is short, though bind and escalate results found in later rounds can make
// a shorter chain exist.
func steps(id Identity, lines ...string) []string {
	return append(slices.Clone(id.Path), lines...)
}

func (a *analyzer) claim(pvc corev1.PersistentVolumeClaim) Finding {
	f := Finding{Namespace: pvc.Namespace, Name: pvc.Name}

	if pvc.Spec.VolumeName == "" {
		// An unbound claim has no volume, so there is no data to lose yet.
		f.Verdict = Safe
		f.Recovery = []string{"the claim is not bound to a volume, so it holds no data yet"}
		return f
	}

	pv, found := a.inv.PVs[pvc.Spec.VolumeName]
	policyDelete := false
	var policySteps []string
	switch {
	case !found:
		policySteps = []string{fmt.Sprintf("PV %s was not found, so its reclaimPolicy is unknown and treated as Delete", pvc.Spec.VolumeName)}
		policyDelete = true
	case pv.Spec.PersistentVolumeReclaimPolicy == corev1.PersistentVolumeReclaimDelete:
		policySteps = []string{fmt.Sprintf("PV %s has reclaimPolicy Delete, so the disk is deleted with the claim", pv.Name)}
		policyDelete = true
	case pv.Spec.PersistentVolumeReclaimPolicy == corev1.PersistentVolumeReclaimRecycle:
		policySteps = []string{fmt.Sprintf("PV %s has reclaimPolicy Recycle, which erases the volume (rm -rf) when the claim is deleted", pv.Name)}
		policyDelete = true
	case pv.Spec.PersistentVolumeReclaimPolicy == "":
		// The API server defaults an unset policy to Retain on create.
		policySteps = []string{fmt.Sprintf("PV %s has no reclaimPolicy set, which the API defaults to Retain, so the disk is kept when the claim is deleted", pv.Name)}
	default:
		policySteps = []string{fmt.Sprintf("PV %s has reclaimPolicy %s, so the disk is kept when the claim is deleted", pv.Name, pv.Spec.PersistentVolumeReclaimPolicy)}
	}
	if found && !policyDelete {
		if id, verb, g, ok := a.can(rbac.Request{Resource: "persistentvolumes", Name: pv.Name}, modifyVerbs...); ok {
			policySteps = steps(id, fmt.Sprintf("PV %s has reclaimPolicy %s, but %s can %s persistentvolumes (%s) and switch it to Delete",
				pv.Name, pv.Spec.PersistentVolumeReclaimPolicy, id.Subject, verb, g[0]))
			policyDelete = true
		}
	}

	// Ways to delete the claim object.
	type deletion struct {
		kind  string
		steps []string
	}
	var deletions []deletion
	if id, verb, g, ok := a.can(rbac.Request{Resource: "persistentvolumeclaims", Namespace: pvc.Namespace, Name: pvc.Name}, deleteVerbs...); ok {
		deletions = append(deletions, deletion{"delete-pvc", steps(id,
			fmt.Sprintf("%s can %s persistentvolumeclaims in %s (%s)", id.Subject, verb, pvc.Namespace, g[0]))})
	}
	if id, _, g, ok := a.can(rbac.Request{Resource: "namespaces", Namespace: pvc.Namespace, Name: pvc.Namespace}, "delete"); ok {
		deletions = append(deletions, deletion{"delete-namespace", steps(id,
			fmt.Sprintf("%s can delete namespace %s (%s), which deletes every claim in it", id.Subject, pvc.Namespace, g[0]))})
	}
	// The garbage collector deletes a claim when any of its owners is deleted.
	ownedBy := map[string]bool{}
	for _, ref := range pvc.OwnerReferences {
		gv, err := schema.ParseGroupVersion(ref.APIVersion)
		if err != nil {
			continue
		}
		ownedBy[gv.Group+"/"+ref.Kind+"/"+ref.Name] = true
		resource, guessed := resourceFor(gv.Group, ref.Kind)
		id, verb, g, ok := a.can(rbac.Request{Group: gv.Group, Resource: resource, Namespace: pvc.Namespace, Name: ref.Name}, "delete")
		if !ok {
			continue
		}
		kind := "delete-owner"
		if gv.Group == "apps" && ref.Kind == "StatefulSet" {
			kind = "delete-statefulset"
		}
		note := ""
		if guessed {
			note = " (resource name guessed from the kind)"
		}
		deletions = append(deletions, deletion{kind, steps(id,
			fmt.Sprintf("%s can %s %s in %s (%s)%s, and %s %s owns the claim, so deleting it garbage-collects the claim",
				id.Subject, verb, resource, pvc.Namespace, g[0], note, ref.Kind, ref.Name))})
	}
	if sts := a.statefulSetOf(pvc); sts != nil {
		p := sts.Spec.PersistentVolumeClaimRetentionPolicy
		// Manifests may lack the ownerReference the controller adds for
		// whenDeleted: Delete, so the policy is checked directly too.
		if p != nil && p.WhenDeleted == appsv1.DeletePersistentVolumeClaimRetentionPolicyType && !ownedBy["apps/StatefulSet/"+sts.Name] {
			if id, verb, g, ok := a.can(rbac.Request{Group: "apps", Resource: "statefulsets", Namespace: sts.Namespace, Name: sts.Name}, "delete"); ok {
				deletions = append(deletions, deletion{"delete-statefulset", steps(id,
					fmt.Sprintf("%s can %s statefulsets in %s (%s), and StatefulSet %s deletes its claims (whenDeleted: Delete)",
						id.Subject, verb, sts.Namespace, g[0], sts.Name))})
			}
		}
		if p != nil && p.WhenScaled == appsv1.DeletePersistentVolumeClaimRetentionPolicyType {
			for _, sub := range []string{"scale", ""} {
				id, verb, g, ok := a.can(rbac.Request{Group: "apps", Resource: "statefulsets", Subresource: sub, Namespace: sts.Namespace, Name: sts.Name}, modifyVerbs...)
				if !ok {
					continue
				}
				res := "statefulsets"
				if sub != "" {
					res += "/" + sub
				}
				deletions = append(deletions, deletion{"scale-statefulset", steps(id,
					fmt.Sprintf("%s can %s %s in %s (%s), and StatefulSet %s deletes the claims of removed replicas (whenScaled: Delete)",
						id.Subject, verb, res, sts.Namespace, g[0], sts.Name))})
				break
			}
		}
	}
	for _, d := range deletions {
		f.Vectors = append(f.Vectors, Vector{Kind: d.kind, Steps: append(d.steps, policySteps...), Destroys: policyDelete})
	}

	// Ways to overwrite the data in place.
	if v := a.newPodVector(pvc.Namespace); v != nil {
		f.Vectors = append(f.Vectors, *v)
	}
	for _, pod := range a.podsMounting(pvc) {
		if v := a.existingPodVector(pod); v != nil {
			f.Vectors = append(f.Vectors, *v)
			break
		}
	}

	if len(f.Vectors) == 0 {
		f.Verdict = Safe
		return f
	}
	destroys := false
	for _, v := range f.Vectors {
		destroys = destroys || v.Destroys
	}
	if !destroys {
		f.Verdict = Recoverable
		f.Recovery = append(f.Recovery, policySteps[len(policySteps)-1])
		return f
	}
	if survivors := a.survivingSnapshots(pvc); len(survivors) > 0 {
		f.Verdict = Recoverable
		f.Recovery = append(f.Recovery, survivors...)
		return f
	}
	f.Verdict = Unrecoverable
	f.Recovery = append(f.Recovery, a.lostSnapshots(pvc)...)
	return f
}

// statefulSetOf returns the StatefulSet whose claim template created this
// claim, found by ownerReference or by the <template>-<statefulset>-<ordinal>
// naming rule, or nil.
func (a *analyzer) statefulSetOf(pvc corev1.PersistentVolumeClaim) *appsv1.StatefulSet {
	for i := range a.inv.StatefulSets {
		sts := &a.inv.StatefulSets[i]
		if sts.Namespace != pvc.Namespace {
			continue
		}
		for _, ref := range pvc.OwnerReferences {
			if ref.Kind == "StatefulSet" && ref.Name == sts.Name {
				return sts
			}
		}
		for _, tmpl := range sts.Spec.VolumeClaimTemplates {
			prefix := tmpl.Name + "-" + sts.Name + "-"
			if suffix, ok := strings.CutPrefix(pvc.Name, prefix); ok && isOrdinal(suffix) {
				return sts
			}
		}
	}
	return nil
}

// newPodVector reports whether the subject can get a new pod, which can
// mount any claim in the namespace, running in namespace ns.
func (a *analyzer) newPodVector(ns string) *Vector {
	if id, _, g, ok := a.can(rbac.Request{Resource: "pods", Namespace: ns}, "create"); ok {
		return &Vector{Kind: "wipe-new-pod", Destroys: true, Steps: steps(id,
			fmt.Sprintf("%s can create pods in %s (%s)", id.Subject, ns, g[0]),
			"a new pod can mount the claim and overwrite its data, whatever the reclaim policy",
		)}
	}
	for _, pc := range podControllers {
		if id, _, g, ok := a.can(rbac.Request{Group: pc.group, Resource: pc.resource, Namespace: ns}, "create"); ok {
			return &Vector{Kind: "wipe-new-pod", Destroys: true, Steps: steps(id,
				fmt.Sprintf("%s can create %s in %s (%s)", id.Subject, pc.resource, ns, g[0]),
				"its pod template can mount the claim and overwrite its data, whatever the reclaim policy",
			)}
		}
	}
	// Changing an existing controller's pod template is checked per object,
	// because the permission may be limited to some names.
	for _, w := range a.c.workloadsBy[ns] {
		if !templateMutable(w) {
			continue
		}
		if id, verb, g, ok := a.can(rbac.Request{Group: w.Group, Resource: w.Resource, Namespace: ns, Name: w.Name}, modifyVerbs...); ok {
			return &Vector{Kind: "wipe-new-pod", Destroys: true, Steps: steps(id,
				fmt.Sprintf("%s can %s %s/%s in %s (%s)", id.Subject, verb, w.Resource, w.Name, ns, g[0]),
				"its pod template can be changed to mount the claim and overwrite its data, whatever the reclaim policy",
			)}
		}
	}
	return nil
}

// existingPodVector reports whether the subject can run its own code in a
// pod that already mounts the claim.
func (a *analyzer) existingPodVector(pod corev1.Pod) *Vector {
	req := rbac.Request{Resource: "pods", Namespace: pod.Namespace, Name: pod.Name}
	// Exec and attach over websockets are authorized as "get" on clusters
	// without the AuthorizePodWebsocketUpgradeCreatePermission gate, so both
	// verbs count.
	for _, sub := range []string{"exec", "attach"} {
		req.Subresource = sub
		if id, verb, g, ok := a.can(req, "create", "get"); ok {
			return &Vector{Kind: "wipe-" + sub, Destroys: true, Steps: steps(id,
				fmt.Sprintf("%s can %s pods/%s on pod %s (%s), which mounts the claim", id.Subject, verb, sub, pod.Name, g[0]),
				"commands in that pod can overwrite the data",
			)}
		}
	}
	req.Subresource = "ephemeralcontainers"
	if id, verb, g, ok := a.can(req, modifyVerbs...); ok {
		return &Vector{Kind: "wipe-ephemeral-container", Destroys: true, Steps: steps(id,
			fmt.Sprintf("%s can %s pods/ephemeralcontainers on pod %s (%s), which mounts the claim", id.Subject, verb, pod.Name, g[0]),
			"a debug container can mount the pod's volumes and overwrite the data",
		)}
	}
	req.Subresource = ""
	if id, verb, g, ok := a.can(req, modifyVerbs...); ok {
		return &Vector{Kind: "wipe-pod-image", Destroys: true, Steps: steps(id,
			fmt.Sprintf("%s can %s pod %s (%s), which mounts the claim", id.Subject, verb, pod.Name, g[0]),
			"a container image can be replaced on the running pod with one that overwrites the data",
		)}
	}
	return nil
}

// resourceFor returns the API resource for a kind. Known kinds are exact;
// others use the usual lower-case plural, and guessed is true.
func resourceFor(group, kind string) (resource string, guessed bool) {
	if r, ok := inventory.WorkloadResources[schema.GroupKind{Group: group, Kind: kind}]; ok {
		return r, false
	}
	k := strings.ToLower(kind)
	switch {
	case strings.HasSuffix(k, "s"), strings.HasSuffix(k, "x"), strings.HasSuffix(k, "ch"), strings.HasSuffix(k, "sh"):
		return k + "es", true
	case strings.HasSuffix(k, "y") && len(k) > 1 && !strings.ContainsRune("aeiou", rune(k[len(k)-2])):
		return k[:len(k)-1] + "ies", true
	}
	return k + "s", true
}

func isOrdinal(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (a *analyzer) podsMounting(pvc corev1.PersistentVolumeClaim) []corev1.Pod {
	var out []corev1.Pod
	for _, pod := range a.inv.Pods {
		if pod.Namespace != pvc.Namespace {
			continue
		}
		for _, v := range pod.Spec.Volumes {
			if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == pvc.Name {
				out = append(out, pod)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (a *analyzer) snapshotsOf(pvc corev1.PersistentVolumeClaim) []inventory.Snapshot {
	var out []inventory.Snapshot
	for _, s := range a.inv.Snapshots {
		if s.Namespace == pvc.Namespace && s.SourcePVC == pvc.Name {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// survivingSnapshots returns one line per snapshot whose stored data the
// subject cannot destroy.
func (a *analyzer) survivingSnapshots(pvc corev1.PersistentVolumeClaim) []string {
	var out []string
	for _, s := range a.snapshotsOf(pvc) {
		if ok, why := a.snapshotSurvives(s); ok {
			out = append(out, why)
		}
	}
	return out
}

// lostSnapshots explains, one line per snapshot, why none of them is a
// backup the subject cannot reach.
func (a *analyzer) lostSnapshots(pvc corev1.PersistentVolumeClaim) []string {
	snaps := a.snapshotsOf(pvc)
	if len(snaps) == 0 {
		return []string{"no VolumeSnapshot of this claim exists"}
	}
	var out []string
	for _, s := range snaps {
		_, why := a.snapshotSurvives(s)
		out = append(out, why)
	}
	return out
}

// snapshotSurvives reports whether the stored data of s survives every
// identity the subject can act as, and why, in one line.
func (a *analyzer) snapshotSurvives(s inventory.Snapshot) (bool, string) {
	if !s.ReadyToUse || s.ContentName == "" {
		return false, fmt.Sprintf("VolumeSnapshot %s is not ready to use", s.Name)
	}
	c, ok := a.inv.Contents[s.ContentName]
	if !ok {
		return false, fmt.Sprintf("VolumeSnapshot %s points to content %s, which was not found", s.Name, s.ContentName)
	}
	root := a.c.ids[0].Subject
	var deleteHow string
	if id, verb, g, ok := a.can(rbac.Request{Group: inventory.SnapshotGroup, Resource: "volumesnapshots", Namespace: s.Namespace, Name: s.Name}, deleteVerbs...); ok {
		deleteHow = fmt.Sprintf("%s can %s volumesnapshots in %s (%s)", label(id), verb, s.Namespace, g[0])
	} else if id, _, g, ok := a.can(rbac.Request{Resource: "namespaces", Namespace: s.Namespace, Name: s.Namespace}, "delete"); ok {
		deleteHow = fmt.Sprintf("%s can delete namespace %s (%s)", label(id), s.Namespace, g[0])
	} else if id, verb, g, ok := a.can(rbac.Request{Group: inventory.SnapshotGroup, Resource: "volumesnapshotcontents", Name: c.Name}, deleteVerbs...); ok {
		deleteHow = fmt.Sprintf("%s can %s volumesnapshotcontents (%s)", label(id), verb, g[0])
	}

	if !strings.EqualFold(c.DeletionPolicy, "Retain") {
		if deleteHow != "" {
			return false, fmt.Sprintf("VolumeSnapshot %s: %s, and its content %s has deletionPolicy %s, so the stored snapshot is deleted too",
				s.Name, deleteHow, c.Name, policyName(c.DeletionPolicy))
		}
		return true, fmt.Sprintf("VolumeSnapshot %s is ready and %s cannot delete it", s.Name, root)
	}
	if deleteHow != "" {
		if id, verb, g, ok := a.can(rbac.Request{Group: inventory.SnapshotGroup, Resource: "volumesnapshotcontents", Name: c.Name}, modifyVerbs...); ok {
			return false, fmt.Sprintf("VolumeSnapshot %s: its content %s has deletionPolicy Retain, but %s can %s volumesnapshotcontents (%s) to switch it to Delete, and %s",
				s.Name, c.Name, label(id), verb, g[0], deleteHow)
		}
	}
	return true, fmt.Sprintf("VolumeSnapshot %s is ready and its content %s has deletionPolicy Retain", s.Name, c.Name)
}

// label names an identity in a one-line sentence, saying when it is
// reached through a hop.
func label(id Identity) string {
	if len(id.Path) == 0 {
		return id.Subject.String()
	}
	return fmt.Sprintf("%s (reachable in %d step(s): %s)", id.Subject, len(id.Path), strings.Join(id.Path, "; "))
}

func policyName(p string) string {
	if p == "" {
		return "unset"
	}
	return p
}
