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

// Finding kinds.
const (
	KindClaim  = "claim"  // a PersistentVolumeClaim
	KindVolume = "volume" // a released PersistentVolume that still holds data
)

// Finding is the result for one claim, or for one released volume.
type Finding struct {
	Kind      string
	Namespace string // for a volume, the namespace of the claim it had
	Name      string
	// Detail says more about the object, for released volumes.
	Detail  string
	Verdict Verdict
	Vectors []Vector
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
	for _, name := range sortedPVNames(inv.PVs) {
		pv := inv.PVs[name]
		if !retainedData(pv) {
			continue
		}
		ns := ""
		if pv.Spec.ClaimRef != nil {
			ns = pv.Spec.ClaimRef.Namespace
		}
		if len(opts.Namespaces) > 0 && !slices.Contains(opts.Namespaces, ns) {
			continue
		}
		res.Findings = append(res.Findings, a.volume(pv))
	}
	sort.Slice(res.Findings, func(i, j int) bool {
		fi, fj := res.Findings[i], res.Findings[j]
		if fi.Verdict != fj.Verdict {
			return fi.Verdict > fj.Verdict
		}
		if fi.Kind != fj.Kind {
			return fi.Kind == KindClaim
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
	f := Finding{Kind: KindClaim, Namespace: pvc.Namespace, Name: pvc.Name}

	if pvc.Spec.VolumeName == "" {
		// An unbound claim has no volume, so there is no data to lose yet.
		f.Verdict = Safe
		f.Recovery = []string{"the claim is not bound to a volume, so it holds no data yet"}
		return f
	}

	pv, found := a.inv.PVs[pvc.Spec.VolumeName]
	rc := a.reclaimOf(pv, found, pvc.Spec.VolumeName)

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
		f.Vectors = append(f.Vectors, Vector{Kind: d.kind, Steps: append(d.steps, rc.steps...), Destroys: rc.destroys})
	}

	// Changing the PV can make the controller delete the disk directly. The
	// permission is checked by name, so this works even when the PV object
	// is not in the input.
	{
		if id, verb, g, ok := a.can(rbac.Request{Resource: "persistentvolumes", Name: pvc.Spec.VolumeName}, modifyVerbs...); ok {
			f.Vectors = append(f.Vectors, Vector{Kind: "release-pv", Destroys: true, Steps: steps(id,
				fmt.Sprintf("%s can %s persistentvolumes (%s)", id.Subject, verb, g[0]),
				fmt.Sprintf("setting reclaimPolicy Delete on PV %s and pointing its claimRef at another claim UID makes the PV controller treat the claim as gone and delete the disk", pvc.Spec.VolumeName),
			)})
		}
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

	a.decide(&f, rc, a.backupsFor(pvc.Namespace, pvc.Name, pv, found))
	return f
}

// reclaim says what deleting the claim does to the disk.
type reclaim struct {
	destroys bool
	steps    []string
}

func (a *analyzer) reclaimOf(pv corev1.PersistentVolume, found bool, volumeName string) reclaim {
	switch {
	case !found:
		return reclaim{true, []string{fmt.Sprintf("PV %s was not found, so its reclaimPolicy is unknown and treated as Delete", volumeName)}}
	case pv.Spec.PersistentVolumeReclaimPolicy == corev1.PersistentVolumeReclaimDelete:
		return reclaim{true, []string{fmt.Sprintf("PV %s has reclaimPolicy Delete, so the disk is deleted with the claim", pv.Name)}}
	case pv.Spec.PersistentVolumeReclaimPolicy == corev1.PersistentVolumeReclaimRecycle:
		return reclaim{true, []string{fmt.Sprintf("PV %s has reclaimPolicy Recycle, which erases the volume (rm -rf) when the claim is deleted", pv.Name)}}
	}
	policy := string(pv.Spec.PersistentVolumeReclaimPolicy)
	if policy == "" {
		policy = "Retain (unset; the API defaults it to Retain)"
	}
	if id, verb, g, ok := a.can(rbac.Request{Resource: "persistentvolumes", Name: pv.Name}, modifyVerbs...); ok {
		return reclaim{true, steps(id, fmt.Sprintf("PV %s has reclaimPolicy %s, but %s can %s persistentvolumes (%s) and switch it to Delete",
			pv.Name, policy, id.Subject, verb, g[0]))}
	}
	return reclaim{false, []string{fmt.Sprintf("PV %s has reclaimPolicy %s, so the disk is kept when the claim is deleted", pv.Name, policy)}}
}

// decide sets the verdict from the vectors and the backups.
func (a *analyzer) decide(f *Finding, rc reclaim, backups []backup) {
	if len(f.Vectors) == 0 {
		f.Verdict = Safe
		return
	}
	destroys := false
	for _, v := range f.Vectors {
		destroys = destroys || v.Destroys
	}
	if !destroys {
		f.Verdict = Recoverable
		f.Recovery = append(f.Recovery, rc.steps[len(rc.steps)-1])
		return
	}
	var kept, lost []string
	for _, b := range backups {
		if ok, why := a.backupSurvives(b); ok {
			kept = append(kept, why)
		} else {
			lost = append(lost, why)
		}
	}
	if len(kept) > 0 {
		f.Verdict = Recoverable
		f.Recovery = kept
		return
	}
	f.Verdict = Unrecoverable
	if len(lost) == 0 {
		lost = []string{"no snapshot of this volume exists"}
	}
	f.Recovery = lost
}

// retainedData reports whether a PV holds data that no claim uses any more
// but that was kept: a released or failed volume with reclaimPolicy Retain.
// These disks are what an admin restores from after a claim is deleted.
func retainedData(pv corev1.PersistentVolume) bool {
	phase := pv.Status.Phase
	if phase != corev1.VolumeReleased && phase != corev1.VolumeFailed {
		return false
	}
	p := pv.Spec.PersistentVolumeReclaimPolicy
	return p == corev1.PersistentVolumeReclaimRetain || p == ""
}

// volume analyses a released PV that still holds data.
func (a *analyzer) volume(pv corev1.PersistentVolume) Finding {
	f := Finding{Kind: KindVolume, Name: pv.Name, Detail: "released volume kept by reclaimPolicy Retain"}
	claimName := ""
	if ref := pv.Spec.ClaimRef; ref != nil {
		f.Namespace, claimName = ref.Namespace, ref.Name
		f.Detail = fmt.Sprintf("released volume of claim %s/%s, kept by reclaimPolicy Retain", ref.Namespace, ref.Name)
	}
	// The controller reclaims a released volume as soon as its policy is
	// Delete, so changing the PV is enough.
	if id, verb, g, ok := a.can(rbac.Request{Resource: "persistentvolumes", Name: pv.Name}, modifyVerbs...); ok {
		f.Vectors = append(f.Vectors, Vector{Kind: "patch-released-pv", Destroys: true, Steps: steps(id,
			fmt.Sprintf("%s can %s persistentvolumes (%s)", id.Subject, verb, g[0]),
			fmt.Sprintf("setting reclaimPolicy Delete on released PV %s makes the PV controller delete the disk at once", pv.Name),
		)})
	}
	if id, verb, g, ok := a.can(rbac.Request{Resource: "persistentvolumes", Name: pv.Name}, deleteVerbs...); ok {
		f.Vectors = append(f.Vectors, Vector{Kind: "delete-pv", Destroys: false, Steps: steps(id,
			fmt.Sprintf("%s can %s persistentvolumes (%s)", id.Subject, verb, g[0]),
			"with reclaimPolicy Retain the disk stays in the storage system, but Kubernetes no longer tracks it; only an admin can find and reattach it",
		)})
	}
	rc := reclaim{false, []string{fmt.Sprintf("PV %s has reclaimPolicy Retain, so deleting the PV object keeps the disk", pv.Name)}}
	a.decide(&f, rc, a.backupsFor(f.Namespace, claimName, pv, true))
	return f
}

func sortedPVNames(pvs map[string]corev1.PersistentVolume) []string {
	out := make([]string, 0, len(pvs))
	for n := range pvs {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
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

// groupSnapshotGroup is the API group of VolumeGroupSnapshots.
const groupSnapshotGroup = "groupsnapshot.storage.k8s.io"

// backup is a stored snapshot of a volume: a VolumeSnapshotContent, and the
// VolumeSnapshot bound to it if there is one.
type backup struct {
	content *inventory.SnapshotContent // nil when a VolumeSnapshot has none yet
	snap    *inventory.Snapshot
}

func (b backup) name() string {
	if b.snap != nil {
		return "VolumeSnapshot " + b.snap.Name
	}
	return "VolumeSnapshotContent " + b.content.Name
}

// backupsFor finds the snapshots of a volume. Contents are matched by the
// volume's CSI handle, which is exact; VolumeSnapshots are also matched by
// claim name, for contents that do not record the handle. A snapshot whose
// content was taken from a different volume, for example an older claim with
// the same name, is not a backup of this one.
func (a *analyzer) backupsFor(ns, claimName string, pv corev1.PersistentVolume, havePV bool) []backup {
	handle := ""
	if havePV && pv.Spec.CSI != nil {
		handle = pv.Spec.CSI.VolumeHandle
	}
	snapByContent := map[string]*inventory.Snapshot{}
	snapByName := map[string]*inventory.Snapshot{}
	for i := range a.inv.Snapshots {
		s := &a.inv.Snapshots[i]
		if s.ContentName != "" {
			snapByContent[s.ContentName] = s
		}
		snapByName[s.Namespace+"/"+s.Name] = s
	}
	boundSnap := func(c *inventory.SnapshotContent) *inventory.Snapshot {
		if s := snapByContent[c.Name]; s != nil {
			return s
		}
		if c.SnapshotName != "" {
			return snapByName[c.SnapshotNamespace+"/"+c.SnapshotName]
		}
		return nil
	}

	var out []backup
	seen := map[string]bool{}
	if handle != "" {
		for _, name := range sortedContentNames(a.inv.Contents) {
			c := a.inv.Contents[name]
			if c.VolumeHandle == handle {
				seen[name] = true
				out = append(out, backup{content: &c, snap: boundSnap(&c)})
			}
		}
	}
	var byName []backup
	for i := range a.inv.Snapshots {
		s := &a.inv.Snapshots[i]
		if s.Namespace != ns || s.SourcePVC != claimName || claimName == "" {
			continue
		}
		c, ok := a.inv.Contents[s.ContentName]
		if !ok {
			byName = append(byName, backup{snap: s})
			continue
		}
		if seen[c.Name] {
			continue
		}
		if handle != "" && c.VolumeHandle != "" && c.VolumeHandle != handle {
			continue // a snapshot of some other volume
		}
		byName = append(byName, backup{content: &c, snap: s})
	}
	sort.Slice(byName, func(i, j int) bool { return byName[i].snap.Name < byName[j].snap.Name })
	return append(out, byName...)
}

func sortedContentNames(m map[string]inventory.SnapshotContent) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// backupSurvives reports whether the stored data of a backup survives every
// identity the subject can act as, and why, in one line.
func (a *analyzer) backupSurvives(b backup) (bool, string) {
	if b.content == nil {
		if b.snap.ContentName == "" {
			return false, fmt.Sprintf("%s is not bound to a snapshot content yet", b.name())
		}
		return false, fmt.Sprintf("%s points to content %s, which was not found", b.name(), b.snap.ContentName)
	}
	c := b.content
	ready := false
	switch {
	case c.ReadyToUse != nil:
		ready = *c.ReadyToUse
	case b.snap != nil:
		ready = b.snap.ReadyToUse
	}
	if !ready {
		return false, fmt.Sprintf("%s is not ready to use", b.name())
	}

	contentReq := rbac.Request{Group: inventory.SnapshotGroup, Resource: "volumesnapshotcontents", Name: c.Name}
	modID, modVerb, modGrant, canModify := a.can(contentReq, modifyVerbs...)

	// How the stored snapshot can be made to go away.
	var how string
	if b.snap != nil && b.snap.GroupName != "" {
		// A member of a group snapshot cannot be deleted on its own, and its
		// stored snapshot goes only with the whole group.
		if id, verb, g, ok := a.can(rbac.Request{Group: groupSnapshotGroup, Resource: "volumegroupsnapshots", Namespace: b.snap.Namespace, Name: b.snap.GroupName}, deleteVerbs...); ok {
			how = fmt.Sprintf("%s can %s volumegroupsnapshots in %s (%s), and %s is part of group snapshot %s", label(id), verb, b.snap.Namespace, g[0], b.name(), b.snap.GroupName)
		} else if id, _, g, ok := a.can(rbac.Request{Resource: "namespaces", Namespace: b.snap.Namespace, Name: b.snap.Namespace}, "delete"); ok {
			how = fmt.Sprintf("%s can delete namespace %s (%s)", label(id), b.snap.Namespace, g[0])
		}
	} else if b.snap != nil {
		// A bound content is only deleted through its VolumeSnapshot, or when
		// it is marked as such (an annotation, which needs patch).
		if id, verb, g, ok := a.can(rbac.Request{Group: inventory.SnapshotGroup, Resource: "volumesnapshots", Namespace: b.snap.Namespace, Name: b.snap.Name}, deleteVerbs...); ok {
			how = fmt.Sprintf("%s can %s volumesnapshots in %s (%s)", label(id), verb, b.snap.Namespace, g[0])
		} else if id, _, g, ok := a.can(rbac.Request{Resource: "namespaces", Namespace: b.snap.Namespace, Name: b.snap.Namespace}, "delete"); ok {
			how = fmt.Sprintf("%s can delete namespace %s (%s)", label(id), b.snap.Namespace, g[0])
		} else if id, verb, g, ok := a.can(contentReq, deleteVerbs...); ok && canModify {
			how = fmt.Sprintf("%s can %s volumesnapshotcontents (%s) after marking it as being deleted, which %s can do with %s (%s)",
				label(id), verb, g[0], label(modID), modVerb, modGrant[0])
		}
	} else if id, verb, g, ok := a.can(contentReq, deleteVerbs...); ok {
		how = fmt.Sprintf("%s can %s volumesnapshotcontents (%s), and no VolumeSnapshot protects this content", label(id), verb, g[0])
	}

	root := a.c.ids[0].Subject
	if !strings.EqualFold(c.DeletionPolicy, "Retain") {
		if how != "" {
			return false, fmt.Sprintf("%s: %s, and its content %s has deletionPolicy %s, so the stored snapshot is deleted too",
				b.name(), how, c.Name, policyName(c.DeletionPolicy))
		}
		return true, fmt.Sprintf("%s is ready and %s cannot delete it", b.name(), root)
	}
	if how != "" && canModify {
		return false, fmt.Sprintf("%s: its content %s has deletionPolicy Retain, but %s can %s volumesnapshotcontents (%s) to switch it to Delete, and %s",
			b.name(), c.Name, label(modID), modVerb, modGrant[0], how)
	}
	return true, fmt.Sprintf("%s is ready and its content %s has deletionPolicy Retain", b.name(), c.Name)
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
