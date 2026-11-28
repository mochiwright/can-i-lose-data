package analyze

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mokshitha-y/can-i-lose-data/internal/inventory"
	"github.com/mokshitha-y/can-i-lose-data/internal/rbac"
)

var agent = rbac.ForServiceAccount("shop", "agent")

// claim returns a bound claim shop/data and its volume.
func claim(policy string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: shop}
spec: {volumeName: pv-data}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-data}
spec: {persistentVolumeReclaimPolicy: %q}
`, policy)
}

// grant binds the agent to a ClusterRole with the given rules, either in its
// namespace ("rb") or cluster-wide ("crb").
func grant(scope string, rules ...string) string {
	role := fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: test-%s}
rules:
`, scope)
	for _, r := range rules {
		role += "- " + r + "\n"
	}
	if scope == "crb" {
		return role + `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: test-crb}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: test-crb}
`
	}
	return role + `---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: test-rb, namespace: shop}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: test-rb}
`
}

func snapshot(name, contentPolicy string, ready bool) string {
	return fmt.Sprintf(`
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: %[1]s, namespace: shop}
spec: {source: {persistentVolumeClaimName: data}}
status: {boundVolumeSnapshotContentName: content-%[1]s, readyToUse: %[3]t}
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotContent
metadata: {name: content-%[1]s}
spec: {deletionPolicy: %[2]s}
`, name, contentPolicy, ready)
}

func deployment(name string) string {
	return fmt.Sprintf(`
apiVersion: apps/v1
kind: Deployment
metadata: {name: %s, namespace: shop}
`, name)
}

const podMountingData = `
apiVersion: v1
kind: Pod
metadata: {name: db-0, namespace: shop}
spec:
  volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]
  containers: [{name: c, image: x}]
`

const (
	delPVC      = `{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}`
	patchPV     = `{apiGroups: [""], resources: [persistentvolumes], verbs: [patch]}`
	delNS       = `{apiGroups: [""], resources: [namespaces], verbs: [delete]}`
	delSnap     = `{apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshots], verbs: [delete]}`
	patchCont   = `{apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshotcontents], verbs: [patch]}`
	delCont     = `{apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshotcontents], verbs: [delete]}`
	createPods  = `{apiGroups: [""], resources: [pods], verbs: [create]}`
	execPods    = `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`
	ephemeral   = `{apiGroups: [""], resources: [pods/ephemeralcontainers], verbs: [patch]}`
	patchDeploy = `{apiGroups: [apps], resources: [deployments], verbs: [patch]}`
	createCron  = `{apiGroups: [batch], resources: [cronjobs], verbs: [create]}`
	delSTS      = `{apiGroups: [apps], resources: [statefulsets], verbs: [delete]}`
	readAll     = `{apiGroups: ["*"], resources: ["*"], verbs: [get, list, watch]}`
)

func mustInventory(t *testing.T, docs ...string) *inventory.Inventory {
	t.Helper()
	inv := inventory.New()
	if err := inv.AddManifests([]byte(strings.Join(docs, "\n---\n"))); err != nil {
		t.Fatal(err)
	}
	return inv
}

func run(t *testing.T, docs ...string) Result {
	t.Helper()
	res, err := Run(mustInventory(t, docs...), agent, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func only(t *testing.T, res Result) Finding {
	t.Helper()
	if len(res.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	return res.Findings[0]
}

func kinds(f Finding) []string {
	var out []string
	for _, v := range f.Vectors {
		out = append(out, v.Kind)
	}
	return out
}

func TestVerdicts(t *testing.T) {
	tests := []struct {
		name  string
		docs  []string
		want  Verdict
		kinds []string
	}{
		{"no permissions", []string{claim("Delete")}, Safe, nil},
		{"read-only", []string{claim("Delete"), grant("crb", readAll)}, Safe, nil},
		{"delete pvc, Delete policy, no snapshot", []string{claim("Delete"), grant("rb", delPVC)}, Unrecoverable, []string{"delete-pvc"}},
		{"delete pvc, Retain policy", []string{claim("Retain"), grant("rb", delPVC)}, Recoverable, []string{"delete-pvc"}},
		{"delete pvc, Retain policy, can patch pv", []string{claim("Retain"), grant("crb", delPVC, patchPV)}, Unrecoverable, []string{"delete-pvc", "release-pv"}},
		{"patch pv alone releases and deletes the disk", []string{claim("Retain"), grant("crb", patchPV)}, Unrecoverable, []string{"release-pv"}},
		{"patch pv alone, Retain snapshot survives", []string{claim("Retain"), snapshot("s1", "Retain", true), grant("crb", patchPV)}, Recoverable, []string{"release-pv"}},
		{"delete pvc in other namespace only", []string{claim("Delete"),
			strings.Replace(grant("rb", delPVC), "namespace: shop}\nsubjects", "namespace: other}\nsubjects", 1)}, Safe, nil},
		{"delete namespace via rolebinding", []string{claim("Delete"), grant("rb", delNS)}, Unrecoverable, []string{"delete-namespace"}},
		{"snapshot Retain survives delete", []string{claim("Delete"), snapshot("s1", "Retain", true), grant("rb", delPVC, delSnap)}, Recoverable, []string{"delete-pvc"}},
		{"snapshot Delete is destroyed", []string{claim("Delete"), snapshot("s1", "Delete", true), grant("rb", delPVC, delSnap)}, Unrecoverable, []string{"delete-pvc"}},
		{"snapshot Delete but cannot delete it", []string{claim("Delete"), snapshot("s1", "Delete", true), grant("rb", delPVC)}, Recoverable, []string{"delete-pvc"}},
		{"snapshot Retain, can patch content and delete snapshot", []string{claim("Delete"), snapshot("s1", "Retain", true), grant("crb", delPVC, delSnap, patchCont)}, Unrecoverable, []string{"delete-pvc"}},
		{"snapshot Retain, can patch content but not delete", []string{claim("Delete"), snapshot("s1", "Retain", true), grant("crb", delPVC, patchCont)}, Recoverable, []string{"delete-pvc"}},
		{"deleting a bound content alone keeps the snapshot", []string{claim("Delete"), snapshot("s1", "Delete", true), grant("crb", delPVC, delCont)}, Recoverable, []string{"delete-pvc"}},
		{"bound content: delete plus patch destroys it", []string{claim("Delete"), snapshot("s1", "Delete", true), grant("crb", delPVC, delCont, patchCont)}, Unrecoverable, []string{"delete-pvc"}},
		{"namespace delete also destroys Delete snapshots", []string{claim("Delete"), snapshot("s1", "Delete", true), grant("rb", delNS)}, Unrecoverable, []string{"delete-namespace"}},
		{"namespace delete keeps Retain snapshots", []string{claim("Delete"), snapshot("s1", "Retain", true), grant("rb", delNS)}, Recoverable, []string{"delete-namespace"}},
		{"snapshot not ready does not count", []string{claim("Delete"), snapshot("s1", "Retain", false), grant("rb", delPVC)}, Unrecoverable, []string{"delete-pvc"}},
		{"one of two snapshots survives", []string{claim("Delete"), snapshot("a", "Delete", true), snapshot("b", "Retain", true), grant("rb", delPVC, delSnap)}, Recoverable, []string{"delete-pvc"}},
		{"create pods wipes even with Retain", []string{claim("Retain"), grant("rb", createPods)}, Unrecoverable, []string{"wipe-new-pod"}},
		{"create pods, Retain snapshot survives", []string{claim("Retain"), snapshot("s1", "Retain", true), grant("rb", createPods)}, Recoverable, []string{"wipe-new-pod"}},
		{"patch existing deployment wipes", []string{claim("Retain"), deployment("web"), grant("rb", patchDeploy)}, Unrecoverable, []string{"wipe-new-pod"}},
		{"patch deployment with none to patch", []string{claim("Retain"), grant("rb", patchDeploy)}, Safe, nil},
		{"patch deployment limited to its name", []string{claim("Retain"), deployment("web"),
			grant("rb", `{apiGroups: [apps], resources: [deployments], verbs: [patch], resourceNames: [web]}`)}, Unrecoverable, []string{"wipe-new-pod"}},
		{"patch deployment limited to another name", []string{claim("Retain"), deployment("web"),
			grant("rb", `{apiGroups: [apps], resources: [deployments], verbs: [patch], resourceNames: [api]}`)}, Safe, nil},
		{"Recycle erases the volume", []string{claim("Recycle"), grant("rb", delPVC)}, Unrecoverable, []string{"delete-pvc"}},
		{"patch mounting pod image", []string{claim("Retain"), podMountingData, grant("rb", `{apiGroups: [""], resources: [pods], verbs: [patch]}`)}, Unrecoverable, []string{"wipe-pod-image"}},
		{"get pods/exec (websocket exec)", []string{claim("Retain"), podMountingData, grant("rb", `{apiGroups: [""], resources: [pods/exec], verbs: [get]}`)}, Unrecoverable, []string{"wipe-exec"}},
		{"attach to mounting pod", []string{claim("Retain"), podMountingData, grant("rb", `{apiGroups: [""], resources: [pods/attach], verbs: [create]}`)}, Unrecoverable, []string{"wipe-attach"}},
		{"deletecollection limited by name grants nothing", []string{claim("Delete"),
			grant("rb", `{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [deletecollection], resourceNames: [data]}`)}, Safe, nil},
		{"create cronjob wipes", []string{claim("Retain"), grant("rb", createCron)}, Unrecoverable, []string{"wipe-new-pod"}},
		{"exec into mounting pod", []string{claim("Retain"), podMountingData, grant("rb", execPods)}, Unrecoverable, []string{"wipe-exec"}},
		{"exec but no pod mounts the claim", []string{claim("Retain"), grant("rb", execPods)}, Safe, nil},
		{"ephemeral containers on mounting pod", []string{claim("Retain"), podMountingData, grant("rb", ephemeral)}, Unrecoverable, []string{"wipe-ephemeral-container"}},
		{"cluster admin", []string{claim("Delete"), podMountingData, snapshot("s1", "Delete", true),
			grant("crb", `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`)}, Unrecoverable,
			[]string{"delete-pvc", "delete-namespace", "forge-owner", "release-pv", "wipe-new-pod", "wipe-exec"}},
		{"unset reclaim policy defaults to Retain", []string{claim(""), grant("rb", delPVC)}, Recoverable, []string{"delete-pvc"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
			if got := kinds(f); !slices.Equal(got, tt.kinds) {
				t.Fatalf("vectors %v, want %v", got, tt.kinds)
			}
			if f.Verdict != Safe && len(f.Recovery) == 0 {
				t.Fatalf("non-safe findings must explain their protection or lack of it: %+v", f)
			}
		})
	}
}

func TestSnapshotOfOtherClaimIsIgnored(t *testing.T) {
	other := strings.Replace(snapshot("s1", "Retain", true), "persistentVolumeClaimName: data", "persistentVolumeClaimName: logs", 1)
	f := only(t, run(t, claim("Delete"), other, grant("rb", delPVC)))
	if f.Verdict != Unrecoverable {
		t.Fatalf("got %s", f.Verdict)
	}
}

func TestUnboundClaimIsSafe(t *testing.T) {
	f := only(t, run(t, `
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: shop}
spec: {}
`, grant("crb", `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`)))
	if f.Verdict != Safe || len(f.Vectors) != 0 {
		t.Fatalf("got %+v", f)
	}
}

func TestMissingPVIsTreatedAsDelete(t *testing.T) {
	f := only(t, run(t, `
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: shop}
spec: {volumeName: gone}
`, grant("rb", delPVC)))
	if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[1], "was not found") {
		t.Fatalf("got %+v", f)
	}
}

func TestStatefulSetRetentionPolicy(t *testing.T) {
	sts := func(whenDeleted string) string {
		return fmt.Sprintf(`
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec:
  persistentVolumeClaimRetentionPolicy: {whenDeleted: %s}
  volumeClaimTemplates: [{metadata: {name: data}}]
`, whenDeleted)
	}
	stsClaim := strings.Replace(claim("Delete"), "name: data, namespace", "name: data-db-0, namespace", 1)
	f := only(t, run(t, stsClaim, sts("Delete"), grant("rb", delSTS)))
	if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"delete-statefulset"}) {
		t.Fatalf("Delete policy: got %+v", f)
	}
	f = only(t, run(t, stsClaim, sts("Retain"), grant("rb", delSTS)))
	if f.Verdict != Safe {
		t.Fatalf("Retain policy: got %+v", f)
	}
	notOrdinal := strings.Replace(stsClaim, "data-db-0", "data-db-x", 1)
	f = only(t, run(t, notOrdinal, sts("Delete"), grant("rb", delSTS)))
	if f.Verdict != Safe {
		t.Fatalf("non-ordinal name must not match: got %+v", f)
	}
	owned := strings.Replace(stsClaim, "name: data-db-0, namespace: shop}",
		"name: other, namespace: shop, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: db, uid: u}]}", 1)
	f = only(t, run(t, owned, sts("Delete"), grant("rb", delSTS)))
	if f.Verdict != Unrecoverable {
		t.Fatalf("ownerReference must match: got %+v", f)
	}
}

func TestProofPathNamesTheGrant(t *testing.T) {
	f := only(t, run(t, claim("Delete"), grant("rb", delPVC)))
	step := f.Vectors[0].Steps[0]
	want := "serviceaccount shop/agent can delete persistentvolumeclaims in shop (RoleBinding shop/test-rb -> ClusterRole test-rb)"
	if step != want {
		t.Fatalf("got  %q\nwant %q", step, want)
	}
	if f.Recovery[0] != "no snapshot of this volume exists" {
		t.Fatalf("got %q", f.Recovery[0])
	}
}

func TestNamespaceFilterAndSorting(t *testing.T) {
	second := strings.NewReplacer("name: data, namespace: shop", "name: logs, namespace: web", "pv-data", "pv-logs").Replace(claim("Delete"))
	docs := []string{claim("Delete"), second, grant("crb", delPVC)}
	res := run(t, docs...)
	if len(res.Findings) != 2 || res.Findings[0].Namespace != "shop" || res.Findings[1].Namespace != "web" {
		t.Fatalf("sorting: %+v", res.Findings)
	}
	inv := inventory.New()
	if err := inv.AddManifests([]byte(strings.Join(docs, "\n---\n"))); err != nil {
		t.Fatal(err)
	}
	filtered, err := Run(inv, agent, Options{Namespaces: []string{"web"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Findings) != 1 || filtered.Findings[0].Name != "logs" {
		t.Fatalf("filter: %+v", filtered.Findings)
	}
}

func TestWorstAndParseVerdict(t *testing.T) {
	r := Result{Findings: []Finding{{Verdict: Safe}, {Verdict: Recoverable}}}
	if r.Worst() != Recoverable || (Result{}).Worst() != Safe {
		t.Fatal("Worst")
	}
	for _, s := range []string{"safe", "RECOVERABLE", "Unrecoverable"} {
		if _, err := ParseVerdict(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ParseVerdict("bad"); err == nil {
		t.Fatal("expected error")
	}
	if Verdict(9).String() != "Verdict(9)" {
		t.Fatal("String")
	}
}

func FuzzRun(f *testing.F) {
	f.Add(claim("Delete") + "\n---\n" + grant("rb", delPVC) + "\n---\n" + snapshot("s", "Retain", true))
	f.Add(claim("Retain") + "\n---\n" + podMountingData + "\n---\n" + grant("crb", execPods, patchPV))
	f.Fuzz(func(t *testing.T, manifests string) {
		inv := inventory.New()
		if err := inv.AddManifests([]byte(manifests)); err != nil {
			return
		}
		res, err := Run(inv, agent, Options{})
		if err != nil {
			return
		}
		for _, fd := range res.Findings {
			if fd.Verdict != Safe && len(fd.Vectors) == 0 {
				t.Fatalf("non-safe finding without vectors: %+v", fd)
			}
		}
	})
}

func TestStatefulSetScaleDown(t *testing.T) {
	sts := `
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec:
  persistentVolumeClaimRetentionPolicy: {whenDeleted: Retain, whenScaled: Delete}
  volumeClaimTemplates: [{metadata: {name: data}}]
`
	stsClaim := strings.Replace(claim("Delete"), "name: data, namespace", "name: data-db-0, namespace", 1)
	for _, r := range []string{
		`{apiGroups: [apps], resources: [statefulsets/scale], verbs: [patch]}`,
		`{apiGroups: [apps], resources: [statefulsets], verbs: [update], resourceNames: [db]}`,
	} {
		f := only(t, run(t, stsClaim, sts, grant("rb", r)))
		if f.Verdict != Unrecoverable || !slices.Contains(kinds(f), "scale-statefulset") {
			t.Fatalf("%s: got %+v", r, f)
		}
	}
	retained := strings.Replace(sts, "whenScaled: Delete", "whenScaled: Retain", 1)
	f := only(t, run(t, stsClaim, retained, grant("rb", `{apiGroups: [apps], resources: [statefulsets/scale], verbs: [patch]}`)))
	if f.Verdict != Safe {
		t.Fatalf("whenScaled Retain: got %+v", f)
	}
}

func TestOwnerGarbageCollection(t *testing.T) {
	owned := strings.Replace(claim("Delete"), "name: data, namespace: shop}",
		"name: data, namespace: shop, ownerReferences: [{apiVersion: db.example.com/v1, kind: PostgresCluster, name: main, uid: u}]}", 1)
	f := only(t, run(t, owned, grant("rb", `{apiGroups: [db.example.com], resources: [postgresclusters], verbs: [delete]}`)))
	if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"delete-owner"}) {
		t.Fatalf("got %+v", f)
	}
	if !strings.Contains(f.Vectors[0].Steps[0], "PostgresCluster main owns the claim") || !strings.Contains(f.Vectors[0].Steps[0], "guessed") {
		t.Fatalf("step: %q", f.Vectors[0].Steps[0])
	}
	f = only(t, run(t, owned, grant("rb", `{apiGroups: [db.example.com], resources: [postgresclusters], verbs: [get]}`)))
	if f.Verdict != Safe {
		t.Fatalf("no delete: got %+v", f)
	}
}

func TestStatefulSetOwnerReferenceIsNotDoubleCounted(t *testing.T) {
	sts := `
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec:
  persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete}
  volumeClaimTemplates: [{metadata: {name: data}}]
`
	owned := strings.Replace(claim("Delete"), "name: data, namespace: shop}",
		"name: data-db-0, namespace: shop, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: db, uid: u}]}", 1)
	f := only(t, run(t, owned, sts, grant("rb", delSTS)))
	if !slices.Equal(kinds(f), []string{"delete-statefulset"}) {
		t.Fatalf("got %v", kinds(f))
	}
}

func TestResourceFor(t *testing.T) {
	tests := []struct {
		group, kind, want string
		guessed           bool
	}{
		{"apps", "StatefulSet", "statefulsets", false},
		{"batch", "CronJob", "cronjobs", false},
		{"x.io", "PostgresCluster", "postgresclusters", true},
		{"x.io", "Policy", "policies", true},
		{"x.io", "Gateway", "gateways", true},
		{"x.io", "Ingress", "ingresses", true},
		{"x.io", "Box", "boxes", true},
	}
	for _, tt := range tests {
		got, guessed := resourceFor(tt.group, tt.kind)
		if got != tt.want || guessed != tt.guessed {
			t.Errorf("%s/%s: got %s %v", tt.group, tt.kind, got, guessed)
		}
	}
}
