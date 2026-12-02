package analyze

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// csiClaim is claim shop/data on a CSI volume with the given handle.
func csiClaim(policy, handle string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: shop}
spec: {volumeName: pv-data}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-data}
spec:
  persistentVolumeReclaimPolicy: %s
  csi: {driver: hostpath.csi.k8s.io, volumeHandle: %s}
`, policy, handle)
}

// content is a VolumeSnapshotContent. snap is "" for an unbound content.
func content(name, policy, handle, snap string, ready bool) string {
	ref := ""
	if snap != "" {
		ref = fmt.Sprintf("volumeSnapshotRef: {namespace: shop, name: %s}", snap)
	}
	return fmt.Sprintf(`
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotContent
metadata: {name: %s}
spec: {deletionPolicy: %s, source: {volumeHandle: %s}, %s}
status: {readyToUse: %t}
`, name, policy, handle, ref, ready)
}

func volumeSnapshot(name, claimName, contentName string) string {
	return fmt.Sprintf(`
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: %s, namespace: shop}
spec: {source: {persistentVolumeClaimName: %s}}
status: {boundVolumeSnapshotContentName: %s, readyToUse: true}
`, name, claimName, contentName)
}

func TestSnapshotMatchingByVolumeHandle(t *testing.T) {
	tests := []struct {
		name string
		docs []string
		want Verdict
	}{
		{"same handle, Retain: a backup",
			[]string{csiClaim("Delete", "vol-1"), volumeSnapshot("s1", "data", "c1"), content("c1", "Retain", "vol-1", "s1", true), grant("rb", delPVC)}, Recoverable},
		{"same claim name but another volume: not a backup",
			[]string{csiClaim("Delete", "vol-2"), volumeSnapshot("s1", "data", "c1"), content("c1", "Retain", "vol-1", "s1", true), grant("rb", delPVC)}, Unrecoverable},
		{"content without a VolumeSnapshot, matched by handle: a backup",
			[]string{csiClaim("Delete", "vol-1"), content("c1", "Retain", "vol-1", "", true), grant("rb", delPVC)}, Recoverable},
		{"unbound Delete content that the subject can delete",
			[]string{csiClaim("Delete", "vol-1"), content("c1", "Delete", "vol-1", "", true), grant("crb", delPVC, delCont)}, Unrecoverable},
		{"unbound Delete content that the subject cannot delete",
			[]string{csiClaim("Delete", "vol-1"), content("c1", "Delete", "vol-1", "", true), grant("rb", delPVC)}, Recoverable},
		{"content not ready",
			[]string{csiClaim("Delete", "vol-1"), content("c1", "Retain", "vol-1", "", false), grant("rb", delPVC)}, Unrecoverable},
		{"content without the handle falls back to the claim name",
			[]string{csiClaim("Delete", "vol-1"), volumeSnapshot("s1", "data", "c1"), content("c1", "Retain", "", "s1", true), grant("rb", delPVC)}, Recoverable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
		})
	}
}

const releasedPV = `
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-old}
spec:
  persistentVolumeReclaimPolicy: Retain
  claimRef: {namespace: shop, name: old-db}
  csi: {driver: hostpath.csi.k8s.io, volumeHandle: vol-old}
status: {phase: Released}
`

func TestReleasedVolumes(t *testing.T) {
	findVolume := func(res Result) Finding {
		t.Helper()
		for _, f := range res.Findings {
			if f.Kind == KindVolume {
				return f
			}
		}
		t.Fatalf("no volume finding in %+v", res.Findings)
		return Finding{}
	}
	t.Run("patching a released Retain PV deletes it", func(t *testing.T) {
		f := findVolume(run(t, releasedPV, grant("crb", patchPV)))
		if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"patch-released-pv"}) || f.Namespace != "shop" {
			t.Fatalf("got %+v", f)
		}
		if !strings.Contains(f.Detail, "claim shop/old-db") {
			t.Fatalf("detail: %q", f.Detail)
		}
	})
	t.Run("deleting the PV object keeps the disk", func(t *testing.T) {
		f := findVolume(run(t, releasedPV, grant("crb", `{apiGroups: [""], resources: [persistentvolumes], verbs: [delete]}`)))
		if f.Verdict != Recoverable || !slices.Equal(kinds(f), []string{"delete-pv"}) {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("a snapshot of the released disk saves it", func(t *testing.T) {
		f := findVolume(run(t, releasedPV, content("c-old", "Retain", "vol-old", "", true), grant("crb", patchPV)))
		if f.Verdict != Recoverable {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("no access: safe", func(t *testing.T) {
		if f := findVolume(run(t, releasedPV)); f.Verdict != Safe {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("bound, available and Delete-policy volumes are not reported", func(t *testing.T) {
		for _, phase := range []string{"Bound", "Available"} {
			res := run(t, strings.Replace(releasedPV, "phase: Released", "phase: "+phase, 1), grant("crb", patchPV))
			if len(res.Findings) != 0 {
				t.Fatalf("%s: got %+v", phase, res.Findings)
			}
		}
		res := run(t, strings.Replace(releasedPV, "Retain", "Delete", 1), grant("crb", patchPV))
		if len(res.Findings) != 0 {
			t.Fatalf("Delete policy: got %+v", res.Findings)
		}
	})
	t.Run("namespace filter uses the old claim's namespace", func(t *testing.T) {
		inv := mustInventory(t, releasedPV, grant("crb", patchPV))
		res, err := Run(inv, agent, Options{Namespaces: []string{"web"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 0 {
			t.Fatalf("got %+v", res.Findings)
		}
	})
}

func TestReleasePVWithoutThePVObject(t *testing.T) {
	missingPV := `
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: shop}
spec: {volumeName: pv-missing}
`
	f := only(t, run(t, missingPV, grant("crb", `{apiGroups: [""], resources: [persistentvolumes], verbs: [patch], resourceNames: [pv-missing]}`)))
	if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"release-pv"}) {
		t.Fatalf("got %+v", f)
	}
}

func TestGroupSnapshotMembers(t *testing.T) {
	member := strings.Replace(volumeSnapshot("s1", "data", "c1"), "readyToUse: true}", "readyToUse: true, volumeGroupSnapshotName: nightly}", 1)
	docs := func(rules ...string) []string {
		return []string{csiClaim("Delete", "vol-1"), member, content("c1", "Delete", "vol-1", "s1", true), grant("rb", append([]string{delPVC}, rules...)...)}
	}
	// Deleting a member snapshot is blocked while its group exists.
	if f := only(t, run(t, docs(delSnap)...)); f.Verdict != Recoverable {
		t.Fatalf("member delete: got %+v", f)
	}
	// Deleting the group destroys the members' stored snapshots.
	delGroup := `{apiGroups: [groupsnapshot.storage.k8s.io], resources: [volumegroupsnapshots], verbs: [delete]}`
	f := only(t, run(t, docs(delGroup)...))
	if f.Verdict != Unrecoverable || !strings.Contains(f.Recovery[0], "part of group snapshot nightly") {
		t.Fatalf("group delete: got %+v", f)
	}
}

func TestOwnerChainsAndForgedOwners(t *testing.T) {
	// claim <- StatefulSet db <- PostgresCluster main (an operator resource).
	chain := `
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: shop
  ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: db, uid: u1}]
spec: {volumeName: pv-data}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-data}
spec: {persistentVolumeReclaimPolicy: Delete}
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
  namespace: shop
  ownerReferences: [{apiVersion: db.example.com/v1, kind: PostgresCluster, name: main, uid: u2}]
---
apiVersion: db.example.com/v1
kind: PostgresCluster
metadata: {name: main, namespace: shop}
`
	delCR := `{apiGroups: [db.example.com], resources: [postgresclusters], verbs: [delete]}`
	f := only(t, run(t, chain, grant("rb", delCR)))
	if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"delete-owner"}) {
		t.Fatalf("got %+v", f)
	}
	if !strings.Contains(f.Vectors[0].Steps[0], "PostgresCluster main owns the claim through StatefulSet db") {
		t.Fatalf("step: %q", f.Vectors[0].Steps[0])
	}

	// A cycle in owner references must not loop forever.
	cyclic := strings.Replace(chain, "kind: PostgresCluster\nmetadata: {name: main, namespace: shop}",
		"kind: PostgresCluster\nmetadata: {name: main, namespace: shop, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: db, uid: u1}]}", 1)
	if f := only(t, run(t, cyclic, grant("rb", delCR))); f.Verdict != Unrecoverable {
		t.Fatalf("cyclic: got %+v", f)
	}

	// patch on the claim is enough: a made-up owner gets it garbage-collected.
	patchPVC := `{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [patch], resourceNames: [data]}`
	f = only(t, run(t, claim("Delete"), grant("rb", patchPVC)))
	if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"forge-owner"}) {
		t.Fatalf("forge: got %+v", f)
	}
	// ...but with Retain the disk is kept.
	if f := only(t, run(t, claim("Retain"), grant("rb", patchPVC))); f.Verdict != Recoverable {
		t.Fatalf("forge with Retain: got %+v", f)
	}
	// Status-only access is not enough.
	status := `{apiGroups: [""], resources: [persistentvolumeclaims/status], verbs: [patch, update]}`
	if f := only(t, run(t, claim("Delete"), grant("rb", status))); f.Verdict != Safe {
		t.Fatalf("status only: got %+v", f)
	}
}

func TestGroupSnapshotMemberAndNamespaceDelete(t *testing.T) {
	member := strings.Replace(volumeSnapshot("s1", "data", "c1"), "readyToUse: true}", "readyToUse: true, volumeGroupSnapshotName: nightly}", 1)
	// Deleting the namespace deletes the group snapshot and its members.
	f := only(t, run(t, csiClaim("Delete", "vol-1"), member, content("c1", "Delete", "vol-1", "s1", true), grant("rb", delPVC, delNS)))
	if f.Verdict != Unrecoverable || !strings.Contains(strings.Join(f.Recovery, " "), "can delete namespace shop") {
		t.Fatalf("got %+v", f)
	}
}
