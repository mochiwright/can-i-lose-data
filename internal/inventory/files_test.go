package inventory

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddManifestsKinds(t *testing.T) {
	inv := New()
	err := inv.AddManifests([]byte(`
---
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
# a comment-only document is fine
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: no-namespace}
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: PersistentVolume
  metadata: {name: pv1}
  spec: {persistentVolumeReclaimPolicy: Retain}
- apiVersion: apps/v1
  kind: StatefulSet
  metadata: {name: db, namespace: shop}
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: s1, namespace: shop}
spec: {source: {persistentVolumeClaimName: data}}
status: {boundVolumeSnapshotContentName: c1, readyToUse: true}
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotContent
metadata: {name: c1}
spec: {deletionPolicy: Retain}
---
apiVersion: example.com/v1
kind: Unknown
metadata: {name: ignored}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: crb}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: x}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Namespaces) != 1 || len(inv.PVCs) != 1 || len(inv.PVs) != 1 || len(inv.StatefulSets) != 1 ||
		len(inv.Snapshots) != 1 || len(inv.Contents) != 1 || len(inv.ClusterRoleBindings) != 1 {
		t.Fatalf("unexpected counts: %+v", inv)
	}
	if inv.PVCs[0].Namespace != "default" {
		t.Errorf("namespaced object without namespace should default to \"default\", got %q", inv.PVCs[0].Namespace)
	}
	if inv.ClusterRoleBindings[0].Namespace != "" {
		t.Errorf("cluster-scoped object must not get a namespace")
	}
	want := Snapshot{Namespace: "shop", Name: "s1", SourcePVC: "data", ContentName: "c1", ReadyToUse: true}
	if inv.Snapshots[0] != want {
		t.Errorf("snapshot: got %+v", inv.Snapshots[0])
	}
	if inv.Contents["c1"].DeletionPolicy != "Retain" {
		t.Errorf("content: got %+v", inv.Contents["c1"])
	}
}

func TestAddManifestsJSON(t *testing.T) {
	inv := New()
	if err := inv.AddManifests([]byte(`{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv1"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, ok := inv.PVs["pv1"]; !ok {
		t.Fatal("JSON PV not loaded")
	}
}

func TestAddManifestsErrors(t *testing.T) {
	tests := map[string]string{
		"invalid yaml":     "kind: [unclosed",
		"no kind":          "apiVersion: v1\nmetadata: {name: x}",
		"no name":          "apiVersion: v1\nkind: Pod\nmetadata: {}",
		"wrong field type": "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: x}\nspec: {persistentVolumeReclaimPolicy: [1]}",
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if err := New().AddManifests([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: a}\n")
	write("nested/b.yml", "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: b}\n")
	write("c.json", `{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"c"}}`)
	write("README.md", "not a manifest")

	inv, err := LoadFiles([]string{dir}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.PVs) != 3 {
		t.Fatalf("want 3 PVs, got %d", len(inv.PVs))
	}

	if _, err := LoadFiles([]string{filepath.Join(dir, "missing")}, ""); err == nil {
		t.Fatal("missing path must fail")
	}
	empty := t.TempDir()
	if _, err := LoadFiles([]string{empty}, ""); err == nil || !strings.Contains(err.Error(), "no .yaml") {
		t.Fatalf("empty dir: got %v", err)
	}
	write("bad.yaml", "kind: [")
	if _, err := LoadFiles([]string{dir}, ""); err == nil || !strings.Contains(err.Error(), "bad.yaml") {
		t.Fatalf("error must name the file, got %v", err)
	}
}

func FuzzAddManifests(f *testing.F) {
	f.Add([]byte("apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: a}\nspec: {volumeName: b}"))
	f.Add([]byte("apiVersion: v1\nkind: List\nitems: [{apiVersion: v1, kind: Pod, metadata: {name: p}}]"))
	f.Add([]byte(`{"apiVersion":"snapshot.storage.k8s.io/v1","kind":"VolumeSnapshot","metadata":{"name":"s"},"status":{"readyToUse":"yes"}}`))
	f.Add([]byte("---\n---\n"))
	f.Add([]byte("# c\n--- # c\nkind: RoleBinding\nmetadata: {name: b}\n---\nkind: List\nitems: [{kind: ClusterRoleBinding, metadata: {name: c}}]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Neither may panic, and every location is a line of the input.
		inv := New()
		_ = inv.AddManifests(data)
		inv.recordSources("f.yaml", data)
		lines := bytes.Count(data, []byte("\n")) + 1
		for k, src := range inv.sources {
			if src.Line < 1 || src.Line > lines {
				t.Fatalf("%s is on line %d of a %d-line input", k, src.Line, lines)
			}
		}
	})
}

func TestServiceAccountsAndTokenSecrets(t *testing.T) {
	inv := New()
	err := inv.AddManifests([]byte(`
apiVersion: v1
kind: ServiceAccount
metadata: {name: deployer, namespace: ci}
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata: {name: deployer-token, namespace: ci, annotations: {kubernetes.io/service-account.name: deployer}}
data: {token: c2VjcmV0}
---
apiVersion: v1
kind: Secret
type: Opaque
metadata: {name: db-password, namespace: ci}
data: {password: c2VjcmV0}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.ServiceAccounts) != 1 || inv.ServiceAccounts[0].Name != "deployer" {
		t.Fatalf("service accounts: %+v", inv.ServiceAccounts)
	}
	want := []TokenSecret{{Namespace: "ci", Name: "deployer-token", ServiceAccount: "deployer"}}
	if len(inv.TokenSecrets) != 1 || inv.TokenSecrets[0] != want[0] {
		t.Fatalf("token secrets: %+v", inv.TokenSecrets)
	}
	// TokenSecret has no field for secret data, so nothing else to check:
	// the type itself guarantees tokens are never kept.
}
