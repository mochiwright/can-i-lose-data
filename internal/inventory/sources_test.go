package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBindingSources(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	yamlFile := write("rbac.yaml", `# leading comment
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: a, namespace: shop}
--- # a separator with a comment

# a comment before the content
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: rb, namespace: shop}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
---
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: no-ns}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
---
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: in-list}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: in-list}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
`)
	jsonFile := write("crb.json", `
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
   "metadata": {"name": "from-json"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"}}`)
	inv, err := LoadFiles([]string{dir}, "")
	if err != nil {
		t.Fatal(err)
	}
	for binding, want := range map[string]Source{
		"RoleBinding shop/rb":          {yamlFile, 9},
		"RoleBinding default/no-ns":    {yamlFile, 15},
		"ClusterRoleBinding in-list":   {yamlFile, 20}, // the first definition
		"ClusterRoleBinding from-json": {jsonFile, 1},
	} {
		got, ok := inv.BindingSource(binding)
		if !ok || got != want {
			t.Errorf("%s: got %+v %v, want %+v", binding, got, ok, want)
		}
	}
	if _, ok := inv.BindingSource("ServiceAccount shop/a"); ok {
		t.Error("only bindings are located")
	}
	// Inventories built without files have no locations.
	if _, ok := New().BindingSource("RoleBinding shop/rb"); ok {
		t.Error("an empty inventory has a location")
	}
}

func TestBindingSourcesSkipUnreadableDocuments(t *testing.T) {
	inv := New()
	// The manifest loader rejects this, but locating must not panic.
	inv.recordSources("x.yaml", []byte("kind: [unclosed\n---\nkind: ClusterRoleBinding\nmetadata: {name: ok}\n"))
	if got, ok := inv.BindingSource("ClusterRoleBinding ok"); !ok || got.Line != 3 {
		t.Fatalf("got %+v %v", got, ok)
	}
	inv.recordSources("y.json", []byte("[1, 2]"))
	inv.recordSources("z.yaml", nil)
}
