package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// helmOutput is what helm template renders for many charts: namespaced
// objects without a namespace, since helm install sets it.
const helmOutput = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: controller}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: rb}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: cluster-scoped}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: explicit, namespace: other}
`

func setStdin(t *testing.T, s string) {
	t.Helper()
	old := stdin
	stdin = strings.NewReader(s)
	t.Cleanup(func() { stdin = old })
}

func TestDefaultNamespace(t *testing.T) {
	for _, tt := range []struct{ flag, want string }{{"", "default"}, {"flux-system", "flux-system"}} {
		setStdin(t, helmOutput)
		inv, err := LoadFiles([]string{Stdin}, tt.flag)
		if err != nil {
			t.Fatal(err)
		}
		// Two objects had none; the PV is cluster-scoped and the ConfigMap
		// keeps its own.
		if inv.Unnamespaced != 2 || inv.ServiceAccounts[0].Namespace != tt.want || inv.RoleBindings[0].Namespace != tt.want {
			t.Fatalf("%q: got %d, %s, %s", tt.flag, inv.Unnamespaced, inv.ServiceAccounts[0].Namespace, inv.RoleBindings[0].Namespace)
		}
	}
	// Bindings from files are located under the namespace they got.
	p := filepath.Join(t.TempDir(), "chart.yaml")
	if err := os.WriteFile(p, []byte(helmOutput), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := LoadFiles([]string{p}, "flux-system")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := inv.BindingSource("RoleBinding flux-system/rb"); !ok {
		t.Fatal("binding not located under the default namespace")
	}
}

func TestStdin(t *testing.T) {
	setStdin(t, helmOutput)
	inv, err := LoadFiles([]string{Stdin}, "")
	if err != nil {
		t.Fatal(err)
	}
	// Nothing to point at for code scanning.
	if len(inv.sources) != 0 || len(inv.ServiceAccounts) != 1 {
		t.Fatalf("got %+v", inv.sources)
	}
	if _, err := LoadFiles([]string{Stdin, Stdin}, ""); err == nil || !strings.Contains(err.Error(), "only once") {
		t.Fatalf("twice: %v", err)
	}
	setStdin(t, "kind: [")
	if _, err := LoadFiles([]string{Stdin}, ""); err == nil || !strings.Contains(err.Error(), "-: document 1") {
		t.Fatalf("bad input: %v", err)
	}
	old := maxManifestBytes
	maxManifestBytes = 10
	defer func() { maxManifestBytes = old }()
	setStdin(t, strings.Repeat("#", 11))
	if _, err := LoadFiles([]string{Stdin}, ""); err == nil || !strings.Contains(err.Error(), "standard input: file is larger") {
		t.Fatalf("too large: %v", err)
	}
	old2 := stdin
	stdin = failingReader{}
	defer func() { stdin = old2 }()
	if _, err := LoadFiles([]string{Stdin}, ""); err == nil {
		t.Fatal("read error not returned")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("broken pipe") }
