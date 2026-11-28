package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

const example = "../../examples/agent-incident"

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./cmd/... -update to create it)", err)
	}
	if got != string(want) {
		t.Fatalf("output differs from %s (run with -update if the change is intended)\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

func TestGoldenText(t *testing.T) {
	code, out, errOut := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent")
	if code != exitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	golden(t, "coding-agent.txt", out)
}

func TestGoldenJSON(t *testing.T) {
	code, out, errOut := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "--output", "json")
	if code != exitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["schemaVersion"] != float64(2) {
		t.Fatalf("schemaVersion: %v", parsed["schemaVersion"])
	}
	golden(t, "coding-agent.json", out)
}

func TestReadonlyAgentIsSafe(t *testing.T) {
	code, out, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/readonly-agent", "--fail-on", "recoverable")
	if code != exitOK || !strings.Contains(out, "0 unrecoverable, 0 recoverable, 3 safe") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestFailOn(t *testing.T) {
	tests := []struct {
		failOn string
		sa     string
		want   int
	}{
		{"unrecoverable", "prod/coding-agent", exitFindings},
		{"recoverable", "prod/coding-agent", exitFindings},
		{"never", "prod/coding-agent", exitOK},
		{"unrecoverable", "prod/readonly-agent", exitOK},
	}
	for _, tt := range tests {
		code, _, errOut := runCLI(t, "--from", example, "--serviceaccount", tt.sa, "--fail-on", tt.failOn)
		if code != tt.want {
			t.Errorf("--fail-on %s %s: exit %d, want %d (%s)", tt.failOn, tt.sa, code, tt.want, errOut)
		}
	}
}

func TestNamespaceFilter(t *testing.T) {
	code, out, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "--namespace", "staging")
	if code != exitOK || !strings.Contains(out, "of 1 claims") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := map[string][]string{
		"missing serviceaccount":  {"--from", example},
		"bad serviceaccount":      {"--from", example, "--serviceaccount", "nons"},
		"too many slashes":        {"--from", example, "--serviceaccount", "a/b/c"},
		"bad output":              {"--from", example, "--serviceaccount", "a/b", "--output", "yaml"},
		"bad fail-on":             {"--from", example, "--serviceaccount", "a/b", "--fail-on", "safe"},
		"from with kubeconfig":    {"--from", example, "--serviceaccount", "a/b", "--kubeconfig", "x"},
		"unknown flag":            {"--nope"},
		"extra argument":          {"--from", example, "--serviceaccount", "a/b", "extra"},
		"missing path":            {"--from", "does-not-exist", "--serviceaccount", "a/b"},
		"unreadable kubeconfig":   {"--serviceaccount", "a/b", "--kubeconfig", "does-not-exist"},
		"empty serviceaccount ns": {"--from", example, "--serviceaccount", "/b"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := runCLI(t, args...)
			if code != exitUsage {
				t.Fatalf("exit %d, want %d; stderr: %s", code, exitUsage, errOut)
			}
			if errOut == "" {
				t.Fatal("expected a message on stderr")
			}
		})
	}
}

func TestHelpAndVersion(t *testing.T) {
	if code, _, errOut := runCLI(t, "-h"); code != exitOK || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("help: exit %d", code)
	}
	if code, out, _ := runCLI(t, "--version"); code != exitOK || strings.TrimSpace(out) != "dev" {
		t.Fatalf("version: exit %d %q", code, out)
	}
}

func TestBuiltinRoles(t *testing.T) {
	dir := t.TempDir()
	manifest := `
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: shop}
spec: {volumeName: pv}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv}
spec: {persistentVolumeReclaimPolicy: Delete}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: agent-edit, namespace: shop}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
`
	if err := os.WriteFile(filepath.Join(dir, "m.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "--from", dir, "--serviceaccount", "shop/agent")
	if code != exitFindings || !strings.Contains(out, "built-in role(s) edit") || !strings.Contains(out, "UNRECOVERABLE  shop/data") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "--from", dir, "--serviceaccount", "shop/agent", "--no-builtin-roles")
	if code != exitOK || !strings.Contains(out, "roles that were not found, so they grant nothing here: ClusterRole edit") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _, _ := runCLI(t, "--serviceaccount", "shop/agent", "--no-builtin-roles"); code != exitUsage {
		t.Fatalf("--no-builtin-roles without --from: exit %d", code)
	}
}

func TestSystemRolesAndVolumesInOutput(t *testing.T) {
	dir := t.TempDir()
	manifest := `
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-old}
spec: {persistentVolumeReclaimPolicy: Retain, claimRef: {namespace: shop, name: old}}
status: {phase: Released}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: binder}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:controller:persistent-volume-binder}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vendor}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:openshift:some-role}
`
	if err := os.WriteFile(filepath.Join(dir, "m.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "--from", dir, "--serviceaccount", "shop/agent")
	// The built-in persistent-volume-binder role can update PVs.
	if code != exitFindings || !strings.Contains(out, "UNRECOVERABLE  persistentvolume/pv-old") || !strings.Contains(out, "released volume of claim shop/old") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "system roles that were not found: ClusterRole system:openshift:some-role") || strings.Contains(out, "so they grant nothing here") {
		t.Fatalf("system role note:\n%s", out)
	}
	_, js, _ := runCLI(t, "--from", dir, "--serviceaccount", "shop/agent", "--output", "json")
	if !strings.Contains(js, `"kind": "volume"`) || !strings.Contains(js, `"detail": "released volume of claim shop/old`) {
		t.Fatalf("json:\n%s", js)
	}
}

func TestKubernetesVersion(t *testing.T) {
	for _, tt := range []struct {
		in        string
		ok, known bool
		err       bool
	}{
		{"", false, false, false}, {"1.35", true, true, false}, {"v1.36.2", true, true, false},
		{"1.34", false, true, false}, {"2.0", true, true, false}, {"1.35+", true, true, false},
		{"abc", false, false, true}, {"1", false, false, true},
	} {
		ok, known, err := atLeast(tt.in, 1, 35)
		if ok != tt.ok || known != tt.known || (err != nil) != tt.err {
			t.Errorf("%q: got %v %v %v", tt.in, ok, known, err)
		}
	}
	_, out, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent")
	if !strings.Contains(out, "Kubernetes version is unknown") {
		t.Fatalf("missing version note:\n%s", out)
	}
	_, out, _ = runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "--kubernetes-version", "1.35")
	if strings.Contains(out, "Kubernetes version is unknown") {
		t.Fatal("note shown although the version was given")
	}
	if code, _, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "--kubernetes-version", "x.y"); code != exitUsage {
		t.Fatalf("bad version: exit %d", code)
	}
}
