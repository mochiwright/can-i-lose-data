package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/fakeapi"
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

func TestGoldenVerbose(t *testing.T) {
	for _, flag := range []string{"--verbose", "-v"} {
		code, out, errOut := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", flag)
		if code != exitFindings {
			t.Fatalf("%s: exit %d, stderr %s", flag, code, errOut)
		}
		golden(t, "coding-agent-verbose.txt", out)
	}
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
		"both account flags":      {"--from", example, "--serviceaccount", "a/b", "--all-serviceaccounts"},
		"sarif without files":     {"--serviceaccount", "a/b", "-o", "sarif"},
		"sarif from stdin":        {"--from", "-", "--serviceaccount", "a/b", "-o", "sarif"},
		"default ns without from": {"--serviceaccount", "a/b", "--default-namespace", "x"},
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

func TestKubectlPluginName(t *testing.T) {
	for argv0, want := range map[string]string{
		"/usr/local/bin/can-i-lose-data":                   "can-i-lose-data",
		"can-i-lose-data.exe":                              "can-i-lose-data",
		"/home/u/.krew/bin/kubectl-can_i_lose_data":        "kubectl can-i-lose-data",
		`C:\Users\u\.krew\bin\kubectl-can_i_lose_data.exe`: "kubectl can-i-lose-data",
	} {
		if got := displayName(argv0); got != want {
			t.Errorf("displayName(%q) = %q, want %q", argv0, got, want)
		}
	}

	old := progName
	defer func() { progName = old }()
	progName = displayName("kubectl-can_i_lose_data")
	if _, _, errOut := runCLI(t, "-h"); !strings.Contains(errOut, "Usage: kubectl can-i-lose-data --serviceaccount") {
		t.Fatalf("help does not use the plugin name:\n%s", errOut)
	}
}

func TestKubectlStyleShortFlags(t *testing.T) {
	long, outLong, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "--namespace", "prod", "--output", "json")
	short, outShort, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "-n", "prod", "-o", "json")
	if long != short || outLong != outShort {
		t.Fatalf("-n/-o differ from --namespace/--output: exit %d vs %d", long, short)
	}
	if !strings.Contains(outShort, `"schemaVersion"`) {
		t.Fatalf("-o json did not produce JSON:\n%s", outShort)
	}
	_, outOther, _ := runCLI(t, "--from", example, "--serviceaccount", "prod/coding-agent", "-n", "nowhere", "-o", "json")
	if outOther == outShort {
		t.Fatal("-n did not filter namespaces")
	}
}

func TestMainExitCode(t *testing.T) {
	oldArgs, oldExit := os.Args, exit
	defer func() { os.Args, exit = oldArgs, oldExit }()
	got := -1
	exit = func(code int) { got = code }
	os.Args = []string{"can-i-lose-data", "--version"}
	main()
	if got != exitOK {
		t.Fatalf("exit code %d", got)
	}
}

func TestLiveRunAgainstFakeServer(t *testing.T) {
	srv := fakeapi.New("1.35", map[string][]map[string]any{
		"persistentvolumeclaims": {{"metadata": map[string]any{"name": "data", "namespace": "shop"}, "spec": map[string]any{"volumeName": "pv1"}}},
		"persistentvolumes":      {{"metadata": map[string]any{"name": "pv1"}, "spec": map[string]any{"persistentVolumeReclaimPolicy": "Delete"}}},
		"clusterroles":           {{"metadata": map[string]any{"name": "del"}, "rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"persistentvolumeclaims"}, "verbs": []any{"delete"}}}}},
		"clusterrolebindings": {{"metadata": map[string]any{"name": "agent"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "agent", "namespace": "shop"}},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "del"}}},
	})
	defer srv.Close()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kubeconfig, []byte(fakeapi.Kubeconfig(srv)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "--kubeconfig", kubeconfig, "--serviceaccount", "shop/agent")
	if code != exitFindings || !strings.Contains(out, "UNRECOVERABLE  shop/data") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	// The version came from the cluster, so there is no note about it.
	if strings.Contains(out, "Kubernetes version is unknown") {
		t.Fatalf("version not read from the cluster:\n%s", out)
	}
	// The account is only named in a binding, and is still found.
	code, out, errOut = runCLI(t, "--kubeconfig", kubeconfig, "--all-serviceaccounts")
	if code != exitFindings || !strings.Contains(out, "shop/agent                  1            0") {
		t.Fatalf("all: exit %d\n%s\n%s", code, out, errOut)
	}
	srv.Close()
	if code, _, _ := runCLI(t, "--kubeconfig", kubeconfig, "--serviceaccount", "shop/agent", "--timeout", "2s"); code != exitUsage {
		t.Fatalf("unreachable cluster: exit %d", code)
	}
}

func TestInvalidRolesAndManyMissingRoles(t *testing.T) {
	dir := t.TempDir()
	bad := `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agg}
aggregationRule: {clusterRoleSelectors: [{matchExpressions: [{key: a, operator: Bogus}]}]}
`
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "--from", dir, "--serviceaccount", "a/b"); code != exitUsage || !strings.Contains(errOut, "invalid aggregation selector") {
		t.Fatalf("exit %d: %s", code, errOut)
	}

	many := t.TempDir()
	var b strings.Builder
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&b, "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: b%d}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gone-%d}\n", i, i)
	}
	if err := os.WriteFile(filepath.Join(many, "m.yaml"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, _ := runCLI(t, "--from", many, "--serviceaccount", "a/b")
	if !strings.Contains(out, "and 2 more") {
		t.Fatalf("missing roles list was not cut:\n%s", out)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorIsReported(t *testing.T) {
	var errb bytes.Buffer
	code := run(context.Background(), []string{"--from", example, "--serviceaccount", "prod/coding-agent"}, failingWriter{}, &errb)
	if code != exitUsage || !strings.Contains(errb.String(), "writing report: disk full") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestGoldenAllServiceAccounts(t *testing.T) {
	for _, tt := range []struct {
		file string
		args []string
	}{
		{"all.txt", nil},
		{"all-verbose.txt", []string{"-v"}},
		{"all.json", []string{"-o", "json"}},
	} {
		code, out, errOut := runCLI(t, append([]string{"--from", example, "--all-serviceaccounts"}, tt.args...)...)
		if code != exitFindings {
			t.Fatalf("%s: exit %d, stderr %s", tt.file, code, errOut)
		}
		golden(t, tt.file, out)
	}
	// Limited to staging's claims, no account can damage anything, so even
	// the strictest --fail-on passes.
	code, out, _ := runCLI(t, "--from", example, "--all-serviceaccounts", "--fail-on", "recoverable", "-n", "staging")
	if code != exitOK || !strings.Contains(out, "of 2 ServiceAccounts, 0 can") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAllServiceAccountsErrors(t *testing.T) {
	dir := t.TempDir()
	bad := `
apiVersion: v1
kind: ServiceAccount
metadata: {name: a, namespace: b}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agg}
aggregationRule: {clusterRoleSelectors: [{matchExpressions: [{key: a, operator: Bogus}]}]}
`
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "--from", dir, "--all-serviceaccounts"); code != exitUsage || !strings.Contains(errOut, "invalid aggregation selector") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var errb bytes.Buffer
	code := run(context.Background(), []string{"--from", example, "--all-serviceaccounts"}, failingWriter{}, &errb)
	if code != exitUsage || !strings.Contains(errb.String(), "writing report: disk full") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestGoldenSARIF(t *testing.T) {
	version = "v0.7.0-test"
	defer func() { version = "dev" }()
	// As if run from the repository root, as in CI.
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	getwd = func() (string, error) { return root, nil }
	defer func() { getwd = os.Getwd }()
	code, out, errOut := runCLI(t, "--from", example, "--all-serviceaccounts", "-o", "sarif")
	if code != exitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	if !strings.Contains(out, `"uri": "examples/agent-incident/rbac.yaml"`) {
		t.Fatalf("binding not placed relative to the root:\n%s", out)
	}
	golden(t, "all.sarif", out)

	// One account works too, and a safe one gives no results.
	code, out, _ = runCLI(t, "--from", example, "--serviceaccount", "prod/readonly-agent", "-o", "sarif")
	if code != exitOK || !strings.Contains(out, `"results": []`) {
		t.Fatalf("exit %d\n%s", code, out)
	}

	getwd = func() (string, error) { return "", errors.New("no cwd") }
	if code, _, errOut := runCLI(t, "--from", example, "--all-serviceaccounts", "-o", "sarif"); code != exitUsage || !strings.Contains(errOut, "no cwd") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

// A rendered chart without namespaces: the account in flux-system can patch
// the controller's Deployment, which runs as a cluster-admin account.
const renderedChart = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: controller}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: controller}
spec:
  selector: {matchLabels: {app: c}}
  template:
    metadata: {labels: {app: c}}
    spec: {serviceAccountName: controller, containers: [{name: c, image: x}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: controller}
subjects: [{kind: ServiceAccount, name: controller, namespace: flux-system}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: patch, namespace: flux-system}
rules: [{apiGroups: [apps], resources: [deployments], verbs: [get, patch]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: patcher, namespace: flux-system}
subjects: [{kind: ServiceAccount, name: patcher, namespace: dev}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: patch}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: prod}
spec: {volumeName: pv}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv}
spec: {persistentVolumeReclaimPolicy: Delete}
`

func TestDefaultNamespaceFindsPathsThroughRenderedCharts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "chart.yaml")
	if err := os.WriteFile(p, []byte(renderedChart), 0o644); err != nil {
		t.Fatal(err)
	}
	// Without the namespace the Deployment lands in default, so the path
	// is missed, and a note says why.
	code, out, _ := runCLI(t, "--from", p, "--serviceaccount", "dev/patcher")
	if code != exitOK || !strings.Contains(out, "2 namespaced objects in the manifests set no namespace") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "--from", p, "--serviceaccount", "dev/patcher", "--default-namespace", "flux-system")
	if code != exitFindings || !strings.Contains(out, "UNRECOVERABLE  prod/data") || strings.Contains(out, "set no namespace") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	one := filepath.Join(t.TempDir(), "one.yaml")
	if err := os.WriteFile(one, []byte("apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := runCLI(t, "--from", one, "--serviceaccount", "a/b"); !strings.Contains(out, "1 namespaced object in the manifests") {
		t.Fatalf("singular:\n%s", out)
	}
}
