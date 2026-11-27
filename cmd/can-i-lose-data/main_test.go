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
	if parsed["schemaVersion"] != float64(1) {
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
