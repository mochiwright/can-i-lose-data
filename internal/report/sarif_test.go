package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// sarifInput: account a has two root causes, one of them needing two
// bindings (the second not in any file); account b has a recoverable
// finding without a root cause; account c is safe.
func sarifInput() []analyze.Result {
	g := func(n string) rbac.Grant {
		return rbac.Grant{Binding: "RoleBinding shop/" + n, Role: "ClusterRole " + n}
	}
	steps := []string{"can delete", "disk is deleted"}
	return []analyze.Result{
		{Subject: "serviceaccount shop/a", RootCauses: []analyze.RootCause{
			{Grants: []rbac.Grant{g("del")}, Unrecoverable: 2, Recoverable: 1, Example: analyze.Vector{Steps: steps}, ExampleOf: "shop/data"},
			{Grants: []rbac.Grant{g("missing"), g("secrets"), g("read")}, Recoverable: 1, Example: analyze.Vector{Steps: steps[:1]}, ExampleOf: "shop/kept"},
		}},
		{Subject: "serviceaccount shop/b", Findings: []analyze.Finding{
			{Kind: analyze.KindClaim, Namespace: "shop", Name: "kept", Verdict: analyze.Recoverable, Vectors: []analyze.Vector{{Steps: steps}}},
			{Kind: analyze.KindClaim, Namespace: "shop", Name: "gone", Verdict: analyze.Unrecoverable, Vectors: []analyze.Vector{{Steps: steps}}},
			{Kind: analyze.KindClaim, Namespace: "shop", Name: "rooted", Verdict: analyze.Unrecoverable, Vectors: []analyze.Vector{{Steps: steps, RootCause: 1}}},
			{Kind: analyze.KindClaim, Namespace: "shop", Name: "fine", Verdict: analyze.Safe},
		}},
		{Subject: "serviceaccount tools/c"},
	}
}

func sarifOpts(base string) SARIFOptions {
	lines := map[string]int{"RoleBinding shop/del": 4, "RoleBinding shop/secrets": 9, "RoleBinding shop/read": 14}
	return SARIFOptions{Version: "v9.9.9", BaseDir: base, Locate: func(b string) (string, int, bool) {
		l, ok := lines[b]
		return filepath.Join(base, "deploy", "rbac.yaml"), l, ok
	}}
}

func decodeSARIF(t *testing.T, rs []analyze.Result, opts SARIFOptions) (sarifLog, string) {
	t.Helper()
	var b bytes.Buffer
	if err := SARIF(&b, rs, opts); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	return log, b.String()
}

func TestSARIF(t *testing.T) {
	base := t.TempDir()
	log, raw := decodeSARIF(t, sarifInput(), sarifOpts(base))
	if log.Version != "2.1.0" || !strings.Contains(raw, `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`) || len(log.Runs) != 1 {
		t.Fatalf("header:\n%s", raw)
	}
	d := log.Runs[0].Tool.Driver
	if d.Name != "can-i-lose-data" || d.Version != "v9.9.9" || len(d.Rules) != 2 ||
		d.Rules[0].ID != RuleUnrecoverable || d.Rules[0].Properties["security-severity"] != "9.1" ||
		d.Rules[1].ID != RuleRecoverable || d.Rules[1].DefaultConfiguration.Level != "warning" {
		t.Fatalf("driver: %+v", d)
	}
	rs := log.Runs[0].Results
	if len(rs) != 4 {
		t.Fatalf("want 4 results (2 root causes, 2 findings without one), got %d:\n%s", len(rs), raw)
	}

	// Root cause 1: unrecoverable, on its binding.
	r := rs[0]
	loc := r.Locations[0].PhysicalLocation
	if r.RuleID != RuleUnrecoverable || r.Level != "error" || loc.ArtifactLocation.URI != "deploy/rbac.yaml" || loc.Region.StartLine != 4 ||
		!strings.HasPrefix(r.Message.Text, "ServiceAccount shop/a can destroy data beyond recovery through RoleBinding shop/del -> ClusterRole del. ") ||
		!strings.Contains(r.Message.Text, "Claims: 2 unrecoverable, 1 recoverable. For example, shop/data: can delete, then disk is deleted.") {
		t.Fatalf("result 1: %+v", r)
	}
	// Root cause 2: the first binding with a file is the location, the
	// next one related, and the one without a file is left out.
	r = rs[1]
	if r.RuleID != RuleRecoverable || r.Level != "warning" || len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.Region.StartLine != 9 ||
		len(r.RelatedLocations) != 1 || r.RelatedLocations[0].ID != 3 || r.RelatedLocations[0].PhysicalLocation.Region.StartLine != 14 ||
		r.RelatedLocations[0].Message.Text != "also needed: RoleBinding shop/read -> ClusterRole read" ||
		!strings.Contains(r.Message.Text, "can damage data that a backup can restore") {
		t.Fatalf("result 2: %+v", r)
	}
	// Findings without a root cause: kept, without a location.
	if rs[2].RuleID != RuleRecoverable || rs[3].RuleID != RuleUnrecoverable || len(rs[2].Locations) != 0 ||
		rs[3].Message.Text != "ServiceAccount shop/b can destroy data beyond recovery through shop/gone. can delete, then disk is deleted." ||
		!strings.Contains(raw, `"locations": []`) {
		t.Fatalf("findings: %+v", rs[2:])
	}
	// Every result has a fingerprint, and they differ.
	seen := map[string]bool{}
	for _, r := range rs {
		fp := r.PartialFingerprints["canILoseData/v1"]
		if len(fp) != 32 || seen[fp] {
			t.Fatalf("fingerprint %q", fp)
		}
		seen[fp] = true
	}
}

func TestSARIFFingerprintsAreStable(t *testing.T) {
	// The same alerts on another machine, with the files somewhere else.
	a, _ := decodeSARIF(t, sarifInput(), sarifOpts(t.TempDir()))
	b, _ := decodeSARIF(t, sarifInput(), sarifOpts(t.TempDir()))
	for i := range a.Runs[0].Results {
		if a.Runs[0].Results[i].PartialFingerprints["canILoseData/v1"] != b.Runs[0].Results[i].PartialFingerprints["canILoseData/v1"] {
			t.Fatalf("result %d: fingerprint changed", i)
		}
	}
}

func TestSARIFEmpty(t *testing.T) {
	log, raw := decodeSARIF(t, nil, sarifOpts(t.TempDir()))
	if log.Runs[0].Results == nil || !strings.Contains(raw, `"results": []`) || len(log.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("got:\n%s", raw)
	}
}

func TestSARIFURI(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	tests := map[string]string{
		filepath.Join(base, "a", "b.yaml"): "a/b.yaml",
		filepath.Join(base, "..x.yaml"):    "..x.yaml", // a name, not a parent directory
		filepath.Join(outside, "c.yaml"):   "file://" + filepath.ToSlash(filepath.Join(outside, "c.yaml")),
	}
	if runtime.GOOS == "windows" {
		t.Skip("paths below are Unix paths")
	}
	for path, want := range tests {
		if got := uri(path, base); got != want {
			t.Errorf("uri(%q) = %q, want %q", path, got, want)
		}
	}
	// A relative path is relative to base.
	if got := uri(filepath.Join("deploy", "x.yaml"), base); got != "deploy/x.yaml" {
		t.Errorf("relative path: %q", got)
	}
	if got := uri(filepath.Join("..", "x.yaml"), base); got != "file://"+filepath.ToSlash(filepath.Join(filepath.Dir(base), "x.yaml")) {
		t.Errorf("relative path outside base: %q", got)
	}
	// Windows drive paths get a slash before the drive letter.
	if got := fileURI(`C:\repo\x.yaml`); got != "file:///C:/repo/x.yaml" {
		t.Errorf("windows: %q", got)
	}
}

func TestSARIFWriteError(t *testing.T) {
	if err := SARIF(&failAfter{0}, sarifInput(), sarifOpts(t.TempDir())); err == nil {
		t.Fatal("no error")
	}
}
