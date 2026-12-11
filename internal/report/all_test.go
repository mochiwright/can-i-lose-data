package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// accounts: a can make one claim unrecoverable (two root causes), b can
// only damage a recoverable one (no root cause named), c is safe.
func accounts() []analyze.Result {
	grant := func(n string) rbac.Grant {
		return rbac.Grant{Binding: "RoleBinding shop/" + n, Role: "ClusterRole " + n}
	}
	findings := func(v analyze.Verdict, root int) []analyze.Finding {
		return []analyze.Finding{
			{Kind: analyze.KindClaim, Namespace: "shop", Name: "data", Verdict: v,
				Vectors: []analyze.Vector{{Kind: "delete-pvc", Steps: []string{"can delete"}, Destroys: true, RootCause: root}}},
			{Kind: analyze.KindVolume, Name: "old", Verdict: analyze.Safe},
		}
	}
	return []analyze.Result{
		{Subject: "serviceaccount shop/a-long-name", Findings: findings(analyze.Unrecoverable, 1),
			RootCauses: []analyze.RootCause{{Grants: []rbac.Grant{grant("del")}, Unrecoverable: 1}, {Grants: []rbac.Grant{grant("other")}, Unrecoverable: 1}},
			Notes:      []string{"shared", "only a"}},
		{Subject: "serviceaccount shop/b", Findings: findings(analyze.Recoverable, 0), Notes: []string{"shared"}},
		{Subject: "serviceaccount tools/c", Findings: findings(analyze.Safe, 0), Notes: []string{"shared"}},
	}
}

func TestTextAll(t *testing.T) {
	var b bytes.Buffer
	if err := TextAll(&b, accounts(), false); err != nil {
		t.Fatal(err)
	}
	want := `can-i-lose-data: every ServiceAccount (3)

ServiceAccount    Unrecoverable  Recoverable  Main root cause
shop/a-long-name              1            0  RoleBinding shop/del -> ClusterRole del (and 1 more)
shop/b                        0            1  -

Summary: of 3 ServiceAccounts, 1 can make data unrecoverable, 1 can damage only recoverable data, 1 is safe (of 1 claims and 1 released volume)

Notes:
  - shared
  - only a

Run with --serviceaccount NAMESPACE/NAME, or with --verbose, to see the paths.
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestTextAllVerbose(t *testing.T) {
	var b bytes.Buffer
	if err := TextAll(&b, accounts(), true); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	// The table, then each unsafe account's full report, without notes or
	// the hint to use --verbose.
	for _, want := range []string{"can-i-lose-data: serviceaccount shop/a-long-name", "can-i-lose-data: serviceaccount shop/b", "  * can delete"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "serviceaccount tools/c") || strings.Count(out, "Notes:") != 1 || strings.Contains(out, "or with --verbose") {
		t.Fatalf("got:\n%s", out)
	}
}

func TestTextAllEdgeCases(t *testing.T) {
	var b bytes.Buffer
	if err := TextAll(&b, nil, false); err != nil || !strings.Contains(b.String(), "No ServiceAccounts found.") {
		t.Fatalf("%v\n%s", err, b.String())
	}
	b.Reset()
	safe := accounts()[2:]
	if err := TextAll(&b, safe, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Main root cause") || !strings.Contains(b.String(), "of 1 ServiceAccount, 0 can") ||
		!strings.Contains(b.String(), "1 is safe") || strings.Contains(b.String(), "--verbose") {
		t.Fatalf("got:\n%s", b.String())
	}
}

// failAfter fails every write after the first n.
type failAfter struct{ n int }

func (w *failAfter) Write(p []byte) (int, error) {
	if w.n == 0 {
		return 0, errors.New("disk full")
	}
	w.n--
	return len(p), nil
}

func TestTextAllWriteErrors(t *testing.T) {
	// 0: the table; 1: a separator; 2: an account's report.
	for n := range 3 {
		if err := TextAll(&failAfter{n}, accounts(), true); err == nil {
			t.Fatalf("write %d: no error", n)
		}
	}
	if err := TextAll(&failAfter{0}, nil, false); err == nil {
		t.Fatal("empty: no error")
	}
}

func TestJSONAll(t *testing.T) {
	var b bytes.Buffer
	if err := JSONAll(&b, accounts()); err != nil {
		t.Fatal(err)
	}
	var got jsonAll
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != SchemaVersion || got.Summary["serviceAccounts"] != 3 || got.Summary["unrecoverable"] != 1 ||
		got.Summary["recoverable"] != 1 || got.Summary["safe"] != 1 || len(got.ServiceAccounts) != 3 {
		t.Fatalf("got %+v", got)
	}
	// Shared notes once at the top, the rest with their account; no
	// schemaVersion inside accounts.
	if strings.Join(got.Notes, "|") != "shared" || strings.Join(got.ServiceAccounts[0].Notes, "|") != "only a" ||
		got.ServiceAccounts[1].Notes == nil || len(got.ServiceAccounts[1].Notes) != 0 || strings.Count(b.String(), "schemaVersion") != 1 {
		t.Fatalf("got:\n%s", b.String())
	}

	b.Reset()
	if err := JSONAll(&b, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"serviceAccounts": []`) || !strings.Contains(b.String(), `"notes": []`) {
		t.Fatalf("empty lists must be []:\n%s", b.String())
	}
}
