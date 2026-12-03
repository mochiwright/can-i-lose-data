package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

func TestEmptyResult(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, analyze.Result{Subject: "serviceaccount a/b"}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "No PersistentVolumeClaims found.") || !strings.Contains(b.String(), "(of 0 claims)") {
		t.Fatalf("got:\n%s", b.String())
	}

	b.Reset()
	if err := JSON(&b, analyze.Result{Subject: "serviceaccount a/b"}); err != nil {
		t.Fatal(err)
	}
	var got jsonReport
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	// Empty lists must be [] rather than null so consumers can iterate safely.
	if got.Findings == nil || got.Notes == nil || got.Summary["safe"] != 0 {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(b.String(), `"findings": []`) {
		t.Fatalf("findings must serialise as []:\n%s", b.String())
	}
}

func TestSafeFindingsAreOnlyCounted(t *testing.T) {
	var b bytes.Buffer
	r := analyze.Result{Subject: "s", Findings: []analyze.Finding{{Namespace: "n", Name: "quiet", Verdict: analyze.Safe}}}
	if err := Text(&b, r, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "quiet") || !strings.Contains(b.String(), "1 safe") || strings.Contains(b.String(), "--verbose") {
		t.Fatalf("got:\n%s", b.String())
	}
}

func TestLongReachableListIsCut(t *testing.T) {
	r := analyze.Result{Subject: "s"}
	for i := 0; i < maxReachableShown+3; i++ {
		r.Reachable = append(r.Reachable, analyze.Identity{Path: []string{"hop"}})
	}
	var b bytes.Buffer
	if err := Text(&b, r, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Can also act as 13 other identities:") || !strings.Contains(b.String(), "... and 3 more") {
		t.Fatalf("got:\n%s", b.String())
	}
	b.Reset()
	if err := Text(&b, r, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Can also act as 13 other identities: ") || !strings.Contains(b.String(), ", and 3 more\n") || strings.Contains(b.String(), "via:") {
		t.Fatalf("got:\n%s", b.String())
	}
}

// twoRoots has two unsafe findings: one reached from two root causes, one
// from a root cause that needs two bindings at once.
func twoRoots() analyze.Result {
	a := rbac.Grant{Binding: "RoleBinding n/a", Role: "Role n/a"}
	b := rbac.Grant{Binding: "RoleBinding n/b", Role: "Role n/b"}
	c := rbac.Grant{Binding: "ClusterRoleBinding c", Role: "ClusterRole c"}
	return analyze.Result{
		Subject: "serviceaccount n/agent",
		RootCauses: []analyze.RootCause{
			{Grants: []rbac.Grant{a}, Unrecoverable: 1, ExampleOf: "n/db",
				Example: analyze.Vector{Kind: "delete-pvc", Destroys: true, RootCause: 1, Steps: []string{"agent can delete (a)", "PV is Delete"}}},
			{Grants: []rbac.Grant{b, c}, Unrecoverable: 1, Recoverable: 1, ExampleOf: "persistentvolume/pv-old",
				Example: analyze.Vector{Kind: "patch-released-pv", Destroys: true, RootCause: 2, Steps: []string{"agent can create a Secret (b; c)"}}},
		},
		Findings: []analyze.Finding{
			{Kind: analyze.KindClaim, Namespace: "n", Name: "db", Verdict: analyze.Unrecoverable, Vectors: []analyze.Vector{
				{Kind: "delete-pvc", Destroys: true, RootCause: 1, Steps: []string{"agent can delete (a)", "PV is Delete"}},
				{Kind: "wipe-new-pod", Destroys: true, RootCause: 2, Steps: []string{"agent can create a Secret (b; c)", "wipe"}},
				{Kind: "delete-namespace", Destroys: true, RootCause: 1, Steps: []string{"agent can delete ns (a)"}},
			}},
			{Kind: analyze.KindVolume, Namespace: "n", Name: "pv-old", Verdict: analyze.Recoverable, Detail: "released", Vectors: []analyze.Vector{
				{Kind: "patch-released-pv", Destroys: true, RootCause: 2, Steps: []string{"agent can create a Secret (b; c)"}},
			}, Recovery: []string{"snapshot s"}},
			{Kind: analyze.KindClaim, Namespace: "n", Name: "quiet", Verdict: analyze.Safe},
		},
	}
}

func TestRootCausesInText(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, twoRoots(), false); err != nil {
		t.Fatal(err)
	}
	want := `can-i-lose-data: serviceaccount n/agent

Root causes: every path starts with one of these bindings of serviceaccount n/agent.
Removing or narrowing them is where a fix starts.

  [1] RoleBinding n/a -> Role n/a
      leads to 1 unrecoverable
      for example, n/db:
        agent can delete (a)
        -> PV is Delete

  [2] RoleBinding n/b -> Role n/b and ClusterRoleBinding c -> ClusterRole c
      leads to 1 unrecoverable and 1 recoverable
      for example, persistentvolume/pv-old:
        agent can create a Secret (b; c)

UNRECOVERABLE  n/db                     [1, 2]
RECOVERABLE    persistentvolume/pv-old  [2]  (released)

Summary: 1 unrecoverable, 1 recoverable, 1 safe (of 2 claims and 1 released volume)

Run with --verbose to see every path for every claim.
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}

	b.Reset()
	if err := Text(&b, twoRoots(), true); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"UNRECOVERABLE  n/db  [1, 2]\n  * agent can delete (a)\n    -> PV is Delete\n",
		"RECOVERABLE    persistentvolume/pv-old  [2]\n  (released)\n",
		"  protected: snapshot s\n",
	} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("verbose output lacks %q:\n%s", s, b.String())
		}
	}
	if strings.Contains(b.String(), "--verbose") {
		t.Errorf("verbose output tells the reader to use --verbose")
	}
}

func TestRootCausesInJSON(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, twoRoots()); err != nil {
		t.Fatal(err)
	}
	var got jsonReport
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.RootCauses) != 2 || got.RootCauses[1].ID != 2 || len(got.RootCauses[1].Grants) != 2 ||
		got.RootCauses[1].Example.Object != "persistentvolume/pv-old" || got.RootCauses[1].Recoverable != 1 {
		t.Fatalf("rootCauses: %+v", got.RootCauses)
	}
	if got.Findings[0].Vectors[1].RootCause != 2 {
		t.Fatalf("vector root cause: %+v", got.Findings[0].Vectors[1])
	}
	if !strings.Contains(b.String(), `"rootCauses": [`) {
		t.Fatalf("missing rootCauses:\n%s", b.String())
	}
}

func TestUnsafeFindingWithoutRootCause(t *testing.T) {
	r := analyze.Result{Subject: "s", Findings: []analyze.Finding{{Namespace: "n", Name: "x", Verdict: analyze.Unrecoverable,
		Vectors: []analyze.Vector{{Kind: "delete-pvc", Steps: []string{"step"}}}}}}
	var b bytes.Buffer
	if err := Text(&b, r, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "UNRECOVERABLE  n/x\n") {
		t.Fatalf("got:\n%s", b.String())
	}
}
