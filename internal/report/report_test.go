package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
)

func TestEmptyResult(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, analyze.Result{Subject: "serviceaccount a/b"}); err != nil {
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
	if err := Text(&b, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "quiet") || !strings.Contains(b.String(), "1 safe") {
		t.Fatalf("got:\n%s", b.String())
	}
}

func TestLongReachableListIsCut(t *testing.T) {
	r := analyze.Result{Subject: "s"}
	for i := 0; i < maxReachableShown+3; i++ {
		r.Reachable = append(r.Reachable, analyze.Identity{Path: []string{"hop"}})
	}
	var b bytes.Buffer
	if err := Text(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Can also act as 13 other identities") || !strings.Contains(b.String(), "... and 3 more") {
		t.Fatalf("got:\n%s", b.String())
	}
}
