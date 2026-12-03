package analyze

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// claimIn returns a bound claim ns/data with a Delete volume.
func claimIn(ns string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: %[1]s}
spec: {volumeName: pv-%[1]s}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-%[1]s}
spec: {persistentVolumeReclaimPolicy: Delete}
`, ns)
}

func rootNames(res Result) []string {
	var out []string
	for _, rc := range res.RootCauses {
		var gs []string
		for _, g := range rc.Grants {
			gs = append(gs, g.String())
		}
		out = append(out, fmt.Sprintf("%s: %d/%d", strings.Join(gs, " + "), rc.Unrecoverable, rc.Recoverable))
	}
	return out
}

func TestRootCausesGroupFindingsByBinding(t *testing.T) {
	// One ClusterRoleBinding reaches three namespaces; a RoleBinding adds a
	// second way into one of them.
	res := run(t,
		claimIn("a"), claimIn("b"), claimIn("c"),
		grant("crb", delPVC),
		agentRole("c", createPods),
	)
	got := rootNames(res)
	want := []string{
		"ClusterRoleBinding test-crb -> ClusterRole test-crb: 3/0",
		"RoleBinding c/agent-hop -> Role c/agent-hop: 1/0",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("root causes:\n got %q\nwant %q", got, want)
	}
	for _, f := range res.Findings {
		for _, v := range f.Vectors {
			rc := res.RootCauses[v.RootCause-1]
			if !strings.Contains(v.Steps[0], rc.Grants[0].String()) {
				t.Errorf("%s %s: first step %q does not name its root cause %s", f.ObjectName(), v.Kind, v.Steps[0], rc.Grants[0])
			}
		}
	}
	ex := res.RootCauses[0]
	if ex.ExampleOf != "a/data" || len(ex.Example.Steps) == 0 || !ex.Example.Destroys {
		t.Fatalf("example: %+v", ex)
	}
}

func TestRootCauseOfAHopIsTheFirstBinding(t *testing.T) {
	// The agent can only start pods as another ServiceAccount, which can
	// delete claims everywhere: the root cause is the agent's pod binding,
	// not the other account's binding.
	res := run(t,
		claimIn("a"), claimIn("b"),
		`apiVersion: v1
kind: ServiceAccount
metadata: {name: cleaner, namespace: shop}`,
		`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cleaner}
rules: [`+delPVC+`]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: cleaner}
subjects: [{kind: ServiceAccount, name: cleaner, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cleaner}`,
		grant("rb", createPods),
	)
	got := rootNames(res)
	want := []string{"RoleBinding shop/test-rb -> ClusterRole test-rb: 2/0"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("root causes:\n got %q\nwant %q", got, want)
	}
}

func TestRootCauseOfACreatedBindingIsTheRealGrant(t *testing.T) {
	// The agent binds itself to a role that can delete claims. The binding
	// it would create is not a root cause; the grant that lets it create
	// the binding is.
	res := run(t,
		claimIn("shop"),
		`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: deleter}
rules: [`+delPVC+`]`,
		grant("rb",
			`{apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings], verbs: [create]}`,
			`{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind], resourceNames: [deleter]}`),
	)
	got := rootNames(res)
	want := []string{"RoleBinding shop/test-rb -> ClusterRole test-rb: 1/0"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("root causes:\n got %q\nwant %q", got, want)
	}
}

func TestRootCauseOfAWidenedRoleIsItsBinding(t *testing.T) {
	res := run(t,
		claimIn("shop"),
		grant("crb", `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate, update]}`),
	)
	got := rootNames(res)
	want := []string{"ClusterRoleBinding test-crb -> ClusterRole test-crb: 1/0"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("root causes:\n got %q\nwant %q", got, want)
	}
}

func TestRootCausesCountRecoverableAndSkipSafe(t *testing.T) {
	res := run(t, claim("Retain"), grant("rb", delPVC))
	if got := rootNames(res); fmt.Sprint(got) != "[RoleBinding shop/test-rb -> ClusterRole test-rb: 0/1]" {
		t.Fatalf("got %q", got)
	}
	if res := run(t, claim("Delete")); len(res.RootCauses) != 0 || len(res.Findings[0].Vectors) != 0 {
		t.Fatalf("no permissions, but root causes %+v", res.RootCauses)
	}
}

func TestRootCauseForASuperuser(t *testing.T) {
	inv := mustInventory(t, claimIn("a"))
	root := rbac.Subject{User: "admin", Groups: []string{rbac.SuperuserGroup}}
	res, err := Run(inv, root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := rootNames(res); fmt.Sprint(got) != "[group system:masters -> superuser, RBAC does not apply: 1/0]" {
		t.Fatalf("got %q", got)
	}
}

func TestMentionsGrant(t *testing.T) {
	g := "ClusterRoleBinding a -> ClusterRole b"
	for step, want := range map[string]bool{
		"x can delete pods (" + g + ")":                         true,
		"x can create (" + g + "; RoleBinding n/c -> Role n/c)": true,
		"x can read (RoleBinding n/c -> Role n/c; " + g + ")":   true,
		"x via (" + g + " <widened by y, which can escalate>)":  true,
		"x can delete (" + g + "c)":                             false,
		"x can delete (" + g + "-2)":                            false,
		"x can delete (Cluster" + g + ")":                       false,
		g:                                                       false,
	} {
		if got := mentionsGrant(step, g); got != want {
			t.Errorf("mentionsGrant(%q) = %v, want %v", step, got, want)
		}
	}
}

// Property: every proof path is traced back to one of the subject's own,
// existing bindings, and the counts match the findings.
func TestPropertyEveryPathHasARootCause(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	withHops := 0
	for i := 0; i < propCases; i++ {
		docs := append([]string{world}, render(randomBindings(r), "")...)
		res, err := Run(mustInventory(t, docs...), agent, Options{})
		if err != nil {
			t.Fatal(err)
		}
		counts := make([][2]int, len(res.RootCauses))
		for _, f := range res.Findings {
			seen := map[int]bool{}
			for _, v := range f.Vectors {
				if v.RootCause < 1 || v.RootCause > len(res.RootCauses) {
					t.Fatalf("case %d: %s %s has no root cause; first step %q", i, f.ObjectName(), v.Kind, v.Steps[0])
				}
				if len(v.Steps) > 0 && strings.Contains(v.Steps[0], ", which runs as") {
					withHops++
				}
				seen[v.RootCause] = true
			}
			for rc := range seen {
				switch f.Verdict {
				case Unrecoverable:
					counts[rc-1][0]++
				case Recoverable:
					counts[rc-1][1]++
				}
			}
		}
		for k, rc := range res.RootCauses {
			if len(rc.Grants) == 0 {
				t.Fatalf("case %d: root cause %d has no grants", i, k+1)
			}
			for _, g := range rc.Grants {
				if g.Hypothetical() {
					t.Fatalf("case %d: root cause %d is a binding that does not exist: %s", i, k+1, g)
				}
			}
			if counts[k] != [2]int{rc.Unrecoverable, rc.Recoverable} {
				t.Fatalf("case %d: root cause %d counts %d/%d, findings say %v", i, k+1, rc.Unrecoverable, rc.Recoverable, counts[k])
			}
			if rc.Unrecoverable+rc.Recoverable == 0 {
				t.Fatalf("case %d: root cause %d explains no finding", i, k+1)
			}
		}
	}
	if withHops < 20 {
		t.Fatalf("only %d paths went through another identity; the generator is too weak", withHops)
	}
}

func TestPathThatNamesNoBindingIsLeftUngrouped(t *testing.T) {
	// Should never happen, since every step names its grant; if a future
	// step forgets to, the path is left out rather than grouped wrongly.
	findings := []Finding{{Kind: KindClaim, Namespace: "n", Name: "x", Verdict: Unrecoverable,
		Vectors: []Vector{{Kind: "delete-pvc", Destroys: true, Steps: []string{"something without a grant"}}}}}
	own := []rbac.Grant{{Binding: "RoleBinding n/a", Role: "Role n/a"}}
	if rcs := rootCauses(findings, own); len(rcs) != 0 || findings[0].Vectors[0].RootCause != 0 {
		t.Fatalf("got %+v, vector %+v", rcs, findings[0].Vectors[0])
	}
}
