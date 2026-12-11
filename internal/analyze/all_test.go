package analyze

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

func refs(rs []rbac.ServiceAccountRef) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Namespace + "/" + r.Name
	}
	return out
}

func TestServiceAccountsFromDefinitionsAndBindings(t *testing.T) {
	docs := []string{`
apiVersion: v1
kind: ServiceAccount
metadata: {name: web, namespace: shop}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: agent, namespace: shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: shop}
subjects:
- {kind: ServiceAccount, name: agent, namespace: shop}
- {kind: ServiceAccount, name: no-namespace}
- {kind: User, name: alice}
- {kind: Group, name: "system:serviceaccounts:shop"}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: c}
subjects:
- {kind: ServiceAccount, name: ci, namespace: tools}
- {kind: ServiceAccount, name: ignored}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
`}
	got := refs(ServiceAccounts(mustInventory(t, docs...)))
	// Defined, bound only (with and without a namespace), once each, sorted.
	// A ClusterRoleBinding subject without a namespace matches nothing.
	want := []string{"shop/agent", "shop/no-namespace", "shop/web", "tools/ci"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := ServiceAccounts(mustInventory(t, claim("Delete"))); len(got) != 0 {
		t.Fatalf("no accounts: got %v", got)
	}
}

func sa(ns, name string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: %s, namespace: %s}\n", name, ns)
}

func TestRunAllOrdersWorstFirst(t *testing.T) {
	// agent can make the Delete claim unrecoverable; deployer (bound
	// through its namespace's group) can only delete the Retain one;
	// idle and builder can do nothing.
	retain := strings.NewReplacer("name: data,", "name: kept,", "pv-data", "pv-kept").Replace(claim("Retain"))
	docs := []string{claim("Delete"), retain, grant("rb", delPVC),
		sa("shop", "idle"), sa("tools", "deployer"), sa("tools", "builder"), sa("shop", "agent"), `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: del-kept, namespace: shop}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete], resourceNames: [kept]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: tools-group, namespace: shop}
subjects: [{kind: Group, name: "system:serviceaccounts:tools"}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: del-kept}
`}
	rs, err := RunAll(mustInventory(t, docs...), Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		got = append(got, fmt.Sprintf("%s %d/%d", r.Subject, r.Count(Unrecoverable), r.Count(Recoverable)))
	}
	// agent also has the group, so it gets both claims. Safe accounts keep
	// name order.
	want := []string{
		"serviceaccount shop/agent 1/1",
		"serviceaccount tools/builder 0/1",
		"serviceaccount tools/deployer 0/1",
		"serviceaccount shop/idle 0/0",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRunAllNamespacesLimitClaimsNotAccounts(t *testing.T) {
	docs := []string{claim("Delete"), grant("rb", delPVC), sa("other", "x")}
	rs, err := RunAll(mustInventory(t, docs...), Options{Namespaces: []string{"other"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || len(rs[0].Findings) != 0 || len(rs[1].Findings) != 0 {
		t.Fatalf("got %+v", rs)
	}
}

func TestRunAllPassesOnErrors(t *testing.T) {
	bad := `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agg}
aggregationRule: {clusterRoleSelectors: [{matchExpressions: [{key: a, operator: Bogus}]}]}
`
	if _, err := RunAll(mustInventory(t, claim("Delete"), sa("shop", "a"), bad), Options{}); err == nil {
		t.Fatal("expected an error")
	}
}

// Property: each account's result in RunAll is exactly what a single Run
// for that account gives, whatever the input order.
func TestPropertyRunAllMatchesRun(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 200; i++ {
		docs := append([]string{world}, render(randomBindings(r), "")...)
		inv := mustInventory(t, docs...)
		all, err := RunAll(inv, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(all) == 0 {
			t.Fatalf("case %d: no accounts", i)
		}
		for _, got := range all {
			ns, name, _ := strings.Cut(strings.TrimPrefix(got.Subject, "serviceaccount "), "/")
			want, err := Run(inv, rbac.ForServiceAccount(ns, name), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
				t.Fatalf("case %d: %s differs from a single run", i, got.Subject)
			}
		}
		r.Shuffle(len(docs), func(a, b int) { docs[a], docs[b] = docs[b], docs[a] })
		again, err := RunAll(mustInventory(t, docs...), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%+v", all) != fmt.Sprintf("%+v", again) {
			t.Fatalf("case %d: input order changed the result", i)
		}
	}
}

// BenchmarkRunAll is a large cluster: 300 accounts, each with its own
// Role, and 200 claims.
func BenchmarkRunAll(b *testing.B) {
	var docs []string
	for i := 0; i < 200; i++ {
		docs = append(docs, strings.NewReplacer("name: data,", fmt.Sprintf("name: d%d,", i), "pv-data", fmt.Sprintf("pv-%d", i)).Replace(claim("Delete")))
	}
	for i := 0; i < 300; i++ {
		verb := []string{"get", "delete", "patch"}[i%3]
		docs = append(docs, fmt.Sprintf(`
apiVersion: v1
kind: ServiceAccount
metadata: {name: sa%[1]d, namespace: shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r%[1]d, namespace: shop}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims, pods], verbs: [%[2]s]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: r%[1]d, namespace: shop}
subjects: [{kind: ServiceAccount, name: sa%[1]d, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: r%[1]d}
`, i, verb))
	}
	inv := mustInventory(b, docs...)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := RunAll(inv, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
