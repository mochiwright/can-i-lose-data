//go:build corpus

// Package corpus checks the RBAC evaluator against other tools' test data.
// It needs the corpora on disk; run it with:
//
//	CORPUS_DIR=/path/to/corpora go test -tags corpus ./test/corpus
//
// Kubescape's regolibrary rule tests give RBAC inputs and the subjects that
// should be flagged. For each rule this test asks the evaluator the matching
// question and compares.
package corpus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/inventory"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// capability is the question a Kubescape rule asks, as RBAC requests: a
// subject is flagged when any request is allowed in any namespace.
type capability struct {
	requests []rbac.Request
}

var rules = map[string]capability{
	"rule-can-impersonate-users-groups-v1": {[]rbac.Request{
		{Verb: "impersonate", Resource: "users", Name: "x"},
		{Verb: "impersonate", Resource: "groups", Name: "x"},
		{Verb: "impersonate", Resource: "serviceaccounts", Name: "x"},
	}},
	"rule-can-bind-escalate": {[]rbac.Request{
		{Verb: "bind", Group: "rbac.authorization.k8s.io", Resource: "roles", Name: "x"},
		{Verb: "bind", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Name: "x"},
		{Verb: "escalate", Group: "rbac.authorization.k8s.io", Resource: "roles", Name: "x"},
		{Verb: "escalate", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Name: "x"},
	}},
	"rule-can-create-pod": {[]rbac.Request{
		{Verb: "create", Resource: "pods"},
	}},
	// The kubelet proxy, which can run commands in any pod on a node.
	"rule-can-access-proxy-subresource": {[]rbac.Request{
		{Verb: "get", Resource: "nodes", Subresource: "proxy", Name: "x"},
		{Verb: "create", Resource: "nodes", Subresource: "proxy", Name: "x"},
	}},
	"rule-can-approve-cert-signing-request": {[]rbac.Request{
		{Verb: "update", Group: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approval", Name: "x"},
		{Verb: "patch", Group: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approval", Name: "x"},
	}},
	"rule-can-create-service-account-token": {[]rbac.Request{
		{Verb: "create", Resource: "serviceaccounts", Subresource: "token", Name: "x"},
	}},
	"rule-can-list-get-secrets-v1": {[]rbac.Request{
		{Verb: "get", Resource: "secrets", Name: "x"},
		{Verb: "list", Resource: "secrets"},
		{Verb: "watch", Resource: "secrets"},
	}},
	// Kubescape counts wildcard verbs and resources as admin-like, in the
	// core group as well as across all groups. A made-up verb on a made-up
	// resource is only allowed by such wildcards.
	"rule-list-all-cluster-admins-v1": {[]rbac.Request{
		{Verb: "can-i-lose-data-probe", Group: "probe.example", Resource: "probes"},
		{Verb: "can-i-lose-data-probe", Group: "", Resource: "probes"},
	}},
}

// knownDifferences are cases where the two tools answer different
// questions, with the reason. There are none at present.
var knownDifferences = map[string]string{}

var subjectRE = regexp.MustCompile(`Subject: ([A-Za-z]+)-(\S+) `)

func TestKubescapeRBACRules(t *testing.T) {
	dir := os.Getenv("CORPUS_DIR")
	if dir == "" {
		t.Skip("CORPUS_DIR is not set")
	}
	root := filepath.Join(dir, "kubescape-regolibrary")
	compared := 0
	for rule, capab := range rules {
		cases, _ := filepath.Glob(filepath.Join(root, rule, "test", "*"))
		// A mistyped rule directory must not silently compare nothing.
		if len(cases) == 0 {
			t.Errorf("%s: no test cases found", rule)
		}
		for _, c := range cases {
			inv, err := inventory.LoadFiles([]string{filepath.Join(c, "input")}, "")
			if err != nil {
				t.Fatalf("%s: %v", c, err)
			}
			ev, err := rbac.NewEvaluator(inv.Roles, inv.ClusterRoles, inv.RoleBindings, inv.ClusterRoleBindings)
			if err != nil {
				t.Fatal(err)
			}
			want := expectedSubjects(t, filepath.Join(c, "expected.json"))
			got := map[string]bool{}
			for key, subj := range subjectsOf(inv) {
				if flagged(ev, subj, capab, namespacesOf(inv)) {
					got[key] = true
				}
			}
			compared++
			if why, ok := knownDifferences[rule+"/"+filepath.Base(c)]; ok {
				t.Logf("%s/%s: known difference: %s", rule, filepath.Base(c), why)
				continue
			}
			if missing, extra := diff(want, got); len(missing)+len(extra) > 0 {
				t.Errorf("%s/%s: missing %v, extra %v", rule, filepath.Base(c), missing, extra)
			}
		}
	}
	if compared < 20 {
		t.Fatalf("only %d cases compared; is CORPUS_DIR right?", compared)
	}
	t.Logf("%d Kubescape cases compared", compared)
}

// clusterScoped resources are never granted by a RoleBinding, so they are
// only asked about without a namespace.
// (The bind check on clusterroles runs in the namespace of the RoleBinding
// being created, so clusterroles are asked about in namespaces too.)
var clusterScoped = map[string]bool{"nodes": true, "certificatesigningrequests": true, "users": true, "groups": true}

func flagged(ev *rbac.Evaluator, subj rbac.Subject, c capability, namespaces []string) bool {
	for _, req := range c.requests {
		if ev.Allowed(subj, req) != nil {
			return true
		}
		if clusterScoped[req.Resource] {
			continue
		}
		for _, ns := range namespaces {
			r := req
			r.Namespace = ns
			if ev.Allowed(subj, r) != nil {
				return true
			}
		}
	}
	return false
}

// subjectsOf returns every binding subject, keyed as Kubescape names them.
func subjectsOf(inv *inventory.Inventory) map[string]rbac.Subject {
	out := map[string]rbac.Subject{}
	add := func(kind, name, ns string) {
		switch kind {
		case "User":
			out["User-"+name] = rbac.Subject{User: name}
		case "Group":
			out["Group-"+name] = rbac.Subject{User: "someone", Groups: []string{name}}
		case "ServiceAccount":
			out["ServiceAccount-"+name] = rbac.ForServiceAccount(ns, name)
		}
	}
	for _, b := range inv.ClusterRoleBindings {
		for _, s := range b.Subjects {
			add(s.Kind, s.Name, s.Namespace)
		}
	}
	for _, b := range inv.RoleBindings {
		for _, s := range b.Subjects {
			ns := s.Namespace
			if ns == "" {
				ns = b.Namespace
			}
			add(s.Kind, s.Name, ns)
		}
	}
	return out
}

func namespacesOf(inv *inventory.Inventory) []string {
	set := map[string]bool{"default": true}
	for _, b := range inv.RoleBindings {
		set[b.Namespace] = true
	}
	var out []string
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

func expectedSubjects(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var alerts []struct {
		AlertMessage string `json:"alertMessage"`
	}
	if err := json.Unmarshal(data, &alerts); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	out := map[string]bool{}
	for _, a := range alerts {
		if m := subjectRE.FindStringSubmatch(a.AlertMessage + " "); m != nil {
			out[m[1]+"-"+strings.TrimSpace(m[2])] = true
		}
	}
	return out
}

func diff(want, got map[string]bool) (missing, extra []string) {
	for k := range want {
		if !got[k] {
			missing = append(missing, k)
		}
	}
	for k := range got {
		if !want[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}
