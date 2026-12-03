package rbac

import (
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func meta(ns, name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns, Name: name} }

func sa(ns, name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}
}

func rule(verbs, groups, resources []string, names ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{Verbs: verbs, APIGroups: groups, Resources: resources, ResourceNames: names}
}

var (
	core      = []string{""}
	deletePVC = rule([]string{"delete"}, core, []string{"persistentvolumeclaims"})
	agent     = ForServiceAccount("shop", "agent")
)

func mustEval(t *testing.T, roles []rbacv1.Role, crs []rbacv1.ClusterRole, rbs []rbacv1.RoleBinding, crbs []rbacv1.ClusterRoleBinding) *Evaluator {
	t.Helper()
	e, err := NewEvaluator(roles, crs, rbs, crbs)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func pvcReq(ns string) Request {
	return Request{Verb: "delete", Resource: "persistentvolumeclaims", Namespace: ns, Name: "data"}
}

func TestRoleBindingIsNamespaced(t *testing.T) {
	e := mustEval(t,
		[]rbacv1.Role{{ObjectMeta: meta("shop", "r"), Rules: []rbacv1.PolicyRule{deletePVC}}},
		nil,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "r"}}},
		nil)
	if g := e.Allowed(agent, pvcReq("shop")); len(g) != 1 || g[0].String() != "RoleBinding shop/rb -> Role shop/r" {
		t.Fatalf("shop: got %v", g)
	}
	if g := e.Allowed(agent, pvcReq("other")); g != nil {
		t.Fatalf("other namespace must be denied, got %v", g)
	}
	if g := e.Allowed(agent, Request{Verb: "delete", Resource: "persistentvolumes", Name: "pv"}); g != nil {
		t.Fatalf("cluster-scoped must be denied, got %v", g)
	}
}

func TestClusterRoleViaRoleBindingStaysInNamespace(t *testing.T) {
	e := mustEval(t, nil,
		[]rbacv1.ClusterRole{{ObjectMeta: meta("", "edit"), Rules: []rbacv1.PolicyRule{deletePVC, rule([]string{"delete"}, core, []string{"persistentvolumes"})}}},
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}}},
		nil)
	if g := e.Allowed(agent, pvcReq("shop")); len(g) != 1 {
		t.Fatalf("shop: got %v", g)
	}
	if g := e.Allowed(agent, pvcReq("other")); g != nil {
		t.Fatalf("other: got %v", g)
	}
	if g := e.Allowed(agent, Request{Verb: "delete", Resource: "persistentvolumes", Name: "pv"}); g != nil {
		t.Fatalf("a RoleBinding must never grant cluster-scoped access, got %v", g)
	}
}

func TestClusterRoleBindingGrantsEverywhere(t *testing.T) {
	e := mustEval(t, nil,
		[]rbacv1.ClusterRole{{ObjectMeta: meta("", "admin"), Rules: []rbacv1.PolicyRule{rule([]string{"*"}, []string{"*"}, []string{"*"})}}},
		nil,
		[]rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "crb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "admin"}}})
	for _, r := range []Request{
		pvcReq("shop"), pvcReq("other"),
		{Verb: "delete", Resource: "persistentvolumes", Name: "pv"},
		{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: "x", Name: "p"},
		{Verb: "patch", Group: "snapshot.storage.k8s.io", Resource: "volumesnapshotcontents", Name: "c"},
	} {
		if g := e.Allowed(agent, r); len(g) != 1 || g[0].String() != "ClusterRoleBinding crb -> ClusterRole admin" {
			t.Errorf("%+v: got %v", r, g)
		}
	}
}

func TestRuleMatching(t *testing.T) {
	tests := []struct {
		name string
		rule rbacv1.PolicyRule
		req  Request
		want bool
	}{
		{"exact", deletePVC, pvcReq("shop"), true},
		{"other verb", deletePVC, Request{Verb: "get", Resource: "persistentvolumeclaims", Namespace: "shop"}, false},
		{"deletecollection is its own verb", deletePVC, Request{Verb: "deletecollection", Resource: "persistentvolumeclaims", Namespace: "shop"}, false},
		{"verb wildcard", rule([]string{"*"}, core, []string{"persistentvolumeclaims"}), pvcReq("shop"), true},
		{"wrong group", rule([]string{"delete"}, []string{"apps"}, []string{"persistentvolumeclaims"}), pvcReq("shop"), false},
		{"group wildcard", rule([]string{"delete"}, []string{"*"}, []string{"persistentvolumeclaims"}), pvcReq("shop"), true},
		{"resource wildcard", rule([]string{"delete"}, core, []string{"*"}), pvcReq("shop"), true},
		{"resourceNames match", rule([]string{"delete"}, core, []string{"persistentvolumeclaims"}, "data"), pvcReq("shop"), true},
		{"resourceNames mismatch", rule([]string{"delete"}, core, []string{"persistentvolumeclaims"}, "logs"), pvcReq("shop"), false},
		{"resourceNames never match any-object requests", rule([]string{"create"}, core, []string{"pods"}, "p"),
			Request{Verb: "create", Resource: "pods", Namespace: "shop"}, false},
		{"resource does not cover subresource", rule([]string{"create"}, core, []string{"pods"}),
			Request{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: "shop", Name: "p"}, false},
		{"explicit subresource", rule([]string{"create"}, core, []string{"pods/exec"}),
			Request{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: "shop", Name: "p"}, true},
		{"subresource wildcard", rule([]string{"create"}, core, []string{"*/exec"}),
			Request{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: "shop", Name: "p"}, true},
		{"subresource wildcard does not match parent", rule([]string{"create"}, core, []string{"*/exec"}),
			Request{Verb: "create", Resource: "pods", Namespace: "shop"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ruleAllows(tt.rule, tt.req); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSubjectMatching(t *testing.T) {
	cr := []rbacv1.ClusterRole{{ObjectMeta: meta("", "del"), Rules: []rbacv1.PolicyRule{deletePVC}}}
	tests := []struct {
		name    string
		subject rbacv1.Subject
		want    bool
	}{
		{"serviceaccount", sa("shop", "agent"), true},
		{"serviceaccount with empty namespace uses binding namespace", sa("", "agent"), true},
		{"serviceaccount in another namespace", sa("other", "agent"), false},
		{"other serviceaccount", sa("shop", "bot"), false},
		{"user name", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "system:serviceaccount:shop:agent"}, true},
		{"group all serviceaccounts", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:serviceaccounts"}, true},
		{"group namespace serviceaccounts", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:serviceaccounts:shop"}, true},
		{"group other namespace", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:serviceaccounts:other"}, false},
		{"group authenticated", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:authenticated"}, true},
		{"group unauthenticated", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:unauthenticated"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustEval(t, nil, cr,
				[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{tt.subject}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}}},
				nil)
			if got := len(e.Allowed(agent, pvcReq("shop"))) > 0; got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestServiceAccountSubjectInClusterRoleBindingNeedsNamespace(t *testing.T) {
	e := mustEval(t, nil,
		[]rbacv1.ClusterRole{{ObjectMeta: meta("", "del"), Rules: []rbacv1.PolicyRule{deletePVC}}},
		nil,
		[]rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "crb"), Subjects: []rbacv1.Subject{sa("", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}}})
	if g := e.Allowed(agent, pvcReq("shop")); g != nil {
		t.Fatalf("got %v", g)
	}
}

func TestNamespaceDeleteViaRoleBinding(t *testing.T) {
	e := mustEval(t, nil,
		[]rbacv1.ClusterRole{{ObjectMeta: meta("", "nsdel"), Rules: []rbacv1.PolicyRule{rule([]string{"delete"}, core, []string{"namespaces"})}}},
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "nsdel"}}},
		nil)
	own := Request{Verb: "delete", Resource: "namespaces", Namespace: "shop", Name: "shop"}
	other := Request{Verb: "delete", Resource: "namespaces", Namespace: "other", Name: "other"}
	if g := e.Allowed(agent, own); len(g) != 1 {
		t.Fatalf("own namespace: got %v", g)
	}
	if g := e.Allowed(agent, other); g != nil {
		t.Fatalf("other namespace: got %v", g)
	}
}

func TestAggregation(t *testing.T) {
	crs := []rbacv1.ClusterRole{
		{
			ObjectMeta:      meta("", "agg"),
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"agg": "true"}}}},
		},
		{ObjectMeta: metav1.ObjectMeta{Name: "part", Labels: map[string]string{"agg": "true"}}, Rules: []rbacv1.PolicyRule{deletePVC}},
		{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Labels: map[string]string{"agg": "false"}},
			Rules: []rbacv1.PolicyRule{rule([]string{"create"}, core, []string{"pods"})}},
	}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "agg"}}},
		nil)
	if g := e.Allowed(agent, pvcReq("shop")); len(g) != 1 {
		t.Fatalf("aggregated rule missing: %v", g)
	}
	if g := e.Allowed(agent, Request{Verb: "create", Resource: "pods", Namespace: "shop"}); g != nil {
		t.Fatalf("unmatched role leaked in: %v", g)
	}
}

func TestInvalidAggregationSelector(t *testing.T) {
	crs := []rbacv1.ClusterRole{{
		ObjectMeta: meta("", "agg"),
		AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: "Bogus"}},
		}}},
	}}
	if _, err := NewEvaluator(nil, crs, nil, nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestMissingRoleGrantsNothing(t *testing.T) {
	e := mustEval(t, nil, nil,
		[]rbacv1.RoleBinding{
			{ObjectMeta: meta("shop", "a"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "gone"}},
			{ObjectMeta: meta("shop", "b"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "gone"}},
		},
		[]rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "c"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "gone"}}})
	if g := e.Allowed(agent, pvcReq("shop")); g != nil {
		t.Fatalf("got %v", g)
	}
}

func TestGrantsAreSortedAndComplete(t *testing.T) {
	crs := []rbacv1.ClusterRole{{ObjectMeta: meta("", "del"), Rules: []rbacv1.PolicyRule{deletePVC}}}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "z"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}}},
		[]rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "a"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}}})
	g := e.Allowed(agent, pvcReq("shop"))
	if len(g) != 2 || g[0].Binding != "ClusterRoleBinding a" || g[1].Binding != "RoleBinding shop/z" {
		t.Fatalf("got %v", g)
	}
}

func TestAllowedAny(t *testing.T) {
	crs := []rbacv1.ClusterRole{{ObjectMeta: meta("", "dc"), Rules: []rbacv1.PolicyRule{rule([]string{"deletecollection"}, core, []string{"persistentvolumeclaims"})}}}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "dc"}}},
		nil)
	verb, g := e.AllowedAny(agent, pvcReq("shop"), "delete", "deletecollection")
	if verb != "deletecollection" || len(g) != 1 {
		t.Fatalf("got %q %v", verb, g)
	}
	if verb, g := e.AllowedAny(agent, pvcReq("shop"), "patch"); verb != "" || g != nil {
		t.Fatalf("got %q %v", verb, g)
	}
}

func TestNonServiceAccountSubject(t *testing.T) {
	crs := []rbacv1.ClusterRole{{ObjectMeta: meta("", "del"), Rules: []rbacv1.PolicyRule{deletePVC}}}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}}},
		nil)
	user := Subject{User: "alice"}
	if g := e.Allowed(user, pvcReq("shop")); g != nil {
		t.Fatalf("a user must not match a ServiceAccount subject, got %v", g)
	}
	if user.String() != "user alice" || agent.String() != "serviceaccount shop/agent" {
		t.Fatalf("String: %q %q", user, agent)
	}
}

func TestNestedAggregation(t *testing.T) {
	// my-admin aggregates my-edit, which aggregates pvc-deleter; this is the
	// admin -> edit -> view shape of the built-in roles.
	crs := []rbacv1.ClusterRole{
		{ObjectMeta: meta("", "my-admin"),
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"agg-admin": "true"}}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "my-edit", Labels: map[string]string{"agg-admin": "true"}},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"agg-edit": "true"}}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "pvc-deleter", Labels: map[string]string{"agg-edit": "true"}}, Rules: []rbacv1.PolicyRule{deletePVC}},
	}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "my-admin"}}},
		nil)
	if g := e.Allowed(agent, pvcReq("shop")); len(g) != 1 {
		t.Fatalf("nested aggregation not resolved: %v", g)
	}
}

func TestAggregationCycleTerminates(t *testing.T) {
	crs := []rbacv1.ClusterRole{
		{ObjectMeta: metav1.ObjectMeta{Name: "a", Labels: map[string]string{"x": "1"}},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"x": "2"}}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b", Labels: map[string]string{"x": "2"}},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"x": "1"}}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "leaf", Labels: map[string]string{"x": "2"}}, Rules: []rbacv1.PolicyRule{deletePVC}},
	}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "a"}}},
		nil)
	if g := e.Allowed(agent, pvcReq("shop")); len(g) != 1 {
		t.Fatalf("got %v", g)
	}
}

func TestAggregatedRoleOwnRulesAreReplaced(t *testing.T) {
	// The controller overwrites an aggregated role's rules with the rules it
	// selects, so rules written into the manifest itself do not apply.
	crs := []rbacv1.ClusterRole{{
		ObjectMeta:      meta("", "agg"),
		AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"none": "true"}}}},
		Rules:           []rbacv1.PolicyRule{deletePVC},
	}}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "agg"}}},
		nil)
	if g := e.Allowed(agent, pvcReq("shop")); g != nil {
		t.Fatalf("got %v", g)
	}
}

func TestDeletecollectionIgnoresName(t *testing.T) {
	crs := []rbacv1.ClusterRole{{ObjectMeta: meta("", "dc"),
		Rules: []rbacv1.PolicyRule{rule([]string{"deletecollection"}, core, []string{"persistentvolumeclaims"}, "data")}}}
	e := mustEval(t, nil, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "dc"}}},
		nil)
	req := pvcReq("shop")
	req.Verb = "deletecollection"
	if g := e.Allowed(agent, req); g != nil {
		t.Fatalf("deletecollection with resourceNames must be denied, got %v", g)
	}
}

func TestSuperuserGroupBypassesRBAC(t *testing.T) {
	e := mustEval(t, nil, nil, nil, nil)
	su := Subject{User: "root", Groups: []string{SuperuserGroup}}
	g := e.Allowed(su, Request{Verb: "delete", Resource: "persistentvolumes", Name: "pv"})
	if len(g) != 1 || g[0].Binding != "group system:masters" {
		t.Fatalf("got %v", g)
	}
	if e.Allowed(Subject{User: "root"}, Request{Verb: "delete", Resource: "persistentvolumes", Name: "pv"}) != nil {
		t.Fatal("a user outside system:masters must not be a superuser")
	}
}

func TestRealGrantsSortBeforeHypothetical(t *testing.T) {
	crs := []rbacv1.ClusterRole{{ObjectMeta: meta("", "del"), Rules: []rbacv1.PolicyRule{deletePVC}}}
	e := mustEval(t, nil, crs, nil, []rbacv1.ClusterRoleBinding{
		{ObjectMeta: meta("", HypotheticalMarker+": made up>"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}},
		{ObjectMeta: meta("", "zzz-real"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "del"}},
	})
	g := e.Allowed(agent, pvcReq("shop"))
	if len(g) != 2 || g[0].Binding != "ClusterRoleBinding zzz-real" || !g[1].Hypothetical() {
		t.Fatalf("got %v", g)
	}
}

func TestBindingsToTheWrongRoleKindGrantNothing(t *testing.T) {
	roles := []rbacv1.Role{{ObjectMeta: meta("shop", "r"), Rules: []rbacv1.PolicyRule{deletePVC}}}
	crs := []rbacv1.ClusterRole{{ObjectMeta: meta("", "r"), Rules: []rbacv1.PolicyRule{deletePVC}}}
	e := mustEval(t, roles, crs,
		[]rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "Something", Name: "r"}}},
		// The API rejects a ClusterRoleBinding to a Role.
		[]rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "crb"), Subjects: []rbacv1.Subject{sa("shop", "agent")}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "r"}}})
	if g := e.Allowed(agent, pvcReq("shop")); g != nil {
		t.Fatalf("got %v", g)
	}
}

func TestWidenedGrantsSortAfterDirectOnes(t *testing.T) {
	g := []Grant{{Binding: "ClusterRoleBinding a", Role: "ClusterRole x " + WidenedMarker + " y>"}, {Binding: "RoleBinding shop/z", Role: "Role shop/r"}}
	if !g[0].Hypothetical() || g[1].Hypothetical() {
		t.Fatal("widened roles are hypothetical, direct ones are not")
	}
}

func TestBindingsListsEveryBindingOfTheSubject(t *testing.T) {
	agent := ForServiceAccount("shop", "agent")
	subjects := []rbacv1.Subject{{Kind: "ServiceAccount", Name: "agent", Namespace: "shop"}}
	other := []rbacv1.Subject{{Kind: "ServiceAccount", Name: "other", Namespace: "shop"}}
	crbs := []rbacv1.ClusterRoleBinding{
		{ObjectMeta: metav1.ObjectMeta{Name: "wide"}, Subjects: subjects, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "bad-kind"}, Subjects: subjects, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "x"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "not-mine"}, Subjects: other, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}},
		{ObjectMeta: metav1.ObjectMeta{Name: HypotheticalMarker + " made up>"}, Subjects: subjects, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}},
	}
	rbs := []rbacv1.RoleBinding{
		{ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: "a"}, Subjects: subjects, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "missing"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "reuse", Namespace: "b"}, Subjects: subjects, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "odd", Namespace: "b"}, Subjects: subjects, RoleRef: rbacv1.RoleRef{Kind: "User", Name: "x"}},
	}
	e, err := NewEvaluator(nil, nil, rbs, crbs)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range e.Bindings(agent) {
		got = append(got, g.String())
	}
	want := []string{
		"ClusterRoleBinding wide -> ClusterRole edit",
		"RoleBinding a/local -> Role a/missing",
		"RoleBinding b/reuse -> ClusterRole view",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	admin := Subject{User: "root", Groups: []string{SuperuserGroup}}
	if g := e.Bindings(admin); len(g) != 1 || g[0] != superuserGrant {
		t.Fatalf("superuser: %v", g)
	}
}
