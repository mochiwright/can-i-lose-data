package inventory

import (
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/mokshitha-y/can-i-lose-data/internal/rbac"
)

func TestBuiltinClusterRoles(t *testing.T) {
	crs, err := BuiltinClusterRoles()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, cr := range crs {
		names[cr.Name] = true
	}
	for _, want := range []string{"admin", "cluster-admin", "edit", "view", "system:aggregate-to-edit",
		"system:persistent-volume-provisioner", "system:controller:persistent-volume-binder", "system:controller:namespace-controller"} {
		if !names[want] {
			t.Errorf("missing built-in role %s", want)
		}
	}
	if len(crs) != 73 {
		t.Errorf("want the 73 roles of Kubernetes %s, got %d", BuiltinRolesVersion, len(crs))
	}

	// The built-in edit role, resolved through aggregation, is enough to
	// destroy data: it can delete claims, create pods and exec into them.
	ev, err := rbac.NewEvaluator(nil, crs, []rbacv1.RoleBinding{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "edit"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "shop", Name: "agent"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	agent := rbac.ForServiceAccount("shop", "agent")
	for _, r := range []rbac.Request{
		{Verb: "delete", Resource: "persistentvolumeclaims", Namespace: "shop", Name: "data"},
		{Verb: "create", Resource: "pods", Namespace: "shop"},
		{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: "shop", Name: "p"},
		{Verb: "create", Resource: "serviceaccounts", Subresource: "token", Namespace: "shop", Name: "x"},
	} {
		if ev.Allowed(agent, r) == nil {
			t.Errorf("edit should allow %+v", r)
		}
	}
	if ev.Allowed(agent, rbac.Request{Verb: "delete", Resource: "namespaces", Namespace: "shop", Name: "shop"}) != nil {
		t.Error("edit must not allow deleting the namespace")
	}
	view, _ := rbac.NewEvaluator(nil, crs, []rbacv1.RoleBinding{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "view"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "shop", Name: "agent"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"},
	}}, nil)
	if view.Allowed(agent, rbac.Request{Verb: "delete", Resource: "persistentvolumeclaims", Namespace: "shop", Name: "data"}) != nil {
		t.Error("view must not allow deletes")
	}
}

func TestAddBuiltinRoles(t *testing.T) {
	inv := New()
	err := inv.AddManifests([]byte(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: view}
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: shop}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
`))
	if err != nil {
		t.Fatal(err)
	}
	used, err := inv.AddBuiltinRoles()
	if err != nil {
		t.Fatal(err)
	}
	// view is defined in the input, so the input's version wins.
	if !slices.Equal(used, []string{"cluster-admin"}) {
		t.Fatalf("used: %v", used)
	}
	count := 0
	for _, cr := range inv.ClusterRoles {
		if cr.Name == "view" {
			count++
			if len(cr.Rules) != 0 {
				t.Fatal("the input's view role was replaced")
			}
		}
	}
	if count != 1 {
		t.Fatalf("view appears %d times", count)
	}
}

func TestMissingRoles(t *testing.T) {
	inv := New()
	err := inv.AddManifests([]byte(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gone}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: shop}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: local}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: local, namespace: other}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := inv.MissingRoles()
	want := []string{"ClusterRole gone", "Role shop/local"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
