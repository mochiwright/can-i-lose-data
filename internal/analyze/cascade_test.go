package analyze

import (
	"slices"
	"strings"
	"testing"
)

// The cascades in this file were checked against a real API server and
// garbage collector by test/e2e (TestGarbageCollectorCascades).

// pgCRD defines Postgres with an irregular plural, so a guess would be wrong.
const pgCRD = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: postgresql.db.example.com}
spec:
  group: db.example.com
  names: {kind: Postgres, plural: postgresql}
  scope: Namespaced
`

// ownedBy returns claim shop/data with the given policy, owned by obj, an
// "apiVersion, kind, name" ownerReference body.
func ownedBy(policy, ref string) string {
	return strings.Replace(claim(policy), "name: data, namespace: shop}",
		"name: data, namespace: shop, ownerReferences: [{"+ref+", uid: u}]}", 1)
}

var pgClaim = ownedBy("Delete", "apiVersion: db.example.com/v1, kind: Postgres, name: main")

const delCRD = `{apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [delete]}`

func vector(f Finding, kind string) *Vector {
	for i := range f.Vectors {
		if f.Vectors[i].Kind == kind {
			return &f.Vectors[i]
		}
	}
	return nil
}

func TestDeleteCRDOfTheOwner(t *testing.T) {
	f := only(t, run(t, pgClaim, pgCRD, grant("crb", delCRD)))
	v := vector(f, "delete-crd")
	if f.Verdict != Unrecoverable || v == nil || !slices.Equal(kinds(f), []string{"delete-crd"}) {
		t.Fatalf("got %+v", f)
	}
	want := "deleting CRD postgresql.db.example.com deletes every Postgres, including main, which owns the claim"
	if !strings.Contains(v.Steps[0], want) || strings.Contains(v.Steps[0], "guessed") {
		t.Fatalf("step: %q", v.Steps[0])
	}

	// The permission is checked by name.
	named := `{apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [delete], resourceNames: [postgresql.db.example.com]}`
	if f := only(t, run(t, pgClaim, pgCRD, grant("crb", named))); vector(f, "delete-crd") == nil {
		t.Fatalf("named CRD: got %+v", f)
	}
	other := strings.Replace(named, "postgresql.db", "mysqls.db", 1)
	if f := only(t, run(t, pgClaim, pgCRD, grant("crb", other))); f.Verdict != Safe {
		t.Fatalf("other CRD: got %+v", f)
	}
	// deletecollection on CRDs deletes them too.
	coll := strings.Replace(delCRD, "[delete]", "[deletecollection]", 1)
	if f := only(t, run(t, pgClaim, pgCRD, grant("crb", coll))); vector(f, "delete-crd") == nil {
		t.Fatalf("deletecollection: got %+v", f)
	}
	// A kept disk survives.
	retained := ownedBy("Retain", "apiVersion: db.example.com/v1, kind: Postgres, name: main")
	if f := only(t, run(t, retained, pgCRD, grant("crb", delCRD))); f.Verdict != Recoverable {
		t.Fatalf("Retain: got %+v", f)
	}
}

func TestDeleteCRDWithoutTheDefinitionGuessesItsName(t *testing.T) {
	// Without the CRD, the plural is guessed (postgreses), so only a
	// permission on the guessed name or on every CRD matches.
	f := only(t, run(t, pgClaim, grant("crb", delCRD)))
	v := vector(f, "delete-crd")
	if v == nil || !strings.Contains(v.Steps[0], "CRD postgreses.db.example.com") || !strings.Contains(v.Steps[0], "guessed") {
		t.Fatalf("got %+v", f)
	}
}

func TestBuiltinOwnerHasNoCRD(t *testing.T) {
	sts := ownedBy("Delete", "apiVersion: apps/v1, kind: StatefulSet, name: db")
	if f := only(t, run(t, sts, grant("crb", `{apiGroups: ["*"], resources: [customresourcedefinitions], verbs: [delete]}`))); f.Verdict != Safe {
		t.Fatalf("got %+v", f)
	}
}

func TestDeleteCRDOfTheOwnersOwner(t *testing.T) {
	// Postgres main is owned by Tenant acme of another CRD.
	pg := `
apiVersion: db.example.com/v1
kind: Postgres
metadata:
  name: main
  namespace: shop
  ownerReferences: [{apiVersion: ops.example.com/v1, kind: Tenant, name: acme, uid: t}]
`
	named := `{apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [delete], resourceNames: [tenants.ops.example.com]}`
	f := only(t, run(t, pgClaim, pgCRD, pg, grant("crb", named)))
	v := vector(f, "delete-crd")
	if v == nil || !strings.Contains(v.Steps[0], "including acme, which owns the claim through Postgres main") {
		t.Fatalf("got %+v", f)
	}
}

func TestForgeTheOwnersOwnerReferences(t *testing.T) {
	for _, tt := range []struct {
		name, claim, rule, want string
	}{
		{"statefulset", ownedBy("Delete", "apiVersion: apps/v1, kind: StatefulSet, name: db"),
			`{apiGroups: [apps], resources: [statefulsets], verbs: [patch]}`, "patch statefulsets in shop"},
		{"custom resource", pgClaim,
			`{apiGroups: [db.example.com], resources: [postgresql], verbs: [update], resourceNames: [main]}`, "update postgresql in shop"},
	} {
		docs := []string{tt.claim, grant("rb", tt.rule)}
		if tt.name == "custom resource" {
			docs = append(docs, pgCRD)
		}
		f := only(t, run(t, docs...))
		v := vector(f, "forge-owner")
		if f.Verdict != Unrecoverable || v == nil || len(f.Vectors) != 1 {
			t.Fatalf("%s: got %+v", tt.name, f)
		}
		if !strings.Contains(v.Steps[0], tt.want) || !strings.Contains(v.Steps[0], "replacing its ownerReferences") {
			t.Fatalf("%s: step %q", tt.name, v.Steps[0])
		}
	}
	// Patching another object, or only the status, does nothing.
	for _, rule := range []string{
		`{apiGroups: [apps], resources: [statefulsets], verbs: [patch], resourceNames: [other]}`,
		`{apiGroups: [apps], resources: [statefulsets/status], verbs: [patch]}`,
	} {
		sts := ownedBy("Delete", "apiVersion: apps/v1, kind: StatefulSet, name: db")
		if f := only(t, run(t, sts, grant("rb", rule))); f.Verdict != Safe {
			t.Fatalf("%s: got %+v", rule, f)
		}
	}
}

func TestForgeAStatefulSetWithoutTheReference(t *testing.T) {
	// Manifests may lack the ownerReference the controller adds; the
	// retention policy says the claim goes with the StatefulSet.
	sts := `
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec:
  persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete}
  volumeClaimTemplates: [{metadata: {name: data}}]
`
	stsClaim := strings.Replace(claim("Delete"), "name: data, namespace", "name: data-db-0, namespace", 1)
	f := only(t, run(t, stsClaim, sts, grant("rb", `{apiGroups: [apps], resources: [statefulsets], verbs: [update]}`)))
	// Updating it also changes its pod template (wipe-new-pod).
	if f.Verdict != Unrecoverable || !slices.Equal(kinds(f), []string{"forge-owner", "wipe-new-pod"}) {
		t.Fatalf("got %+v", f)
	}
}

func TestClusterScopedOwner(t *testing.T) {
	crd := `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: tenants.ops.example.com}
spec:
  group: ops.example.com
  names: {kind: Tenant, plural: tenants}
  scope: Cluster
`
	owned := ownedBy("Delete", "apiVersion: ops.example.com/v1, kind: Tenant, name: acme")
	del := `{apiGroups: [ops.example.com], resources: [tenants], verbs: [delete]}`
	// A RoleBinding in the claim's namespace cannot delete a cluster-scoped
	// object.
	if f := only(t, run(t, owned, crd, grant("rb", del))); f.Verdict != Safe {
		t.Fatalf("RoleBinding: got %+v", f)
	}
	f := only(t, run(t, owned, crd, grant("crb", del)))
	v := vector(f, "delete-owner")
	if v == nil || !strings.Contains(v.Steps[0], "delete tenants cluster-wide") {
		t.Fatalf("ClusterRoleBinding: got %+v", f)
	}
}

func TestClusterScopedOwnerInManifestsWithoutNamespace(t *testing.T) {
	// A cluster-scoped custom resource has no namespace in its manifest; its
	// owners must still be found from a claim in any namespace.
	tenant := `
apiVersion: ops.example.com/v1
kind: Tenant
metadata:
  name: acme
  ownerReferences: [{apiVersion: ops.example.com/v1, kind: Org, name: big, uid: o}]
`
	owned := ownedBy("Delete", "apiVersion: ops.example.com/v1, kind: Tenant, name: acme")
	f := only(t, run(t, owned, tenant, grant("rb", `{apiGroups: [ops.example.com], resources: [orgs], verbs: [delete]}`)))
	if v := vector(f, "delete-owner"); v == nil || !strings.Contains(v.Steps[0], "Org big owns the claim through Tenant acme") {
		t.Fatalf("got %+v", f)
	}
}
