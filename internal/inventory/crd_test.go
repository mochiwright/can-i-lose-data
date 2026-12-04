package inventory

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func crdObject(name, group, kind, plural, scope string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": name},
		"spec": map[string]any{"group": group, "scope": scope,
			"names": map[string]any{"kind": kind, "plural": plural}},
	}}
}

func customObject(apiVersion, kind, ns, name string, owners ...map[string]any) *unstructured.Unstructured {
	md := map[string]any{"name": name}
	if ns != "" {
		md["namespace"] = ns
	}
	if len(owners) > 0 {
		refs := make([]any, len(owners))
		for i, o := range owners {
			refs[i] = o
		}
		md["ownerReferences"] = refs
	}
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": md}}
}

var (
	pgGVR     = schema.GroupVersionResource{Group: "db.example.com", Version: "v1", Resource: "postgresql"}
	tenantGVR = schema.GroupVersionResource{Group: "ops.example.com", Version: "v1", Resource: "tenants"}
)

// crdCluster has a claim owned by Postgres main, which is owned by the
// cluster-scoped Tenant acme, which is owned by Org big (no CRD).
func crdCluster() (*fake.Clientset, []runtime.Object) {
	cs, objs, _ := crdClusterParts()
	return cs, objs
}

// crdDynamic serves the CRDs and the custom resources under their real
// resource names (the fake client would guess "postgreses" from the kind).
func crdDynamic(t *testing.T) (*fake.Clientset, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	cs, crds, custom := crdClusterParts()
	dyn := fakeDynamicWith(map[schema.GroupVersionResource]string{pgGVR: "PostgresList", tenantGVR: "TenantList"}, crds...)
	for _, c := range custom {
		if err := dyn.Tracker().Create(c.gvr, c.obj, c.obj.GetNamespace()); err != nil {
			t.Fatal(err)
		}
	}
	return cs, dyn
}

type customItem struct {
	gvr schema.GroupVersionResource
	obj *unstructured.Unstructured
}

func crdClusterParts() (*fake.Clientset, []runtime.Object, []customItem) {
	cs := fake.NewSimpleClientset(&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
		Name: "data", Namespace: "shop",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "db.example.com/v1", Kind: "Postgres", Name: "main"}},
	}})
	return cs, []runtime.Object{
			crdObject("postgresql.db.example.com", "db.example.com", "Postgres", "postgresql", "Namespaced"),
			crdObject("tenants.ops.example.com", "ops.example.com", "Tenant", "tenants", "Cluster"),
			crdObject("broken.example.com", "example.com", "", "", "Namespaced"),
		}, []customItem{
			{pgGVR, customObject("db.example.com/v1", "Postgres", "shop", "main",
				map[string]any{"apiVersion": "ops.example.com/v1", "kind": "Tenant", "name": "acme", "uid": "t"})},
			{tenantGVR, customObject("ops.example.com/v1", "Tenant", "", "acme",
				map[string]any{"apiVersion": "ops.example.com/v1", "kind": "Org", "name": "big", "uid": "o"},
				map[string]any{"apiVersion": "not/a/version", "kind": "X", "name": "x", "uid": "x"})},
		}
}

func TestLiveCRDsAndCustomOwners(t *testing.T) {
	cs, dyn := crdDynamic(t)
	inv, notes, err := loadFromClients(context.Background(), cs, dyn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Fatalf("notes: %v", notes)
	}
	if c, ok := inv.CRDFor("ops.example.com", "Tenant"); !ok || c.Namespaced || c.Plural != "tenants" || c.Name != "tenants.ops.example.com" {
		t.Fatalf("tenant CRD: %+v %v", c, ok)
	}
	if c, ok := inv.CRDFor("db.example.com", "Postgres"); !ok || !c.Namespaced {
		t.Fatalf("postgres CRD: %+v %v", c, ok)
	}
	if len(inv.CRDs) != 2 {
		t.Fatalf("a CRD without kind or plural must be ignored: %v", inv.CRDs)
	}
	if refs := inv.OwnersOf("db.example.com", "Postgres", "shop", "main"); len(refs) != 1 || refs[0].Name != "acme" {
		t.Fatalf("postgres owners: %v", refs)
	}
	// The second level is read in the next round.
	if refs := inv.OwnersOf("ops.example.com", "Tenant", "shop", "acme"); len(refs) != 2 || refs[0].Name != "big" {
		t.Fatalf("tenant owners: %v", refs)
	}
}

func TestLiveCRDErrors(t *testing.T) {
	t.Run("crds forbidden", func(t *testing.T) {
		cs, objs := crdCluster()
		dyn := fakeDynamicWith(nil, objs...)
		dyn.PrependReactor("list", "customresourcedefinitions", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "customresourcedefinitions"}, "", nil)
		})
		inv, notes, err := loadFromClients(context.Background(), cs, dyn, nil)
		if err != nil || len(inv.CRDs) != 0 || !strings.Contains(strings.Join(notes, "\n"), "may not list customresourcedefinitions") {
			t.Fatalf("err %v, notes %v", err, notes)
		}
	})
	t.Run("crds fail", func(t *testing.T) {
		dyn := fakeDynamic()
		dyn.PrependReactor("list", "customresourcedefinitions", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("boom")
		})
		_, _, err := loadFromClients(context.Background(), fake.NewSimpleClientset(), dyn, nil)
		if err == nil || !strings.Contains(err.Error(), "listing customresourcedefinitions: boom") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("custom resource forbidden", func(t *testing.T) {
		cs, dyn := crdDynamic(t)
		dyn.PrependReactor("list", "postgresql", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "postgresql"}, "", nil)
		})
		inv, notes, err := loadFromClients(context.Background(), cs, dyn, nil)
		if err != nil || !strings.Contains(strings.Join(notes, "\n"), "could not list postgresql.db.example.com (Forbidden), so owner chains stop there") {
			t.Fatalf("err %v, notes %v", err, notes)
		}
		if refs := inv.OwnersOf("db.example.com", "Postgres", "shop", "main"); len(refs) != 0 {
			t.Fatalf("owners: %v", refs)
		}
	})
}

func TestCRDFromManifest(t *testing.T) {
	inv := New()
	err := inv.AddManifests([]byte(`
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: tenants.ops.example.com}
spec: {group: ops.example.com, scope: Cluster, names: {kind: Tenant, plural: tenants}}
---
apiVersion: ops.example.com/v1
kind: Tenant
metadata: {name: acme, ownerReferences: [{apiVersion: ops.example.com/v1, kind: Org, name: big, uid: o}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := inv.CRDFor("ops.example.com", "Tenant"); !ok || c.Namespaced {
		t.Fatalf("got %+v %v", c, ok)
	}
	if refs := inv.OwnersOf("ops.example.com", "Tenant", "elsewhere", "acme"); len(refs) != 1 {
		t.Fatalf("a cluster-scoped owner must be found from any namespace: %v", refs)
	}
}
