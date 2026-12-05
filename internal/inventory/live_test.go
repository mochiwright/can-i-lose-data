package inventory

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	k8stesting "k8s.io/client-go/testing"
)

func snapshotObjects() []runtime.Object {
	snap := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshot",
		"metadata": map[string]any{"name": "s1", "namespace": "shop"},
		"spec":     map[string]any{"source": map[string]any{"persistentVolumeClaimName": "data"}},
		"status":   map[string]any{"boundVolumeSnapshotContentName": "c1", "readyToUse": true},
	}}
	content := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshotContent",
		"metadata": map[string]any{"name": "c1"},
		"spec":     map[string]any{"deletionPolicy": "Retain"},
	}}
	return []runtime.Object{snap, content}
}

func fakeDynamic(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return fakeDynamicWith(nil, objs...)
}

// fakeDynamicWith also serves the given extra resources, such as custom
// resources, keyed by resource with their list kinds.
func fakeDynamicWith(extra map[schema.GroupVersionResource]string, objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{
		snapshotsGVR: "VolumeSnapshotList",
		contentsGVR:  "VolumeSnapshotContentList",
		crdsGVR:      "CustomResourceDefinitionList",
		{Group: VeleroGroup, Version: "v1", Resource: "backups"}:                "BackupList",
		{Group: VeleroGroup, Version: "v1", Resource: "backupstoragelocations"}: "BackupStorageLocationList",
	}
	for k, v := range extra {
		kinds[k] = v
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objs...)
}

func TestLoadFromClients(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "shop"}, Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv1"}},
		&corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv1"}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "shop"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "shop"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "cr"}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "rb", Namespace: "shop"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "crb"}},
	)
	inv, notes, err := loadFromClients(context.Background(), cs, fakeDynamic(snapshotObjects()...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes %v", notes)
	}
	if len(inv.Namespaces) != 1 || len(inv.PVCs) != 1 || len(inv.PVs) != 1 || len(inv.Pods) != 1 ||
		len(inv.Roles) != 1 || len(inv.ClusterRoles) != 1 || len(inv.RoleBindings) != 1 || len(inv.ClusterRoleBindings) != 1 {
		t.Fatalf("unexpected counts: %+v", inv)
	}
	if len(inv.Snapshots) != 1 || inv.Snapshots[0].ContentName != "c1" || inv.Contents["c1"].DeletionPolicy != "Retain" {
		t.Fatalf("snapshots: %+v %+v", inv.Snapshots, inv.Contents)
	}
}

func TestLoadFromClientsWithoutSnapshotAPI(t *testing.T) {
	dyn := fakeDynamic()
	dyn.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: SnapshotGroup, Resource: "volumesnapshots"}, "")
	})
	_, notes, err := loadFromClients(context.Background(), fake.NewSimpleClientset(), dyn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "not installed") {
		t.Fatalf("notes: %v", notes)
	}
}

func TestLoadFromClientsForbidden(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", nil)
	})
	_, _, err := loadFromClients(context.Background(), cs, fakeDynamic(), nil)
	if err == nil || !strings.Contains(err.Error(), "needs list access to pods") {
		t.Fatalf("got %v", err)
	}
}

func TestRESTConfig(t *testing.T) {
	if _, err := RESTConfig("does-not-exist", ""); err == nil {
		t.Fatal("missing kubeconfig must fail")
	}
}

func TestLoadTokenSecretMetadata(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	tok := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "deployer-token", Namespace: "ci",
			Annotations: map[string]string{corev1.ServiceAccountNameKey: "deployer"}},
	}
	md := metadatafake.NewSimpleMetadataClient(scheme, tok)
	var sawSelector string
	md.PrependReactor("list", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		sawSelector = a.(k8stesting.ListAction).GetListRestrictions().Fields.String()
		return false, nil, nil
	})
	inv, _, err := loadFromClients(context.Background(), fake.NewSimpleClientset(), fakeDynamic(), md)
	if err != nil {
		t.Fatal(err)
	}
	if sawSelector != "type=kubernetes.io/service-account-token" {
		t.Fatalf("secrets must be filtered by type on the server, got selector %q", sawSelector)
	}
	if len(inv.TokenSecrets) != 1 || inv.TokenSecrets[0].ServiceAccount != "deployer" {
		t.Fatalf("got %+v", inv.TokenSecrets)
	}
}

func TestSecretsForbiddenIsANote(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	md := metadatafake.NewSimpleMetadataClient(scheme)
	md.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", nil)
	})
	_, notes, err := loadFromClients(context.Background(), fake.NewSimpleClientset(), fakeDynamic(), md)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "token Secrets were not checked") {
		t.Fatalf("notes: %v", notes)
	}
}
