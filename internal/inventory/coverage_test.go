package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	k8stesting "k8s.io/client-go/testing"
)

func om(ns, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: ns, Name: name,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "x/v1", Kind: "Owner", Name: "o", UID: "u"}}}
}

func TestLoadWorkloadsWebhooksAndVelero(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&appsv1.StatefulSet{ObjectMeta: om("a", "sts")},
		&appsv1.Deployment{ObjectMeta: om("a", "dep")},
		&appsv1.ReplicaSet{ObjectMeta: om("a", "rs")},
		&appsv1.DaemonSet{ObjectMeta: om("a", "ds")},
		&batchv1.Job{ObjectMeta: om("a", "job")},
		&batchv1.CronJob{ObjectMeta: om("a", "cron")},
		&corev1.ReplicationController{ObjectMeta: om("a", "rc")},
		&admissionv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "injector"}},
	)
	velero := func(kind, name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "velero.io/v1", "kind": kind,
			"metadata": map[string]any{"name": name, "namespace": "velero"},
		}}
	}
	inv, _, err := loadFromClients(context.Background(), cs, fakeDynamic(velero("Backup", "nightly"), velero("BackupStorageLocation", "default")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Workloads) != 7 || len(inv.StatefulSets) != 1 || len(inv.MutatingWebhooks) != 1 {
		t.Fatalf("workloads %d, statefulsets %d, webhooks %d", len(inv.Workloads), len(inv.StatefulSets), len(inv.MutatingWebhooks))
	}
	for _, w := range inv.Workloads {
		if inv.OwnersOf(w.Group, kindOf(w.Resource), w.Namespace, w.Name) == nil {
			t.Errorf("owners of %+v not recorded", w)
		}
	}
	if len(inv.VeleroBackups) != 1 || len(inv.VeleroLocations) != 1 {
		t.Fatalf("velero: %+v %+v", inv.VeleroBackups, inv.VeleroLocations)
	}
}

func kindOf(resource string) string {
	for gk, r := range WorkloadResources {
		if r == resource {
			return gk.Kind
		}
	}
	return ""
}

func TestEveryListErrorIsReported(t *testing.T) {
	for _, res := range []string{"namespaces", "persistentvolumeclaims", "persistentvolumes", "pods", "serviceaccounts",
		"statefulsets", "deployments", "replicasets", "daemonsets", "jobs", "cronjobs", "replicationcontrollers",
		"mutatingwebhookconfigurations", "roles", "clusterroles", "rolebindings", "clusterrolebindings"} {
		t.Run(res, func(t *testing.T) {
			cs := fake.NewSimpleClientset()
			cs.PrependReactor("list", res, func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("boom")
			})
			_, _, err := loadFromClients(context.Background(), cs, fakeDynamic(), nil)
			if err == nil || !strings.Contains(err.Error(), "listing "+res+": boom") {
				t.Fatalf("got %v", err)
			}
		})
	}
	for _, res := range []string{"backups", "volumesnapshots"} {
		t.Run(res, func(t *testing.T) {
			dyn := fakeDynamic()
			dyn.PrependReactor("list", res, func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: res}, "", nil)
			})
			_, _, err := loadFromClients(context.Background(), fake.NewSimpleClientset(), dyn, nil)
			if err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("secrets", func(t *testing.T) {
		scheme := runtime.NewScheme()
		if err := metav1.AddMetaToScheme(scheme); err != nil {
			t.Fatal(err)
		}
		md := metadatafake.NewSimpleMetadataClient(scheme)
		md.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("boom")
		})
		_, _, err := loadFromClients(context.Background(), fake.NewSimpleClientset(), fakeDynamic(), md)
		if err == nil || !strings.Contains(err.Error(), "listing secrets: boom") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestPaginateFollowsContinueTokens(t *testing.T) {
	var seen []string
	err := paginate(func(o metav1.ListOptions) (string, error) {
		seen = append(seen, o.Continue)
		if len(seen) < 3 {
			return "page" + string(rune('0'+len(seen))), nil
		}
		return "", nil
	})
	if err != nil || strings.Join(seen, ",") != ",page1,page2" {
		t.Fatalf("got %v %v", seen, err)
	}
}

func TestFileErrors(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked.yaml")
	if err := os.WriteFile(locked, []byte("apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles([]string{locked}, ""); err == nil {
		t.Fatal("unreadable file must fail")
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(sub, 0o755) }()
	if _, err := LoadFiles([]string{dir}, ""); err == nil {
		t.Fatal("unreadable directory must fail")
	}
	if _, err := readCapped(t.TempDir()); err == nil {
		t.Fatal("reading a directory must fail")
	}
}

func TestFileTooLarge(t *testing.T) {
	old := maxManifestBytes
	maxManifestBytes = 10
	defer func() { maxManifestBytes = old }()
	p := filepath.Join(t.TempDir(), "big.yaml")
	if err := os.WriteFile(p, []byte(strings.Repeat("#", 11)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles([]string{p}, ""); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v", err)
	}
}

func TestBadListsAndTypes(t *testing.T) {
	for name, doc := range map[string]string{
		"list with a non-object item": "apiVersion: v1\nkind: List\nitems: [1]",
		"list item without a kind":    "apiVersion: v1\nkind: List\nitems: [{metadata: {name: x}}]",
		"pod with a bad spec":         "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: x",
	} {
		t.Run(name, func(t *testing.T) {
			if err := New().AddManifests([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestBrokenBuiltinRoles(t *testing.T) {
	old := builtinRoles
	builtinRoles = []byte("kind: [")
	defer func() { builtinRoles = old }()
	if _, err := BuiltinClusterRoles(); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := New().AddBuiltinRoles(); err == nil {
		t.Fatal("expected an error")
	}
}
