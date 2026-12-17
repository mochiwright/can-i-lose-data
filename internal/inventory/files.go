package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

// SnapshotGroup is the API group of the CSI snapshot kinds.
const SnapshotGroup = "snapshot.storage.k8s.io"

// maxManifestBytes caps each file read. It is a variable so tests can lower it.
var maxManifestBytes int64 = 64 << 20

// Stdin is the path that means standard input, as in
// "helm template ... | can-i-lose-data --from -".
const Stdin = "-"

// stdin is os.Stdin, replaced in tests.
var stdin io.Reader = os.Stdin

// LoadFiles reads every .yaml, .yml and .json file in paths (files or
// directories, walked recursively, or Stdin) into one inventory. Kinds the
// analysis does not use are skipped. Namespaced objects without a
// namespace are put in defaultNS, or in "default" when it is empty.
func LoadFiles(paths []string, defaultNS string) (*Inventory, error) {
	files, err := collectFiles(paths)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no .yaml, .yml or .json files found")
	}
	inv := New()
	if defaultNS != "" {
		inv.DefaultNamespace = defaultNS
	}
	for _, f := range files {
		var data []byte
		if f == Stdin {
			data, err = readAllCapped(stdin, "standard input")
		} else {
			data, err = readCapped(f)
		}
		if err != nil {
			return nil, err
		}
		if err := inv.AddManifests(data); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if f == Stdin {
			continue // no file to point at
		}
		// Absolute, so the location does not depend on where it is read.
		if abs, err := filepath.Abs(f); err == nil {
			f = abs
		}
		inv.recordSources(f, data)
	}
	return inv, nil
}

func collectFiles(paths []string) ([]string, error) {
	var out []string
	stdinSeen := false
	for _, p := range paths {
		if p == Stdin {
			if stdinSeen {
				return nil, errors.New("standard input (-) can be read only once")
			}
			stdinSeen = true
			out = append(out, p)
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml", ".json":
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// A close error on a file opened for reading loses nothing.
	defer func() { _ = f.Close() }()
	return readAllCapped(f, path)
}

func readAllCapped(r io.Reader, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxManifestBytes {
		return nil, fmt.Errorf("%s: file is larger than %d MiB", name, maxManifestBytes>>20)
	}
	return data, nil
}

// AddManifests decodes a stream of YAML or JSON documents and adds every
// supported object, including the items of List kinds.
func (inv *Inventory) AddManifests(data []byte) error {
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for doc := 1; ; doc++ {
		var raw map[string]any
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("document %d: %w", doc, err)
		}
		if len(raw) == 0 {
			continue // empty document between "---" separators
		}
		if err := inv.addObject(&unstructured.Unstructured{Object: raw}); err != nil {
			return fmt.Errorf("document %d: %w", doc, err)
		}
	}
}

func (inv *Inventory) addObject(u *unstructured.Unstructured) error {
	if u.IsList() {
		list, err := u.ToList()
		if err != nil {
			return err
		}
		for i := range list.Items {
			if err := inv.addObject(&list.Items[i]); err != nil {
				return err
			}
		}
		return nil
	}
	gvk := u.GroupVersionKind()
	if gvk.Kind == "" {
		return errors.New("object has no kind")
	}
	if u.GetName() == "" {
		return fmt.Errorf("%s has no metadata.name", gvk.Kind)
	}
	if u.GetNamespace() == "" {
		// A custom resource may be cluster-scoped, which the manifest alone
		// does not say, so its owners are also kept as cluster-scoped.
		inv.RecordOwners(gvk.Group, gvk.Kind, "", u.GetName(), u.GetOwnerReferences())
		if isNamespaced(gvk.GroupKind()) {
			// What kubectl apply -n or helm install -n would do.
			u.SetNamespace(inv.DefaultNamespace)
			inv.Unnamespaced++
		}
	}
	// Owners are kept for every kind, including custom resources, so that
	// owner chains through operators can be followed.
	inv.RecordOwners(gvk.Group, gvk.Kind, u.GetNamespace(), u.GetName(), u.GetOwnerReferences())
	return inv.Add(u)
}

// Add adds one unstructured object. Unsupported kinds are ignored.
func (inv *Inventory) Add(u *unstructured.Unstructured) error {
	gk := u.GroupVersionKind().GroupKind()
	switch gk {
	case schema.GroupKind{Kind: "Namespace"}:
		return appendTyped(u, &inv.Namespaces)
	case schema.GroupKind{Kind: "PersistentVolumeClaim"}:
		return appendTyped(u, &inv.PVCs)
	case schema.GroupKind{Kind: "PersistentVolume"}:
		var pv corev1.PersistentVolume
		if err := fromUnstructured(u, &pv); err != nil {
			return err
		}
		inv.PVs[pv.Name] = pv
	case schema.GroupKind{Kind: "Pod"}:
		return appendTyped(u, &inv.Pods)
	case schema.GroupKind{Kind: "ServiceAccount"}:
		return appendTyped(u, &inv.ServiceAccounts)
	case schema.GroupKind{Kind: "Secret"}:
		// Only the metadata of token Secrets is kept; data is never read.
		typ, _, _ := unstructured.NestedString(u.Object, "type")
		if typ == string(corev1.SecretTypeServiceAccountToken) {
			inv.TokenSecrets = append(inv.TokenSecrets, TokenSecret{
				Namespace:      u.GetNamespace(),
				Name:           u.GetName(),
				ServiceAccount: u.GetAnnotations()[corev1.ServiceAccountNameKey],
			})
		}
	case schema.GroupKind{Group: appsv1.GroupName, Kind: "StatefulSet"}:
		inv.addWorkload(gk, u.GetNamespace(), u.GetName())
		return appendTyped(u, &inv.StatefulSets)
	case schema.GroupKind{Kind: "ReplicationController"},
		schema.GroupKind{Group: appsv1.GroupName, Kind: "Deployment"},
		schema.GroupKind{Group: appsv1.GroupName, Kind: "ReplicaSet"},
		schema.GroupKind{Group: appsv1.GroupName, Kind: "DaemonSet"},
		schema.GroupKind{Group: "batch", Kind: "Job"},
		schema.GroupKind{Group: "batch", Kind: "CronJob"}:
		inv.addWorkload(gk, u.GetNamespace(), u.GetName())
	case schema.GroupKind{Group: rbacv1.GroupName, Kind: "Role"}:
		return appendTyped(u, &inv.Roles)
	case schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRole"}:
		return appendTyped(u, &inv.ClusterRoles)
	case schema.GroupKind{Group: rbacv1.GroupName, Kind: "RoleBinding"}:
		return appendTyped(u, &inv.RoleBindings)
	case schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRoleBinding"}:
		return appendTyped(u, &inv.ClusterRoleBindings)
	case schema.GroupKind{Group: CRDGroup, Kind: "CustomResourceDefinition"}:
		inv.AddCRD(CRDFromUnstructured(u))
	case schema.GroupKind{Group: SnapshotGroup, Kind: "VolumeSnapshot"}:
		inv.Snapshots = append(inv.Snapshots, SnapshotFromUnstructured(u))
	case schema.GroupKind{Group: SnapshotGroup, Kind: "VolumeSnapshotContent"}:
		c := ContentFromUnstructured(u)
		inv.Contents[c.Name] = c
	case schema.GroupKind{Group: "admissionregistration.k8s.io", Kind: "MutatingWebhookConfiguration"}:
		inv.MutatingWebhooks = append(inv.MutatingWebhooks, u.GetName())
	case schema.GroupKind{Group: VeleroGroup, Kind: "Backup"}:
		inv.VeleroBackups = append(inv.VeleroBackups, VeleroBackupFromUnstructured(u))
	case schema.GroupKind{Group: VeleroGroup, Kind: "BackupStorageLocation"}:
		inv.VeleroLocations = append(inv.VeleroLocations, VeleroLocationFromUnstructured(u))
	}
	return nil
}

// VeleroBackupFromUnstructured copies the fields the analysis uses.
func VeleroBackupFromUnstructured(u *unstructured.Unstructured) VeleroBackup {
	b := VeleroBackup{Namespace: u.GetNamespace(), Name: u.GetName()}
	b.Phase, _, _ = unstructured.NestedString(u.Object, "status", "phase")
	b.IncludedNamespaces, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "includedNamespaces")
	b.ExcludedNamespaces, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "excludedNamespaces")
	b.StorageLocation, _, _ = unstructured.NestedString(u.Object, "spec", "storageLocation")
	b.IncludedResources, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "includedResources")
	b.ExcludedResources, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "excludedResources")
	if m, found, _ := unstructured.NestedMap(u.Object, "spec", "labelSelector"); found {
		var sel metav1.LabelSelector
		if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &sel) == nil {
			b.LabelSelector = &sel
		}
	}
	if list, found, _ := unstructured.NestedSlice(u.Object, "spec", "orLabelSelectors"); found {
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				var sel metav1.LabelSelector
				if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &sel) == nil {
					b.OrLabelSelectors = append(b.OrLabelSelectors, sel)
				}
			}
		}
	}
	if v, found, err := unstructured.NestedBool(u.Object, "spec", "snapshotVolumes"); found && err == nil {
		b.SnapshotVolumes = &v
	}
	if v, found, err := unstructured.NestedBool(u.Object, "spec", "defaultVolumesToFsBackup"); found && err == nil {
		b.DefaultVolumesToFsBackup = &v
	}
	return b
}

// VeleroLocationFromUnstructured copies the fields the analysis uses.
func VeleroLocationFromUnstructured(u *unstructured.Unstructured) VeleroLocation {
	l := VeleroLocation{Namespace: u.GetNamespace(), Name: u.GetName()}
	l.AccessMode, _, _ = unstructured.NestedString(u.Object, "spec", "accessMode")
	l.Default, _, _ = unstructured.NestedBool(u.Object, "spec", "default")
	l.CredentialSecret, _, _ = unstructured.NestedString(u.Object, "spec", "credential", "name")
	return l
}

// WorkloadResources maps pod-creating kinds to their API resource.
var WorkloadResources = map[schema.GroupKind]string{
	{Kind: "ReplicationController"}:                "replicationcontrollers",
	{Group: appsv1.GroupName, Kind: "Deployment"}:  "deployments",
	{Group: appsv1.GroupName, Kind: "ReplicaSet"}:  "replicasets",
	{Group: appsv1.GroupName, Kind: "StatefulSet"}: "statefulsets",
	{Group: appsv1.GroupName, Kind: "DaemonSet"}:   "daemonsets",
	{Group: "batch", Kind: "Job"}:                  "jobs",
	{Group: "batch", Kind: "CronJob"}:              "cronjobs",
}

func (inv *Inventory) addWorkload(gk schema.GroupKind, namespace, name string) {
	inv.Workloads = append(inv.Workloads, Workload{Group: gk.Group, Resource: WorkloadResources[gk], Namespace: namespace, Name: name})
}

// SnapshotFromUnstructured copies the fields the analysis uses.
func SnapshotFromUnstructured(u *unstructured.Unstructured) Snapshot {
	src, _, _ := unstructured.NestedString(u.Object, "spec", "source", "persistentVolumeClaimName")
	content, _, _ := unstructured.NestedString(u.Object, "status", "boundVolumeSnapshotContentName")
	ready, _, _ := unstructured.NestedBool(u.Object, "status", "readyToUse")
	group, _, _ := unstructured.NestedString(u.Object, "status", "volumeGroupSnapshotName")
	return Snapshot{
		GroupName:   group,
		Namespace:   u.GetNamespace(),
		Name:        u.GetName(),
		SourcePVC:   src,
		ContentName: content,
		ReadyToUse:  ready,
	}
}

// ContentFromUnstructured copies the fields the analysis uses.
func ContentFromUnstructured(u *unstructured.Unstructured) SnapshotContent {
	str := func(path ...string) string {
		v, _, _ := unstructured.NestedString(u.Object, path...)
		return v
	}
	c := SnapshotContent{
		Name:              u.GetName(),
		DeletionPolicy:    str("spec", "deletionPolicy"),
		VolumeHandle:      str("spec", "source", "volumeHandle"),
		SnapshotNamespace: str("spec", "volumeSnapshotRef", "namespace"),
		SnapshotName:      str("spec", "volumeSnapshotRef", "name"),
	}
	if ready, found, err := unstructured.NestedBool(u.Object, "status", "readyToUse"); found && err == nil {
		c.ReadyToUse = &ready
	}
	return c
}

func appendTyped[T any](u *unstructured.Unstructured, dst *[]T) error {
	var obj T
	if err := fromUnstructured(u, &obj); err != nil {
		return err
	}
	*dst = append(*dst, obj)
	return nil
}

func fromUnstructured(u *unstructured.Unstructured, into any) error {
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, into); err != nil {
		return fmt.Errorf("%s %s: %w", u.GetKind(), u.GetName(), err)
	}
	return nil
}

func isNamespaced(gk schema.GroupKind) bool {
	switch gk {
	case schema.GroupKind{Kind: "Namespace"},
		schema.GroupKind{Kind: "PersistentVolume"},
		schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRole"},
		schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRoleBinding"},
		schema.GroupKind{Group: SnapshotGroup, Kind: "VolumeSnapshotContent"}:
		return false
	}
	return true
}
