// Package inventory holds the cluster objects the analysis needs, loaded from
// a live cluster or from manifest files.
package inventory

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Snapshot is the part of a snapshot.storage.k8s.io VolumeSnapshot that
// matters here. The external-snapshotter types are not in client-go, so
// snapshots are read as unstructured objects and copied into this struct.
type Snapshot struct {
	Namespace   string
	Name        string
	SourcePVC   string // spec.source.persistentVolumeClaimName
	ContentName string // status.boundVolumeSnapshotContentName
	ReadyToUse  bool
	// GroupName is status.volumeGroupSnapshotName, set when the snapshot is
	// a member of a VolumeGroupSnapshot.
	GroupName string
}

// SnapshotContent is the part of a VolumeSnapshotContent that matters here.
type SnapshotContent struct {
	Name           string
	DeletionPolicy string // "Delete" or "Retain"
	// VolumeHandle is the CSI handle of the volume it was taken from
	// (spec.source.volumeHandle). It is empty for pre-provisioned snapshots.
	VolumeHandle string
	// SnapshotNamespace and SnapshotName are spec.volumeSnapshotRef.
	SnapshotNamespace string
	SnapshotName      string
	// ReadyToUse is status.readyToUse, or nil when the status is unknown.
	ReadyToUse *bool
}

// Workload names an object that creates pods from a template the subject
// could change (a Deployment, Job, StatefulSet, ...).
type Workload struct {
	Group     string
	Resource  string // plural API resource, e.g. "deployments"
	Namespace string
	Name      string
}

// VeleroGroup is the API group of Velero's resources.
const VeleroGroup = "velero.io"

// VeleroBackup is the part of a velero.io Backup that matters here.
type VeleroBackup struct {
	Namespace string // where Velero runs
	Name      string
	Phase     string
	// IncludedNamespaces and ExcludedNamespaces select what was backed up;
	// no included namespaces, or "*", means all of them.
	IncludedNamespaces []string
	ExcludedNamespaces []string
	StorageLocation    string // "" means the default location
	// IncludedResources and ExcludedResources limit the resource kinds.
	IncludedResources []string
	ExcludedResources []string
	// LabelSelector and OrLabelSelectors limit the objects by label.
	LabelSelector    *metav1.LabelSelector
	OrLabelSelectors []metav1.LabelSelector
	// SnapshotVolumes and DefaultVolumesToFsBackup say whether volume data
	// was included; nil means the setting was not given.
	SnapshotVolumes          *bool
	DefaultVolumesToFsBackup *bool
}

// VeleroLocation is the part of a BackupStorageLocation that matters here.
type VeleroLocation struct {
	Namespace  string
	Name       string
	AccessMode string // "ReadWrite" (default) or "ReadOnly"
	Default    bool
	// CredentialSecret names the Secret with the storage credentials. Empty
	// means Velero's default, "cloud-credentials".
	CredentialSecret string
}

// TokenSecret is a legacy ServiceAccount token Secret. Only its name and
// owner are kept: the token itself is never read or stored.
type TokenSecret struct {
	Namespace      string
	Name           string
	ServiceAccount string
}

// Inventory is everything the analysis reads. Maps are keyed by name for
// cluster-scoped kinds and slices are used for namespaced kinds.
type Inventory struct {
	// Live is true when the inventory was read from a cluster, so its lists
	// are complete and pods show what admission added.
	Live bool
	// ServerVersion is the cluster's Kubernetes version ("1.35"), when known.
	ServerVersion string

	Namespaces []corev1.Namespace
	PVCs       []corev1.PersistentVolumeClaim
	PVs        map[string]corev1.PersistentVolume
	Pods       []corev1.Pod

	ServiceAccounts []corev1.ServiceAccount
	TokenSecrets    []TokenSecret

	StatefulSets []appsv1.StatefulSet
	Workloads    []Workload

	Snapshots []Snapshot
	Contents  map[string]SnapshotContent

	// MutatingWebhooks names the MutatingWebhookConfigurations.
	MutatingWebhooks []string

	VeleroBackups   []VeleroBackup
	VeleroLocations []VeleroLocation

	// owners maps "group/Kind/namespace/name" to the object's
	// ownerReferences, for every object read, so owner chains can be
	// followed.
	owners map[string][]metav1.OwnerReference

	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
}

// New returns an empty inventory with its maps ready.
func New() *Inventory {
	return &Inventory{
		PVs:      map[string]corev1.PersistentVolume{},
		Contents: map[string]SnapshotContent{},
		owners:   map[string][]metav1.OwnerReference{},
	}
}

// RecordOwners remembers an object's ownerReferences.
func (inv *Inventory) RecordOwners(group, kind, namespace, name string, refs []metav1.OwnerReference) {
	if len(refs) > 0 {
		inv.owners[group+"/"+kind+"/"+namespace+"/"+name] = refs
	}
}

// OwnersOf returns the ownerReferences of an object in the inventory. An
// owner may be namespaced in the same namespace or cluster-scoped, so both
// are looked up.
func (inv *Inventory) OwnersOf(group, kind, namespace, name string) []metav1.OwnerReference {
	if refs, ok := inv.owners[group+"/"+kind+"/"+namespace+"/"+name]; ok {
		return refs
	}
	return inv.owners[group+"/"+kind+"//"+name]
}
