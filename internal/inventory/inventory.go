// Package inventory holds the cluster objects the analysis needs, loaded from
// a live cluster or from manifest files.
package inventory

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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
	}
}
