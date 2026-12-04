package inventory

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const pageSize = 500

// Snapshot API resources. v1 has been the stable version since Kubernetes 1.20.
var (
	snapshotsGVR = schema.GroupVersionResource{Group: SnapshotGroup, Version: "v1", Resource: "volumesnapshots"}
	contentsGVR  = schema.GroupVersionResource{Group: SnapshotGroup, Version: "v1", Resource: "volumesnapshotcontents"}
	secretsGVR   = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	crdsGVR      = schema.GroupVersionResource{Group: CRDGroup, Version: "v1", Resource: "customresourcedefinitions"}
)

// RESTConfig builds a client config from a kubeconfig path and context name.
// Empty values use the standard loading rules (KUBECONFIG, ~/.kube/config).
func RESTConfig(kubeconfig, contextName string) (*rest.Config, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: contextName}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	cfg.UserAgent = "can-i-lose-data"
	return cfg, nil
}

// LoadLive reads the inventory from a cluster using list calls only.
// Notes describes optional APIs that were missing (for example, the snapshot
// CRDs), so the report can say what was not checked.
func LoadLive(ctx context.Context, cfg *rest.Config) (*Inventory, []string, error) {
	cs, csErr := kubernetes.NewForConfig(cfg)
	dyn, dynErr := dynamic.NewForConfig(cfg)
	md, mdErr := metadata.NewForConfig(cfg)
	if err := errors.Join(csErr, dynErr, mdErr); err != nil {
		return nil, nil, fmt.Errorf("client: %w", err)
	}
	return loadFromClients(ctx, cs, dyn, md)
}

func loadFromClients(ctx context.Context, cs kubernetes.Interface, dyn dynamic.Interface, md metadata.Interface) (inv *Inventory, notes []string, err error) {
	inv = New()
	inv.Live = true
	if v, err := cs.Discovery().ServerVersion(); err == nil && v != nil {
		inv.ServerVersion = strings.TrimSuffix(v.Major, "+") + "." + strings.TrimSuffix(v.Minor, "+")
	}

	steps := []struct {
		what string
		fn   func(metav1.ListOptions) (string, error)
	}{
		{"namespaces", func(o metav1.ListOptions) (string, error) {
			l, err := cs.CoreV1().Namespaces().List(ctx, o)
			if err == nil {
				inv.Namespaces = append(inv.Namespaces, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"persistentvolumeclaims", func(o metav1.ListOptions) (string, error) {
			l, err := cs.CoreV1().PersistentVolumeClaims("").List(ctx, o)
			if err == nil {
				inv.PVCs = append(inv.PVCs, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"persistentvolumes", func(o metav1.ListOptions) (string, error) {
			l, err := cs.CoreV1().PersistentVolumes().List(ctx, o)
			if err == nil {
				for _, pv := range l.Items {
					inv.PVs[pv.Name] = pv
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"pods", func(o metav1.ListOptions) (string, error) {
			l, err := cs.CoreV1().Pods("").List(ctx, o)
			if err == nil {
				inv.Pods = append(inv.Pods, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"serviceaccounts", func(o metav1.ListOptions) (string, error) {
			l, err := cs.CoreV1().ServiceAccounts("").List(ctx, o)
			if err == nil {
				inv.ServiceAccounts = append(inv.ServiceAccounts, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"statefulsets", func(o metav1.ListOptions) (string, error) {
			l, err := cs.AppsV1().StatefulSets("").List(ctx, o)
			if err == nil {
				inv.StatefulSets = append(inv.StatefulSets, l.Items...)
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"apps", "statefulsets", x.Namespace, x.Name})
					inv.RecordOwners("apps", "StatefulSet", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"deployments", func(o metav1.ListOptions) (string, error) {
			l, err := cs.AppsV1().Deployments("").List(ctx, o)
			if err == nil {
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"apps", "deployments", x.Namespace, x.Name})
					inv.RecordOwners("apps", "Deployment", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"replicasets", func(o metav1.ListOptions) (string, error) {
			l, err := cs.AppsV1().ReplicaSets("").List(ctx, o)
			if err == nil {
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"apps", "replicasets", x.Namespace, x.Name})
					inv.RecordOwners("apps", "ReplicaSet", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"daemonsets", func(o metav1.ListOptions) (string, error) {
			l, err := cs.AppsV1().DaemonSets("").List(ctx, o)
			if err == nil {
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"apps", "daemonsets", x.Namespace, x.Name})
					inv.RecordOwners("apps", "DaemonSet", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"jobs", func(o metav1.ListOptions) (string, error) {
			l, err := cs.BatchV1().Jobs("").List(ctx, o)
			if err == nil {
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"batch", "jobs", x.Namespace, x.Name})
					inv.RecordOwners("batch", "Job", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"cronjobs", func(o metav1.ListOptions) (string, error) {
			l, err := cs.BatchV1().CronJobs("").List(ctx, o)
			if err == nil {
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"batch", "cronjobs", x.Namespace, x.Name})
					inv.RecordOwners("batch", "CronJob", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"replicationcontrollers", func(o metav1.ListOptions) (string, error) {
			l, err := cs.CoreV1().ReplicationControllers("").List(ctx, o)
			if err == nil {
				for _, x := range l.Items {
					inv.Workloads = append(inv.Workloads, Workload{"", "replicationcontrollers", x.Namespace, x.Name})
					inv.RecordOwners("", "ReplicationController", x.Namespace, x.Name, x.OwnerReferences)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"mutatingwebhookconfigurations", func(o metav1.ListOptions) (string, error) {
			l, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, o)
			if err == nil {
				for _, w := range l.Items {
					inv.MutatingWebhooks = append(inv.MutatingWebhooks, w.Name)
				}
				return l.Continue, nil
			}
			return "", err
		}},
		{"roles", func(o metav1.ListOptions) (string, error) {
			l, err := cs.RbacV1().Roles("").List(ctx, o)
			if err == nil {
				inv.Roles = append(inv.Roles, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"clusterroles", func(o metav1.ListOptions) (string, error) {
			l, err := cs.RbacV1().ClusterRoles().List(ctx, o)
			if err == nil {
				inv.ClusterRoles = append(inv.ClusterRoles, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"rolebindings", func(o metav1.ListOptions) (string, error) {
			l, err := cs.RbacV1().RoleBindings("").List(ctx, o)
			if err == nil {
				inv.RoleBindings = append(inv.RoleBindings, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
		{"clusterrolebindings", func(o metav1.ListOptions) (string, error) {
			l, err := cs.RbacV1().ClusterRoleBindings().List(ctx, o)
			if err == nil {
				inv.ClusterRoleBindings = append(inv.ClusterRoleBindings, l.Items...)
				return l.Continue, nil
			}
			return "", err
		}},
	}
	for _, s := range steps {
		if err := paginate(s.fn); err != nil {
			return nil, nil, listError(s.what, err)
		}
	}

	// Legacy token Secrets are read through the metadata API, so the scanner
	// never receives a token. The type is filtered on the server.
	if md != nil {
		err := paginate(func(o metav1.ListOptions) (string, error) {
			o.FieldSelector = "type=" + string(corev1.SecretTypeServiceAccountToken)
			l, err := md.Resource(secretsGVR).Namespace("").List(ctx, o)
			if err != nil {
				return "", err
			}
			for _, item := range l.Items {
				inv.TokenSecrets = append(inv.TokenSecrets, TokenSecret{
					Namespace:      item.Namespace,
					Name:           item.Name,
					ServiceAccount: item.Annotations[corev1.ServiceAccountNameKey],
				})
			}
			return l.Continue, nil
		})
		switch {
		case apierrors.IsForbidden(err):
			notes = append(notes, "the scanner may not list secrets, so legacy ServiceAccount token Secrets were not checked")
		case err != nil:
			return nil, nil, listError("secrets", err)
		}
	}

	// Velero is optional; when its API is missing there is nothing to read.
	for _, d := range []struct {
		gvr schema.GroupVersionResource
		add func(*unstructured.Unstructured)
	}{
		{schema.GroupVersionResource{Group: VeleroGroup, Version: "v1", Resource: "backups"},
			func(u *unstructured.Unstructured) {
				inv.VeleroBackups = append(inv.VeleroBackups, VeleroBackupFromUnstructured(u))
			}},
		{schema.GroupVersionResource{Group: VeleroGroup, Version: "v1", Resource: "backupstoragelocations"},
			func(u *unstructured.Unstructured) {
				inv.VeleroLocations = append(inv.VeleroLocations, VeleroLocationFromUnstructured(u))
			}},
	} {
		err := paginate(func(o metav1.ListOptions) (string, error) {
			l, err := dyn.Resource(d.gvr).List(ctx, o)
			if err != nil {
				return "", err
			}
			for i := range l.Items {
				d.add(&l.Items[i])
			}
			return l.GetContinue(), nil
		})
		if err != nil && !apierrors.IsNotFound(err) {
			return nil, nil, listError(d.gvr.Resource, err)
		}
	}

	// CustomResourceDefinitions give the exact resource name and scope of
	// custom resources that own claims. Without them, names are guessed.
	err = paginate(func(o metav1.ListOptions) (string, error) {
		l, err := dyn.Resource(crdsGVR).List(ctx, o)
		if err != nil {
			return "", err
		}
		for i := range l.Items {
			inv.AddCRD(CRDFromUnstructured(&l.Items[i]))
		}
		return l.GetContinue(), nil
	})
	switch {
	case apierrors.IsForbidden(err):
		notes = append(notes, "the scanner may not list customresourcedefinitions, so the resource names of custom resources that own claims are guessed and owner chains stop at them")
	case err != nil && !apierrors.IsNotFound(err):
		return nil, nil, listError("customresourcedefinitions", err)
	default:
		notes = append(notes, inv.loadCustomOwners(ctx, dyn)...)
	}

	snapshotsOK := true
	for _, d := range []struct {
		gvr schema.GroupVersionResource
		add func(*unstructured.Unstructured)
	}{
		{snapshotsGVR, func(u *unstructured.Unstructured) { inv.Snapshots = append(inv.Snapshots, SnapshotFromUnstructured(u)) }},
		{contentsGVR, func(u *unstructured.Unstructured) { c := ContentFromUnstructured(u); inv.Contents[c.Name] = c }},
	} {
		err := paginate(func(o metav1.ListOptions) (string, error) {
			l, err := dyn.Resource(d.gvr).List(ctx, o)
			if err != nil {
				return "", err
			}
			for i := range l.Items {
				d.add(&l.Items[i])
			}
			return l.GetContinue(), nil
		})
		if apierrors.IsNotFound(err) {
			snapshotsOK = false
			continue
		}
		if err != nil {
			return nil, nil, listError(d.gvr.Resource, err)
		}
	}
	if !snapshotsOK {
		notes = append(notes, "the snapshot.storage.k8s.io/v1 API is not installed, so no VolumeSnapshots were found")
	}
	return inv, notes, nil
}

func paginate(fn func(metav1.ListOptions) (string, error)) error {
	opts := metav1.ListOptions{Limit: pageSize}
	for {
		cont, err := fn(opts)
		if err != nil {
			return err
		}
		if cont == "" {
			return nil
		}
		opts.Continue = cont
	}
}

func listError(what string, err error) error {
	if apierrors.IsForbidden(err) {
		return fmt.Errorf("listing %s: forbidden. The identity running this tool needs list access to %s (see README: required permissions): %w", what, what, err)
	}
	return fmt.Errorf("listing %s: %w", what, err)
}

// loadCustomOwners reads the ownerReferences of custom resources that own
// claims or other owners, level by level, so owner chains through operators
// can be followed. Only kinds that appear as owners are listed, each once,
// so this ends after at most one round per CRD.
func (inv *Inventory) loadCustomOwners(ctx context.Context, dyn dynamic.Interface) (notes []string) {
	listed := map[string]bool{}
	for {
		var todo []schema.GroupVersionResource
		for _, ref := range inv.allOwnerRefs() {
			gv, err := schema.ParseGroupVersion(ref.APIVersion)
			if err != nil {
				continue
			}
			c, ok := inv.CRDFor(gv.Group, ref.Kind)
			if !ok || listed[c.Name] {
				continue
			}
			listed[c.Name] = true
			todo = append(todo, schema.GroupVersionResource{Group: gv.Group, Version: gv.Version, Resource: c.Plural})
		}
		if len(todo) == 0 {
			return notes
		}
		for _, gvr := range todo {
			err := paginate(func(o metav1.ListOptions) (string, error) {
				l, err := dyn.Resource(gvr).List(ctx, o)
				if err != nil {
					return "", err
				}
				for i := range l.Items {
					u := &l.Items[i]
					inv.RecordOwners(gvr.Group, u.GetKind(), u.GetNamespace(), u.GetName(), u.GetOwnerReferences())
				}
				return l.GetContinue(), nil
			})
			if err != nil {
				notes = append(notes, fmt.Sprintf("could not list %s.%s (%s), so owner chains stop there", gvr.Resource, gvr.Group, apierrors.ReasonForError(err)))
			}
		}
	}
}

// allOwnerRefs returns the ownerReferences of the claims and of every object
// whose owners were recorded.
func (inv *Inventory) allOwnerRefs() []metav1.OwnerReference {
	var out []metav1.OwnerReference
	for _, pvc := range inv.PVCs {
		out = append(out, pvc.OwnerReferences...)
	}
	keys := make([]string, 0, len(inv.owners))
	for k := range inv.owners {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, inv.owners[k]...)
	}
	return out
}
