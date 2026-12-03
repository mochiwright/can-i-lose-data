//go:build e2e

// Package e2e checks the tool against a real API server. It needs a
// throwaway cluster: run `make e2e`, which creates one with kind.
//
// The most important test here is TestEvaluatorMatchesAPIServer: it asks the
// API server (SubjectAccessReview) and the offline evaluator the same
// questions and fails on any difference.
package e2e

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/mochiwright/can-i-lose-data/internal/inventory"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

const fixtures = `
apiVersion: v1
kind: Namespace
metadata: {name: e2e-shop}
---
apiVersion: v1
kind: Namespace
metadata: {name: e2e-other}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: agent, namespace: e2e-shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: pvc-deleter, namespace: e2e-shop}
rules:
- {apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete], resourceNames: [data]}
- {apiGroups: [""], resources: [pods/exec], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: agent-pvc, namespace: e2e-shop}
subjects: [{kind: ServiceAccount, name: agent, namespace: e2e-shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: pvc-deleter}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: e2e-ns-and-snapshots}
rules:
- {apiGroups: [""], resources: [namespaces], verbs: [delete]}
- {apiGroups: [snapshot.storage.k8s.io], resources: ["*"], verbs: [deletecollection]}
- {apiGroups: [""], resources: [persistentvolumes], verbs: [patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: agent-ns, namespace: e2e-shop}
subjects: [{kind: Group, name: "system:serviceaccounts:e2e-shop"}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: e2e-ns-and-snapshots}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: e2e-aggregate}
aggregationRule:
  clusterRoleSelectors: [{matchLabels: {e2e-aggregate: "true"}}]
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: e2e-aggregate-part
  labels: {e2e-aggregate: "true"}
rules:
- {apiGroups: [apps], resources: [deployments], verbs: [patch]}
- {apiGroups: [""], resources: ["*/ephemeralcontainers"], verbs: [update]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: e2e-agent-aggregate}
subjects: [{kind: User, name: "system:serviceaccount:e2e-shop:agent"}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: e2e-aggregate}
`

func setup(t *testing.T) *kubernetes.Clientset {
	t.Helper()
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		if os.Getenv("E2E_REQUIRED") != "" {
			t.Fatal("KUBECONFIG is not set but E2E_REQUIRED is")
		}
		t.Skip("KUBECONFIG is not set; run `make e2e`")
	}
	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(fixtures)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply: %v\n%s", err, out)
	}
	cfg, err := inventory.RESTConfig(kubeconfig, "")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func TestEvaluatorMatchesAPIServer(t *testing.T) {
	cs := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	subj := rbac.ForServiceAccount("e2e-shop", "agent")
	requests := []rbac.Request{}
	for _, ns := range []string{"e2e-shop", "e2e-other"} {
		for _, name := range []string{"data", "logs", ""} {
			for _, verb := range []string{"delete", "deletecollection", "patch", "get"} {
				requests = append(requests, rbac.Request{Verb: verb, Resource: "persistentvolumeclaims", Namespace: ns, Name: name})
			}
		}
		requests = append(requests,
			rbac.Request{Verb: "delete", Resource: "namespaces", Namespace: ns, Name: ns},
			rbac.Request{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: ns, Name: "p"},
			rbac.Request{Verb: "create", Resource: "pods", Namespace: ns},
			rbac.Request{Verb: "update", Resource: "pods", Subresource: "ephemeralcontainers", Namespace: ns, Name: "p"},
			rbac.Request{Verb: "patch", Group: "apps", Resource: "deployments", Namespace: ns},
			rbac.Request{Verb: "deletecollection", Group: inventory.SnapshotGroup, Resource: "volumesnapshots", Namespace: ns},
			rbac.Request{Verb: "delete", Group: inventory.SnapshotGroup, Resource: "volumesnapshots", Namespace: ns, Name: "s"},
		)
	}
	requests = append(requests,
		rbac.Request{Verb: "patch", Resource: "persistentvolumes", Name: "pv"},
		rbac.Request{Verb: "delete", Group: inventory.SnapshotGroup, Resource: "volumesnapshotcontents", Name: "c"},
	)

	// The aggregation controller fills e2e-aggregate asynchronously.
	deadline := time.Now().Add(60 * time.Second)
	for {
		cr, err := cs.RbacV1().ClusterRoles().Get(ctx, "e2e-aggregate", metav1.GetOptions{})
		if err == nil && len(cr.Rules) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("aggregated ClusterRole was never filled in")
		}
		time.Sleep(time.Second)
	}

	inv, _, err := inventory.LoadLive(ctx, mustConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := rbac.NewEvaluator(inv.Roles, inv.ClusterRoles, inv.RoleBindings, inv.ClusterRoleBindings)
	if err != nil {
		t.Fatal(err)
	}

	allowed := 0
	for _, r := range requests {
		sar := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
			User:   subj.User,
			Groups: subj.Groups,
			ResourceAttributes: &authzv1.ResourceAttributes{
				Verb: r.Verb, Group: r.Group, Resource: r.Resource, Subresource: r.Subresource,
				Namespace: r.Namespace, Name: r.Name,
			},
		}}
		resp, err := cs.AuthorizationV1().SubjectAccessReviews().Create(ctx, sar, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ours := len(ev.Allowed(subj, r)) > 0
		if ours != resp.Status.Allowed {
			t.Errorf("%+v: evaluator=%v api-server=%v (%s)", r, ours, resp.Status.Allowed, resp.Status.Reason)
		}
		if ours {
			allowed++
		}
	}
	// Guard against a fixture that grants nothing, which would make the
	// comparison meaningless.
	if allowed < 8 {
		t.Fatalf("only %d of %d requests allowed; fixtures are not exercising the evaluator", allowed, len(requests))
	}
	t.Logf("%d requests compared, %d allowed, no differences", len(requests), allowed)
}

func TestCLIAgainstLiveCluster(t *testing.T) {
	setup(t)
	pvc := `
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: e2e-shop}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 16Mi}}
---
apiVersion: v1
kind: Pod
metadata: {name: writer, namespace: e2e-shop}
spec:
  containers: [{name: c, image: busybox:1.36, command: [sh, -c, "echo hi > /data/f && sleep 3600"], volumeMounts: [{name: d, mountPath: /data}]}]
  volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]
`
	apply := exec.Command("kubectl", "apply", "-f", "-")
	apply.Stdin = strings.NewReader(pvc)
	if out, err := apply.CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply: %v\n%s", err, out)
	}
	// kind's default StorageClass binds on first consumer, so wait for the pod.
	wait := exec.Command("kubectl", "wait", "-n", "e2e-shop", "--for=jsonpath={.status.phase}=Bound", "pvc/data", "--timeout=180s")
	if out, err := wait.CombinedOutput(); err != nil {
		t.Fatalf("waiting for the claim to bind: %v\n%s", err, out)
	}

	var out bytes.Buffer
	cli := exec.Command("go", "run", "../../cmd/can-i-lose-data", "--serviceaccount", "e2e-shop/agent", "--namespace", "e2e-shop", "--verbose")
	cli.Stdout, cli.Stderr = &out, &out
	err := cli.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Fatalf("want exit 1 (unrecoverable found), got %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"UNRECOVERABLE  e2e-shop/data",
		// The direct grant is shown, not the escalation found below.
		"can delete persistentvolumeclaims in e2e-shop (RoleBinding e2e-shop/agent-pvc -> Role e2e-shop/pvc-deleter)",
		"has reclaimPolicy Delete",
		"can create pods/exec on pod writer",
		"no snapshot of this volume exists",
		// A real escalation in every kind cluster: patching the coredns
		// Deployment runs a pod as the clusterrole-aggregation-controller
		// ServiceAccount, which can escalate ClusterRoles.
		"serviceaccount kube-system/clusterrole-aggregation-controller, via: serviceaccount e2e-shop/agent can patch deployments/coredns in kube-system",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output is missing %q\n%s", want, got)
		}
	}
}

func mustConfig(t *testing.T) *rest.Config {
	t.Helper()
	cfg, err := inventory.RESTConfig(os.Getenv("KUBECONFIG"), "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
