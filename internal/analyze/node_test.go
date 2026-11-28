package analyze

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A claim in shop, mounted by a running pod on node n1. The agent's
// permissions are all in another namespace, tools.
const mountedOnNode = `
apiVersion: v1
kind: Pod
metadata: {name: db-0, namespace: shop}
spec:
  nodeName: n1
  volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]
  containers: [{name: c, image: x}]
`

func toolsNamespace(level string) string {
	labels := ""
	if level != "" {
		labels = fmt.Sprintf(", labels: {pod-security.kubernetes.io/enforce: %s}", level)
	}
	return fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata: {name: tools%s}
`, labels)
}

func TestNodeLevelPaths(t *testing.T) {
	createPods := `{apiGroups: [""], resources: [pods], verbs: [create]}`
	tests := []struct {
		name  string
		docs  []string
		want  Verdict
		vkind string
	}{
		{"hostPath pod from another namespace", []string{claim("Retain"), mountedOnNode, toolsNamespace(""), agentRole("tools", createPods)}, Unrecoverable, "node-host-mount"},
		{"privileged namespace label", []string{claim("Retain"), mountedOnNode, toolsNamespace("privileged"), agentRole("tools", createPods)}, Unrecoverable, "node-host-mount"},
		{"baseline blocks hostPath", []string{claim("Retain"), mountedOnNode, toolsNamespace("baseline"), agentRole("tools", createPods)}, Safe, ""},
		{"restricted blocks hostPath", []string{claim("Retain"), mountedOnNode, toolsNamespace("restricted"), agentRole("tools", createPods)}, Safe, ""},
		{"baseline, but can relabel the namespace", []string{claim("Retain"), mountedOnNode, toolsNamespace("baseline"),
			agentRole("tools", createPods), agentClusterRole(`{apiGroups: [""], resources: [namespaces], verbs: [patch], resourceNames: [tools]}`)}, Unrecoverable, "node-host-mount"},
		{"claim not mounted on any node", []string{claim("Retain"), toolsNamespace(""), agentRole("tools", createPods)}, Safe, ""},
		{"hostPath PV bypasses Pod Security", []string{claim("Retain"), mountedOnNode, toolsNamespace("restricted"),
			agentRole("tools", `{apiGroups: [""], resources: [pods, persistentvolumeclaims], verbs: [create]}`),
			agentClusterRole(`{apiGroups: [""], resources: [persistentvolumes], verbs: [create]}`)}, Unrecoverable, "node-host-mount"},
		{"kubelet API through nodes/proxy", []string{claim("Retain"), mountedOnNode,
			agentClusterRole(`{apiGroups: [""], resources: [nodes/proxy], verbs: [get]}`)}, Unrecoverable, "kubelet-exec"},
		{"nodes/proxy on another node", []string{claim("Retain"), mountedOnNode,
			agentClusterRole(`{apiGroups: [""], resources: [nodes/proxy], verbs: [get], resourceNames: [n2]}`)}, Safe, ""},
		{"mutating webhook", []string{claim("Retain"), mountedOnNode,
			agentClusterRole(`{apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations], verbs: [create]}`)}, Unrecoverable, "admission-webhook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
			if tt.vkind != "" && !slices.Contains(kinds(f), tt.vkind) {
				t.Fatalf("vectors %v, want %s", kinds(f), tt.vkind)
			}
		})
	}
}

func TestLocalVolumeWithoutRunningPod(t *testing.T) {
	local := strings.Replace(claim("Retain"), `spec: {persistentVolumeReclaimPolicy: "Retain"}`,
		`spec: {persistentVolumeReclaimPolicy: "Retain", local: {path: /mnt/disk1}}`, 1)
	f := only(t, run(t, local, toolsNamespace(""), agentRole("tools", `{apiGroups: [""], resources: [pods], verbs: [create]}`)))
	if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[1], "node-local volume") {
		t.Fatalf("got %+v", f)
	}
}

func TestNodeHopsStealTokens(t *testing.T) {
	runner := `
apiVersion: v1
kind: Pod
metadata: {name: runner, namespace: ci}
spec: {nodeName: n1, serviceAccountName: deployer, containers: [{name: c, image: x}]}
`
	for name, rule := range map[string]string{
		"nodes/proxy": `{apiGroups: [""], resources: [nodes/proxy], verbs: [get]}`,
		"webhook":     `{apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations], verbs: [create]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := only(t, run(t, claim("Delete"), deployer, runner, agentClusterRole(rule)))
			if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "runs as serviceaccount ci/deployer") {
				t.Fatalf("got %+v", f)
			}
		})
	}
}

func TestReviewNodeFindings(t *testing.T) {
	restrictedShop := `
apiVersion: v1
kind: Namespace
metadata: {name: shop, labels: {pod-security.kubernetes.io/enforce: restricted}}
`
	// A Deployment in an unlabeled namespace is as good as a pod.
	f := only(t, run(t, claim("Retain"), mountedOnNode, restrictedShop, toolsNamespace(""),
		agentRole("tools", `{apiGroups: [apps], resources: [deployments], verbs: [create]}`)))
	if f.Verdict != Unrecoverable || !slices.Contains(kinds(f), "node-host-mount") {
		t.Fatalf("deployment host mount: got %+v", f)
	}

	// Host access reads the tokens of every pod on the node.
	admin := `
apiVersion: v1
kind: ServiceAccount
metadata: {name: admin, namespace: ops}
---
apiVersion: v1
kind: Pod
metadata: {name: ctl, namespace: ops}
spec: {nodeName: n2, serviceAccountName: admin, containers: [{name: c, image: x}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: admin}
subjects: [{kind: ServiceAccount, name: admin, namespace: ops}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pvc-deleter}
`
	f = only(t, run(t, claim("Delete"), admin, toolsNamespace(""), agentRole("tools", `{apiGroups: [""], resources: [pods], verbs: [create]}`)))
	if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "read the token of pod ops/ctl") {
		t.Fatalf("host token theft: got %+v", f)
	}

	// Repointing an existing webhook, or a mutating admission policy.
	existing := `
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata: {name: sidecar-injector}
`
	for name, docs := range map[string][]string{
		"patch existing webhook": {existing, agentClusterRole(`{apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations], verbs: [patch], resourceNames: [sidecar-injector]}`)},
		"admission policy":       {agentClusterRole(`{apiGroups: [admissionregistration.k8s.io], resources: [mutatingadmissionpolicies, mutatingadmissionpolicybindings], verbs: [create]}`)},
	} {
		f := only(t, run(t, append([]string{claim("Retain"), mountedOnNode}, docs...)...))
		if f.Verdict != Unrecoverable || !slices.Contains(kinds(f), "admission-webhook") {
			t.Fatalf("%s: got %+v", name, f)
		}
	}
	// A policy without a binding does nothing.
	f = only(t, run(t, claim("Retain"), mountedOnNode, agentClusterRole(`{apiGroups: [admissionregistration.k8s.io], resources: [mutatingadmissionpolicies], verbs: [create]}`)))
	if f.Verdict != Safe {
		t.Fatalf("policy without binding: got %+v", f)
	}
}
