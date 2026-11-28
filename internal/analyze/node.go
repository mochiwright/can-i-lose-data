package analyze

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"

	"github.com/mokshitha-y/can-i-lose-data/internal/rbac"
)

// Paths through the node: a pod that can mount the node's filesystem can
// overwrite every volume mounted on that node and read every pod token
// there, in any namespace, and the kubelet API can run commands in any pod
// on the node.

const podSecurityEnforce = "pod-security.kubernetes.io/enforce"

// hostAccess describes how id can run a pod that mounts the node's
// filesystem, or returns "". Pod Security "baseline" and "restricted" block
// hostPath and privileged pods, for pods made by controllers too; id may be
// able to change the namespace's label. Namespaces without a level are
// taken as allowing it, the default without a cluster-wide policy.
// unlabeled reports when the answer relies on that assumption.
func (c *closure) hostAccess(id Identity) (how string, unlabeled bool) {
	for _, ns := range c.nsList {
		pod := c.podCreation(id, ns)
		if pod == "" {
			continue
		}
		level := c.enforceLevel(ns)
		if level == "baseline" || level == "restricted" {
			verb, g := c.allowed(id, rbac.Request{Resource: "namespaces", Namespace: ns, Name: ns}, modifyVerbs...)
			if g == nil {
				continue
			}
			return fmt.Sprintf("%s %s, whose Pod Security level %q blocks hostPath, but it can %s the namespace (%s) and lift it",
				id.Subject, pod, level, verb, g[0]), false
		}
		why := "which has no Pod Security level"
		if level != "" {
			why = fmt.Sprintf("whose Pod Security level is %q", level)
		}
		return fmt.Sprintf("%s %s, %s, so a pod can mount the node's filesystem", id.Subject, pod, why), level == ""
	}
	// A hostPath PersistentVolume is not checked by Pod Security at all.
	if _, g := c.allowed(id, rbac.Request{Resource: "persistentvolumes"}, "create"); g != nil {
		for _, ns := range c.nsList {
			pod := c.podCreation(id, ns)
			_, cg := c.allowed(id, rbac.Request{Resource: "persistentvolumeclaims", Namespace: ns}, "create")
			if pod == "" || cg == nil {
				continue
			}
			return fmt.Sprintf("%s can create persistentvolumes (%s) and claims in %s (%s), and %s, so a hostPath volume of the node's filesystem can be mounted without Pod Security checking it",
				id.Subject, g[0], ns, cg[0], pod), false
		}
	}
	return "", false
}

func (c *closure) enforceLevel(ns string) string {
	for _, n := range c.inv.Namespaces {
		if n.Name == ns {
			return n.Labels[podSecurityEnforce]
		}
	}
	return ""
}

// firstHostAccess returns the first identity that has host access.
func (a *analyzer) firstHostAccess() (Identity, string, bool) {
	if a.hostAccessDone {
		return a.hostAccessID, a.hostAccessHow, a.hostAccessOK
	}
	a.hostAccessDone = true
	for _, id := range a.c.ids {
		if how, unlabeled := a.c.hostAccess(id); how != "" {
			a.hostAccessID, a.hostAccessHow, a.hostAccessOK = id, how, true
			a.hostAccessUnlabeled = unlabeled
			break
		}
	}
	return a.hostAccessID, a.hostAccessHow, a.hostAccessOK
}

// nodeVectors are the ways to reach a claim's data through a node: the
// claim is mounted by a running pod on that node, or its volume is a local
// or hostPath volume on a node.
func (a *analyzer) nodeVectors(pvc corev1.PersistentVolumeClaim, pv corev1.PersistentVolume, havePV bool) []Vector {
	var out []Vector
	where := ""
	node := ""
	for _, pod := range a.podsMounting(pvc) {
		if pod.Spec.NodeName != "" {
			node = pod.Spec.NodeName
			where = fmt.Sprintf("the claim is mounted on node %s by pod %s", node, pod.Name)
			break
		}
	}
	if where == "" && havePV && (pv.Spec.Local != nil || pv.Spec.HostPath != nil) {
		where = fmt.Sprintf("PV %s is a node-local volume", pv.Name)
	}
	if where == "" {
		return nil
	}
	if id, how, ok := a.firstHostAccess(); ok {
		out = append(out, Vector{Kind: "node-host-mount", Destroys: true, Steps: steps(id, how,
			where+", so a pod on that node can overwrite its data from the host",
		)})
	}
	if node != "" {
		if id, verb, g, ok := a.can(rbac.Request{Resource: "nodes", Subresource: "proxy", Name: node}, "get", "create"); ok {
			out = append(out, Vector{Kind: "kubelet-exec", Destroys: true, Steps: steps(id,
				fmt.Sprintf("%s can %s nodes/proxy on node %s (%s), so it can run commands in any pod there through the kubelet API, without API server audit logs", id.Subject, verb, node, g[0]),
				where+", so commands in that pod can overwrite its data",
			)})
		}
		for _, id := range a.c.ids {
			if how := a.c.podMutation(id); how != "" {
				out = append(out, Vector{Kind: "admission-webhook", Destroys: true, Steps: steps(id, how,
					where+"; when that pod is recreated, the added container can overwrite the claim's data",
				)})
				break
			}
		}
	}
	return out
}

// podMutation describes how id can change every pod created from now on:
// install or repoint a mutating webhook, or add a mutating admission policy.
func (c *closure) podMutation(id Identity) string {
	const group = "admissionregistration.k8s.io"
	if _, g := c.allowed(id, rbac.Request{Group: group, Resource: "mutatingwebhookconfigurations"}, "create"); g != nil {
		return fmt.Sprintf("%s can create mutatingwebhookconfigurations (%s), so a webhook can add a container to every new pod", id.Subject, g[0])
	}
	for _, w := range c.inv.MutatingWebhooks {
		if verb, g := c.allowed(id, rbac.Request{Group: group, Resource: "mutatingwebhookconfigurations", Name: w}, modifyVerbs...); g != nil {
			return fmt.Sprintf("%s can %s mutatingwebhookconfiguration %s (%s) and point it at its own server, so it can add a container to every new pod", id.Subject, verb, w, g[0])
		}
	}
	_, p := c.allowed(id, rbac.Request{Group: group, Resource: "mutatingadmissionpolicies"}, "create")
	_, b := c.allowed(id, rbac.Request{Group: group, Resource: "mutatingadmissionpolicybindings"}, "create")
	if p != nil && b != nil {
		return fmt.Sprintf("%s can create mutatingadmissionpolicies (%s) and their bindings (%s), so a policy can add a container to every new pod", id.Subject, p[0], b[0])
	}
	return ""
}
