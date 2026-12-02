package analyze

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Edge cases that the rule tests do not reach on their own.

func TestEdgeCases(t *testing.T) {
	twoPods := podMountingData + "\n---\n" + strings.Replace(podMountingData, "db-0", "db-1", 1)
	tests := []struct {
		name string
		docs []string
		want Verdict
	}{
		{"two pods mount the claim", []string{claim("Retain"), twoPods, grant("rb", execPods)}, Unrecoverable},
		{"StatefulSet in another namespace is not the owner", []string{
			strings.Replace(claim("Delete"), "name: data, namespace", "name: data-db-0, namespace", 1), `
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: web}
spec: {persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete}, volumeClaimTemplates: [{metadata: {name: data}}]}
`, grant("crb", delSTS)}, Safe},
		{"claim named like the template prefix only", []string{
			strings.Replace(claim("Delete"), "name: data, namespace", "name: data-db-, namespace", 1), `
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec: {persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete}, volumeClaimTemplates: [{metadata: {name: data}}]}
`, grant("rb", delSTS)}, Safe},
		{"owner with an invalid apiVersion is skipped", []string{
			strings.Replace(claim("Delete"), "name: data, namespace: shop}", "name: data, namespace: shop, ownerReferences: [{apiVersion: a/b/c, kind: X, name: x, uid: u}]}", 1),
			grant("crb", `{apiGroups: ["*"], resources: [xes], verbs: [delete]}`)}, Safe},
		{"patching a Job in the claim's namespace cannot mount it", []string{claim("Retain"), `
apiVersion: batch/v1
kind: Job
metadata: {name: migrate, namespace: shop}
`, grant("rb", `{apiGroups: [batch], resources: [jobs], verbs: [patch]}`)}, Safe},
		{"content found through its volumeSnapshotRef", []string{csiClaim("Delete", "vol-1"), `
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: s1, namespace: shop}
spec: {source: {persistentVolumeClaimName: data}}
`, content("c1", "Delete", "vol-1", "s1", true), grant("rb", delPVC, delSnap)}, Unrecoverable},
		{"snapshot not bound to a content yet", []string{claim("Delete"), `
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: s1, namespace: shop}
spec: {source: {persistentVolumeClaimName: data}}
`, grant("rb", delPVC)}, Unrecoverable},
		{"snapshot whose content is missing", []string{claim("Delete"), `
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: s1, namespace: shop}
spec: {source: {persistentVolumeClaimName: data}}
status: {boundVolumeSnapshotContentName: gone, readyToUse: true}
`, grant("rb", delPVC)}, Unrecoverable},
		{"bound content destroyed by deleting the namespace", []string{csiClaim("Delete", "vol-1"), volumeSnapshot("s1", "data", "c1"),
			content("c1", "Delete", "vol-1", "s1", true), grant("rb", delPVC, delNS)}, Unrecoverable},
		{"content without a deletion policy", []string{csiClaim("Delete", "vol-1"), volumeSnapshot("s1", "data", "c1"),
			strings.Replace(content("c1", "Delete", "vol-1", "s1", true), "deletionPolicy: Delete, ", "", 1), grant("rb", delPVC, delSnap)}, Unrecoverable},
		{"Velero location in another namespace is ignored", []string{claim("Delete"), veleroBackup("nightly", ""),
			strings.Replace(veleroLocation("ReadOnly"), "namespace: velero", "namespace: other", 1), grant("rb", delPVC),
			veleroGrant(`{apiGroups: [velero.io], resources: [deletebackuprequests], verbs: [create]}`)}, Unrecoverable},
		{"Velero location with its own credentials Secret", []string{claim("Delete"), veleroBackup("nightly", ""),
			strings.Replace(veleroLocation("ReadOnly"), "accessMode: ReadOnly}", "accessMode: ReadOnly, credential: {name: bucket-keys, key: cloud}}", 1),
			grant("rb", delPVC), veleroGrant(`{apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [bucket-keys]}`)}, Unrecoverable},
		{"token Secret without an owner annotation", []string{claim("Delete"), deployer, `
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata: {name: orphan, namespace: ci}
`, agentRole("ci", `{apiGroups: [""], resources: [secrets], verbs: [get]}`)}, Safe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
		})
	}
}

func TestHostAccessIsComputedOnce(t *testing.T) {
	second := strings.NewReplacer("name: data, namespace: shop", "name: logs, namespace: shop", "pv-data", "pv-logs").Replace(claim("Retain"))
	secondPod := strings.NewReplacer("db-0", "logs-0", "claimName: data", "claimName: logs").Replace(mountedOnNode)
	res := run(t, claim("Retain"), second, mountedOnNode, secondPod, toolsNamespace(""), agentRole("tools", `{apiGroups: [""], resources: [pods], verbs: [create]}`))
	if len(res.Findings) != 2 {
		t.Fatalf("got %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if !slices.Contains(kinds(f), "node-host-mount") {
			t.Fatalf("%s: %v", f.Name, kinds(f))
		}
	}
}

func TestEscalateIgnoresSameNamedRoleElsewhere(t *testing.T) {
	// A Role "self" in another namespace, bound to someone else, must not be
	// mistaken for the agent's own role.
	other := `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: self, namespace: web}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: self, namespace: web}
subjects: [{kind: User, apiGroup: rbac.authorization.k8s.io, name: bob}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: self}
`
	// The agent is bound to a Role "self" in shop, which does not exist.
	ownBinding := `
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: self, namespace: shop}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: self}
`
	other += "\n---\n" + ownBinding
	escalateWeb := agentRole("web", `{apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [escalate, update], resourceNames: [self]}`)
	if f := only(t, run(t, claim("Delete"), other, escalateWeb)); f.Verdict != Safe {
		t.Fatalf("got %+v", f)
	}
}

func TestSearchLimits(t *testing.T) {
	t.Run("identity cap", func(t *testing.T) {
		old := maxIdentities
		maxIdentities = 2
		defer func() { maxIdentities = old }()
		res := run(t, claim("Delete"), deployer, `
apiVersion: v1
kind: ServiceAccount
metadata: {name: builder, namespace: ci}
`, agentRole("ci", `{apiGroups: [""], resources: [pods], verbs: [create]}`))
		if len(res.Reachable) != 1 || !strings.Contains(strings.Join(res.Notes, " "), "stopped early") {
			t.Fatalf("reachable %d, notes %v", len(res.Reachable), res.Notes)
		}
	})
	t.Run("round cap", func(t *testing.T) {
		// A chain of roles: each lets the agent bind the next one, and only
		// the last can delete claims. Every link needs one more round.
		const links = 12
		var docs []string
		for i := 0; i <= links; i++ {
			rule := fmt.Sprintf(`{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind], resourceNames: [step-%d]}`, i+1)
			if i == links {
				rule = `{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}`
			}
			docs = append(docs, fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: step-%d}
rules: [%s]
`, i, rule))
		}
		docs = append(docs, claim("Delete"), agentClusterRole(
			`{apiGroups: [rbac.authorization.k8s.io], resources: [clusterrolebindings], verbs: [create]}`,
			`{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind], resourceNames: [step-0]}`))
		res := run(t, docs...)
		if !strings.Contains(strings.Join(res.Notes, " "), "stopped early") {
			t.Fatalf("notes: %v", res.Notes)
		}
	})
}

func TestRunRejectsInvalidRoles(t *testing.T) {
	bad := `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agg}
aggregationRule: {clusterRoleSelectors: [{matchExpressions: [{key: a, operator: Bogus}]}]}
`
	if _, err := Run(mustInventory(t, claim("Delete"), bad), agent, Options{}); err == nil {
		t.Fatal("expected an error")
	}
}
