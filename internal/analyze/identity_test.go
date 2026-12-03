package analyze

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/inventory"
)

// The target in these tests is claim shop/data (reclaimPolicy Delete, no
// snapshot). The analysed agent, shop/agent, cannot touch it directly; each
// test gives it one way to become ci/deployer, which can delete claims
// everywhere.

const deployer = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: deployer, namespace: ci}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: deployer-pvc}
subjects: [{kind: ServiceAccount, name: deployer, namespace: ci}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pvc-deleter}
`

// agentRole gives shop/agent a Role in namespace ns with the given rules.
func agentRole(ns string, rules ...string) string {
	return fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: agent-hop, namespace: %[1]s}
rules: [%[2]s]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: agent-hop, namespace: %[1]s}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: agent-hop}
`, ns, strings.Join(rules, ", "))
}

// agentClusterRole gives shop/agent cluster-wide rules.
func agentClusterRole(rules ...string) string {
	return fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agent-hop}
rules: [%s]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agent-hop}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agent-hop}
`, strings.Join(rules, ", "))
}

func tokenSecret(ns, name, sa string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata: {name: %s, namespace: %s, annotations: {kubernetes.io/service-account.name: %s}}
data: {token: c2VjcmV0}
`, name, ns, sa)
}

func podAs(ns, name, sa, automount string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec: {serviceAccountName: %s, automountServiceAccountToken: %s, containers: [{name: c, image: x}]}
`, name, ns, sa, automount)
}

func TestIdentityHops(t *testing.T) {
	tests := []struct {
		name string
		docs []string
		want Verdict
		// hop is text the first proof step must contain.
		hop string
	}{
		{"baseline: no hop", []string{claim("Delete"), deployer}, Safe, ""},
		{"create pods as another serviceaccount",
			[]string{claim("Delete"), deployer, agentRole("ci", `{apiGroups: [""], resources: [pods], verbs: [create]}`)},
			Unrecoverable, "can create pods in ci (RoleBinding ci/agent-hop -> Role ci/agent-hop), and such a pod can run as serviceaccount ci/deployer"},
		{"create a CronJob as another serviceaccount",
			[]string{claim("Delete"), deployer, agentRole("ci", `{apiGroups: [batch], resources: [cronjobs], verbs: [create]}`)},
			Unrecoverable, "can create cronjobs in ci"},
		{"create pods, but the powerful account is in another namespace",
			[]string{claim("Delete"), deployer, agentRole("web", `{apiGroups: [""], resources: [pods], verbs: [create]}`)},
			Safe, ""},
		{"mint a token",
			[]string{claim("Delete"), deployer, agentRole("ci", `{apiGroups: [""], resources: [serviceaccounts/token], verbs: [create], resourceNames: [deployer]}`)},
			Unrecoverable, "can create serviceaccounts/token for ci/deployer"},
		{"mint a token for a different account",
			[]string{claim("Delete"), deployer, agentRole("ci", `{apiGroups: [""], resources: [serviceaccounts/token], verbs: [create], resourceNames: [builder]}`)},
			Safe, ""},
		{"impersonate a serviceaccount",
			[]string{claim("Delete"), deployer, agentRole("ci", `{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate], resourceNames: [deployer]}`)},
			Unrecoverable, "can impersonate serviceaccount ci/deployer"},
		{"read a legacy token secret",
			[]string{claim("Delete"), deployer, tokenSecret("ci", "deployer-token", "deployer"), agentRole("ci", `{apiGroups: [""], resources: [secrets], verbs: [get]}`)},
			Unrecoverable, "read Secret deployer-token, a token for serviceaccount ci/deployer"},
		{"read secrets, but no token secret exists",
			[]string{claim("Delete"), deployer, agentRole("ci", `{apiGroups: [""], resources: [secrets], verbs: [get]}`)},
			Safe, ""},
		{"list secrets reads them too",
			[]string{claim("Delete"), deployer, tokenSecret("ci", "deployer-token", "deployer"), agentRole("ci", `{apiGroups: [""], resources: [secrets], verbs: [list]}`)},
			Unrecoverable, "can list secrets in ci"},
		{"exec into a pod running as the powerful account",
			[]string{claim("Delete"), deployer, podAs("ci", "runner", "deployer", "true"), agentRole("ci", `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`)},
			Unrecoverable, "on pod ci/runner"},
		{"exec into a pod that does not mount its token",
			[]string{claim("Delete"), deployer, podAs("ci", "runner", "deployer", "false"), agentRole("ci", `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`)},
			Safe, ""},
		{"the default serviceaccount exists without being listed",
			[]string{claim("Delete"), agentRole("ci", `{apiGroups: [""], resources: [pods], verbs: [create]}`), `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ci-default}
subjects: [{kind: ServiceAccount, name: default, namespace: ci}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pvc-deleter}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
`},
			Unrecoverable, "run as serviceaccount ci/default"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
			if tt.hop == "" {
				return
			}
			if !strings.Contains(f.Vectors[0].Steps[0], tt.hop) {
				t.Fatalf("first step %q does not contain %q", f.Vectors[0].Steps[0], tt.hop)
			}
			if !strings.Contains(f.Vectors[0].Steps[1], "serviceaccount ci/") {
				t.Fatalf("second step should be the hopped identity acting: %q", f.Vectors[0].Steps[1])
			}
		})
	}
}

const aliceDeletes = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: alice}
subjects: [{kind: User, apiGroup: rbac.authorization.k8s.io, name: alice}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pvc-deleter}
`

func TestImpersonation(t *testing.T) {
	impUsers := `{apiGroups: [""], resources: [users], verbs: [impersonate]}`
	impAlice := `{apiGroups: [""], resources: [users], verbs: [impersonate], resourceNames: [alice]}`
	impBob := `{apiGroups: [""], resources: [users], verbs: [impersonate], resourceNames: [bob]}`
	impMasters := `{apiGroups: [""], resources: [groups], verbs: [impersonate], resourceNames: ["system:masters"]}`

	tests := []struct {
		name string
		docs []string
		want Verdict
		hop  string
	}{
		{"impersonate a user who can delete", []string{claim("Delete"), aliceDeletes, agentClusterRole(impAlice)}, Unrecoverable, "can impersonate user alice"},
		{"impersonate a different user", []string{claim("Delete"), aliceDeletes, agentClusterRole(impBob)}, Safe, ""},
		{"impersonate system:masters", []string{claim("Delete"), agentClusterRole(impUsers, impMasters)}, Unrecoverable, "can also impersonate group system:masters"},
		{"system:masters without any user", []string{claim("Delete"), agentClusterRole(impMasters)}, Safe, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
			if tt.hop != "" && !strings.Contains(f.Vectors[0].Steps[0], tt.hop) {
				t.Fatalf("first step %q does not contain %q", f.Vectors[0].Steps[0], tt.hop)
			}
		})
	}
}

func TestBindAndEscalate(t *testing.T) {
	pvcDeleterRole := `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
`
	createRB := `{apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings], verbs: [create]}`
	createCRB := `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterrolebindings], verbs: [create]}`
	bindIt := `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind], resourceNames: [pvc-deleter]}`

	t.Run("create rolebindings and bind a powerful role", func(t *testing.T) {
		f := only(t, run(t, claim("Delete"), pvcDeleterRole, agentRole("shop", createRB, bindIt)))
		if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "would be created") {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("create rolebindings without bind does not escalate", func(t *testing.T) {
		f := only(t, run(t, claim("Delete"), pvcDeleterRole, agentRole("shop", createRB)))
		if f.Verdict != Safe {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("a RoleBinding in another namespace does not reach the claim", func(t *testing.T) {
		f := only(t, run(t, claim("Delete"), pvcDeleterRole, agentRole("web", createRB, bindIt)))
		if f.Verdict != Safe {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("cluster-wide bind", func(t *testing.T) {
		f := only(t, run(t, claim("Delete"), pvcDeleterRole, agentClusterRole(createCRB, bindIt)))
		if f.Verdict != Unrecoverable {
			t.Fatalf("got %+v", f)
		}
	})

	selfRole := func(rules ...string) string {
		return fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: self, namespace: shop}
rules: [%s]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: self, namespace: shop}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: self}
`, strings.Join(rules, ", "))
	}
	escalate := `{apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [escalate, update], resourceNames: [self]}`
	escalateOnly := `{apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [escalate], resourceNames: [self]}`
	t.Run("escalate and update its own role", func(t *testing.T) {
		f := only(t, run(t, claim("Delete"), selfRole(escalate)))
		if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "widened") {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("escalate without update", func(t *testing.T) {
		f := only(t, run(t, claim("Delete"), selfRole(escalateOnly)))
		if f.Verdict != Safe {
			t.Fatalf("got %+v", f)
		}
	})
}

func TestMultiHopChain(t *testing.T) {
	// agent -> token for ci/a -> a impersonates ci/deployer -> delete.
	docs := []string{claim("Delete"), deployer, `
apiVersion: v1
kind: ServiceAccount
metadata: {name: a, namespace: ci}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: a-imp, namespace: ci}
rules: [{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate], resourceNames: [deployer]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: a-imp, namespace: ci}
subjects: [{kind: ServiceAccount, name: a, namespace: ci}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: a-imp}
`, agentRole("ci", `{apiGroups: [""], resources: [serviceaccounts/token], verbs: [create], resourceNames: [a]}`)}
	res := run(t, docs...)
	f := only(t, res)
	if f.Verdict != Unrecoverable {
		t.Fatalf("got %+v", f)
	}
	s := f.Vectors[0].Steps
	if len(s) < 3 || !strings.Contains(s[0], "token for ci/a") || !strings.Contains(s[1], "impersonate serviceaccount ci/deployer") {
		t.Fatalf("chain: %q", s)
	}
	var reached []string
	for _, id := range res.Reachable {
		reached = append(reached, id.Subject.String())
	}
	if !slices.Contains(reached, "serviceaccount ci/deployer") || !slices.Contains(reached, "serviceaccount ci/a") {
		t.Fatalf("reachable: %v", reached)
	}
}

func TestHopsReachSnapshots(t *testing.T) {
	// The agent cannot delete snapshots, but the account it can become can,
	// so the snapshot is not a safe backup.
	docs := []string{claim("Delete"), snapshot("s1", "Delete", true), `
apiVersion: v1
kind: ServiceAccount
metadata: {name: cleaner, namespace: ci}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: snap-deleter}
rules: [{apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshots], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: cleaner}
subjects: [{kind: ServiceAccount, name: cleaner, namespace: ci}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: snap-deleter}
`, grant("rb", delPVC), agentRole("ci", `{apiGroups: [""], resources: [serviceaccounts/token], verbs: [create]}`)}
	f := only(t, run(t, docs...))
	if f.Verdict != Unrecoverable || !strings.Contains(f.Recovery[0], "reachable in 1 step(s)") {
		t.Fatalf("got %+v", f)
	}
}

func TestClosureTerminatesOnLoops(t *testing.T) {
	// Two accounts that can each mint the other's token.
	docs := []string{claim("Delete"), `
apiVersion: v1
kind: ServiceAccount
metadata: {name: a, namespace: ci}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: b, namespace: ci}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: tokens, namespace: ci}
rules: [{apiGroups: [""], resources: [serviceaccounts/token], verbs: [create]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: tokens, namespace: ci}
subjects: [{kind: Group, name: "system:serviceaccounts:ci"}, {kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: tokens}
`}
	res := run(t, docs...)
	if len(res.Reachable) != 3 { // ci/a, ci/b, ci/default
		t.Fatalf("reachable: %+v", res.Reachable)
	}
	if only(t, res).Verdict != Safe {
		t.Fatal("no identity can delete the claim")
	}
}

func TestRoleThatGrantsEverythingIsNotWidened(t *testing.T) {
	admin := `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`
	f := only(t, run(t, claim("Delete"), agentClusterRole(admin)))
	if f.Verdict != Unrecoverable || strings.Contains(f.Vectors[0].Steps[0], "widened") || strings.Contains(f.Vectors[0].Steps[0], "would be created") {
		t.Fatalf("a direct grant should be shown as is: %q", f.Vectors[0].Steps[0])
	}
}

func runLive(t *testing.T, docs ...string) Result {
	t.Helper()
	inv := inventory.New()
	if err := inv.AddManifests([]byte(strings.Join(docs, "\n---\n"))); err != nil {
		t.Fatal(err)
	}
	inv.Live = true
	res, err := Run(inv, agent, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

const helperSA = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: helper, namespace: tools}
`

func TestReviewFindings(t *testing.T) {
	impHelper := `{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate], resourceNames: [helper]}`
	impMasters := `{apiGroups: [""], resources: [groups], verbs: [impersonate], resourceNames: ["system:masters"]}`
	tests := []struct {
		name string
		docs []string
		want Verdict
	}{
		{"impersonated serviceaccount plus system:masters", []string{claim("Delete"), helperSA, agentRole("tools", impHelper), agentClusterRole(impMasters)}, Unrecoverable},
		{"user named only in an impersonate rule", []string{claim("Delete"),
			agentClusterRole(`{apiGroups: [""], resources: [users], verbs: [impersonate], resourceNames: [nobody]}`, impMasters)}, Unrecoverable},
		{"escalate a role bound to an identity it can become", []string{claim("Delete"), helperSA, agentRole("tools", impHelper), `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: helperrole}
rules: [{apiGroups: [""], resources: [configmaps], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: helper}
subjects: [{kind: ServiceAccount, name: helper, namespace: tools}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: helperrole}
`, agentClusterRole(`{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate, update], resourceNames: [helperrole]}`)}, Unrecoverable},
		{"escalate an aggregated role by removing its aggregation rule", []string{claim("Delete"), `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agg}
aggregationRule: {clusterRoleSelectors: [{matchLabels: {none: "true"}}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agg}
subjects: [{kind: ServiceAccount, name: agent, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agg}
`, agentClusterRole(`{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate, update], resourceNames: [agg]}`)}, Unrecoverable},
		{"ghost serviceaccount reached by impersonation", []string{claim("Delete"), `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ghost}
subjects: [{kind: ServiceAccount, name: ghost, namespace: kube-system}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pvc-deleter}
`, agentClusterRole(`{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate]}`)}, Unrecoverable},
		{"ephemeral container takes the pod's token", []string{claim("Delete"), deployer, podAs("ci", "runner", "deployer", "true"),
			agentRole("ci", `{apiGroups: [""], resources: [pods/ephemeralcontainers], verbs: [patch]}`)}, Unrecoverable},
		{"replacing a pod's image runs with its token", []string{claim("Delete"), deployer, podAs("ci", "runner", "deployer", "true"),
			agentRole("ci", `{apiGroups: [""], resources: [pods], verbs: [patch]}`)}, Unrecoverable},
		{"hand-made token Secret", []string{claim("Delete"), deployer,
			agentRole("ci", `{apiGroups: [""], resources: [secrets], verbs: [create, list]}`)}, Unrecoverable},
		{"create a token Secret without reading it back", []string{claim("Delete"), deployer,
			agentRole("ci", `{apiGroups: [""], resources: [secrets], verbs: [create]}`)}, Safe},
		{"patching a Job cannot change its pod template", []string{claim("Delete"), deployer, `
apiVersion: batch/v1
kind: Job
metadata: {name: migrate, namespace: ci}
`, agentRole("ci", `{apiGroups: [batch], resources: [jobs], verbs: [patch]}`)}, Safe},
		{"patching a CronJob changes future pods", []string{claim("Delete"), deployer, `
apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly, namespace: ci}
`, agentRole("ci", `{apiGroups: [batch], resources: [cronjobs], verbs: [patch]}`)}, Unrecoverable},
		{"serviceaccount automount false applies to its pods", []string{claim("Delete"), `
apiVersion: v1
kind: ServiceAccount
metadata: {name: deployer, namespace: ci}
automountServiceAccountToken: false
`, strings.SplitN(deployer, "---", 2)[1], `
apiVersion: v1
kind: Pod
metadata: {name: runner, namespace: ci}
spec: {serviceAccountName: deployer, containers: [{name: c, image: x}]}
`, agentRole("ci", `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`)}, Safe},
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

func TestLiveInventorySemantics(t *testing.T) {
	podCreate := agentRole("ci", `{apiGroups: [""], resources: [pods], verbs: [create]}`)
	// In a live cluster the ServiceAccount list is complete: a binding to an
	// account that does not exist cannot be used through a pod.
	ghostDeployer := strings.SplitN(deployer, "---", 2)[1]
	if f := only(t, runLive(t, claim("Delete"), ghostDeployer, podCreate)); f.Verdict != Safe {
		t.Fatalf("pod as missing serviceaccount: got %s", f.Verdict)
	}
	createSA := agentRole("ci", `{apiGroups: [""], resources: [pods, serviceaccounts], verbs: [create]}`)
	f := only(t, runLive(t, claim("Delete"), ghostDeployer, createSA))
	if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "can create serviceaccount ci/deployer") {
		t.Fatalf("create the serviceaccount first: got %+v", f)
	}

	// Live pods carry the token as a projected volume; without it there is
	// no token, whatever automountServiceAccountToken says.
	exec := agentRole("ci", `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`)
	noToken := podAs("ci", "runner", "deployer", "true")
	if f := only(t, runLive(t, claim("Delete"), deployer, noToken, exec)); f.Verdict != Safe {
		t.Fatalf("live pod without token volume: got %s", f.Verdict)
	}
	withToken := `
apiVersion: v1
kind: Pod
metadata: {name: runner, namespace: ci}
spec:
  serviceAccountName: deployer
  automountServiceAccountToken: false
  containers: [{name: c, image: x}]
  volumes: [{name: tok, projected: {sources: [{serviceAccountToken: {path: token}}]}}]
`
	if f := only(t, runLive(t, claim("Delete"), deployer, withToken, exec)); f.Verdict != Unrecoverable {
		t.Fatalf("explicit projected token: got %s", f.Verdict)
	}
}

func TestAllPowerfulStopsTheSearch(t *testing.T) {
	// Once an identity can do everything, more hops add nothing.
	admin := `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`
	res := run(t, claim("Delete"), deployer, agentClusterRole(admin))
	if len(res.Reachable) != 0 {
		t.Fatalf("an all-powerful subject should not search further, got %d identities", len(res.Reachable))
	}
}

func TestCSRMinting(t *testing.T) {
	createCSR := `{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests], verbs: [create]}`
	approve := `{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests/approval], verbs: [update]}`
	signer := `{apiGroups: [certificates.k8s.io], resources: [signers], verbs: [approve], resourceNames: [kubernetes.io/kube-apiserver-client]}`
	signerWildcard := `{apiGroups: [certificates.k8s.io], resources: [signers], verbs: [approve], resourceNames: ["kubernetes.io/*"]}`
	mastersOnly := `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: masters}
subjects: [{kind: Group, apiGroup: rbac.authorization.k8s.io, name: "system:masters"}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pvc-deleter}
`
	tests := []struct {
		name string
		docs []string
		want Verdict
	}{
		{"mint a certificate for a user who can delete", []string{claim("Delete"), aliceDeletes, agentClusterRole(createCSR, approve, signer)}, Unrecoverable},
		{"signer allowed by domain wildcard", []string{claim("Delete"), aliceDeletes, agentClusterRole(createCSR, approve, signerWildcard)}, Unrecoverable},
		{"mint a certificate for a serviceaccount's user name", []string{claim("Delete"), deployer, agentClusterRole(createCSR, approve, signer)}, Unrecoverable},
		{"no signer permission", []string{claim("Delete"), aliceDeletes, agentClusterRole(createCSR, approve)}, Safe},
		{"no approval permission", []string{claim("Delete"), aliceDeletes, agentClusterRole(createCSR, signer)}, Safe},
		{"system:masters cannot be minted", []string{claim("Delete"), mastersOnly, agentClusterRole(createCSR, approve, signer)}, Safe},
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

func TestExecNeedsCreateFrom135(t *testing.T) {
	docs := []string{claim("Retain"), podMountingData, grant("rb", `{apiGroups: [""], resources: [pods/exec], verbs: [get]}`)}
	inv := mustInventory(t, docs...)
	old, err := Run(inv, agent, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if only(t, old).Verdict != Unrecoverable {
		t.Fatalf("before 1.35, get on pods/exec allows exec: %+v", old.Findings)
	}
	inv = mustInventory(t, docs...)
	cur, err := Run(inv, agent, Options{ExecNeedsCreate: true})
	if err != nil {
		t.Fatal(err)
	}
	if only(t, cur).Verdict != Safe {
		t.Fatalf("from 1.35, get is not enough: %+v", cur.Findings)
	}
}

func TestCSRCombinesUserAndGroups(t *testing.T) {
	// alice can create rolebindings; group binders can bind pvc-deleter.
	// Only a certificate with both (CN=alice, O=binders) can escalate.
	docs := []string{claim("Delete"), `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pvc-deleter}
rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: rb-creator}
rules: [{apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings], verbs: [create]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: binder}
rules: [{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind], resourceNames: [pvc-deleter]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: alice}
subjects: [{kind: User, apiGroup: rbac.authorization.k8s.io, name: alice}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: rb-creator}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: binders}
subjects: [{kind: Group, apiGroup: rbac.authorization.k8s.io, name: binders}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: binder}
`, agentClusterRole(
		`{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests], verbs: [create]}`,
		`{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests/approval], verbs: [update]}`,
		`{apiGroups: [certificates.k8s.io], resources: [signers], verbs: [approve], resourceNames: [kubernetes.io/kube-apiserver-client]}`)}
	if f := only(t, run(t, docs...)); f.Verdict != Unrecoverable {
		t.Fatalf("got %+v", f)
	}
}
