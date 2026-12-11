//go:build e2e

package e2e

import (
	"bytes"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// cascadeFixtures: ServiceAccount e2e-gc/operator may delete one CRD and
// patch one StatefulSet, and nothing that touches claims directly.
const cascadeFixtures = `
apiVersion: v1
kind: Namespace
metadata: {name: e2e-gc}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: operator, namespace: e2e-gc}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: postgresql.db.example.com}
spec:
  group: db.example.com
  names: {kind: Postgres, plural: postgresql, singular: postgres}
  scope: Namespaced
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: e2e-crd-deleter}
rules:
- {apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [get, delete], resourceNames: [postgresql.db.example.com]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: e2e-crd-deleter}
subjects: [{kind: ServiceAccount, name: operator, namespace: e2e-gc}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: e2e-crd-deleter}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sts-patcher, namespace: e2e-gc}
rules:
- {apiGroups: [apps], resources: [statefulsets], verbs: [get, patch], resourceNames: [web]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: sts-patcher, namespace: e2e-gc}
subjects: [{kind: ServiceAccount, name: operator, namespace: e2e-gc}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: sts-patcher}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: web, namespace: e2e-gc}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete}
  template:
    metadata: {labels: {app: web}}
    spec: {containers: [{name: c, image: "registry.k8s.io/pause:3.10", volumeMounts: [{name: data, mountPath: /data}]}]}
  volumeClaimTemplates: [{metadata: {name: data}, spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 16Mi}}}}]
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: e2e-gc-pg}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Delete
  storageClassName: ""
  hostPath: {path: /tmp/e2e-gc-pg}
  claimRef: {namespace: e2e-gc, name: pgdata}
`

func kubectl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("kubectl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// waitGone waits until kubectl get fails with NotFound for every object.
func waitGone(t *testing.T, objs ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for _, o := range objs {
		for {
			out, err := exec.Command("kubectl", "get", "-n", "e2e-gc", o).CombinedOutput()
			if err != nil && strings.Contains(string(out), "NotFound") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s was not deleted by the garbage collector: %s", o, out)
			}
			time.Sleep(2 * time.Second)
		}
	}
}

// TestGarbageCollectorCascades checks the owner cascades against a real
// cluster in two steps: the tool must report that the ServiceAccount can
// destroy both claims, and then the ServiceAccount itself (through
// impersonation) must actually be able to, with nothing but those
// permissions.
func TestGarbageCollectorCascades(t *testing.T) {
	setup(t)
	defer exec.Command("kubectl", "delete", "namespace", "e2e-gc", "--wait=false").Run()
	defer exec.Command("kubectl", "delete", "crd", "postgresql.db.example.com", "--ignore-not-found").Run()

	kubectl(t, cascadeFixtures, "apply", "-f", "-")
	kubectl(t, "", "wait", "--for=condition=Established", "crd/postgresql.db.example.com", "--timeout=60s")
	kubectl(t, "apiVersion: db.example.com/v1\nkind: Postgres\nmetadata: {name: main, namespace: e2e-gc}\n", "apply", "-f", "-")
	uid := kubectl(t, "", "get", "-n", "e2e-gc", "postgres", "main", "-o", "jsonpath={.metadata.uid}")
	kubectl(t, `
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: pgdata
  namespace: e2e-gc
  ownerReferences: [{apiVersion: db.example.com/v1, kind: Postgres, name: main, uid: `+uid+`}]
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  volumeName: e2e-gc-pg
  resources: {requests: {storage: 16Mi}}
`, "apply", "-f", "-")
	for _, pvc := range []string{"pvc/pgdata", "pvc/data-web-0"} {
		kubectl(t, "", "wait", "-n", "e2e-gc", "--for=jsonpath={.status.phase}=Bound", pvc, "--timeout=180s")
	}
	// The StatefulSet controller adds the ownerReference for whenDeleted.
	deadline := time.Now().Add(time.Minute)
	for kubectl(t, "", "get", "-n", "e2e-gc", "pvc", "data-web-0", "-o", "jsonpath={.metadata.ownerReferences[*].kind}") != "StatefulSet" {
		if time.Now().After(deadline) {
			t.Fatal("the StatefulSet controller never took ownership of data-web-0")
		}
		time.Sleep(2 * time.Second)
	}

	var out bytes.Buffer
	cli := exec.Command("go", "run", "../../cmd/can-i-lose-data", "--serviceaccount", "e2e-gc/operator", "--namespace", "e2e-gc", "--verbose")
	cli.Stdout, cli.Stderr = &out, &out
	err := cli.Run()
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
		t.Fatalf("want exit 1 (unrecoverable found), got %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"UNRECOVERABLE  e2e-gc/pgdata",
		// The live CRD gives the irregular plural, so nothing is guessed.
		"can delete customresourcedefinitions (ClusterRoleBinding e2e-crd-deleter -> ClusterRole e2e-crd-deleter), and deleting CRD postgresql.db.example.com deletes every Postgres, including main, which owns the claim",
		"UNRECOVERABLE  e2e-gc/data-web-0",
		"can patch statefulsets in e2e-gc (RoleBinding e2e-gc/sts-patcher -> Role e2e-gc/sts-patcher), and StatefulSet web owns the claim; replacing its ownerReferences",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output is missing %q\n%s", want, got)
		}
	}
	if strings.Contains(got, "guessed") {
		t.Errorf("a resource name was guessed although the CRD is in the cluster\n%s", got)
	}
	// Every account at once: the operator is listed with both claims.
	out.Reset()
	all := exec.Command("go", "run", "../../cmd/can-i-lose-data", "--all-serviceaccounts", "--namespace", "e2e-gc")
	all.Stdout, all.Stderr = &out, &out
	if err := all.Run(); err == nil {
		t.Errorf("--all-serviceaccounts: want exit 1, got 0\n%s", out.String())
	}
	if !regexp.MustCompile(`(?m)^e2e-gc/operator +2 +0 `).MatchString(out.String()) {
		t.Errorf("--all-serviceaccounts does not list e2e-gc/operator with 2 unrecoverable claims\n%s", out.String())
	}
	if t.Failed() {
		return
	}

	// Now do it, as the ServiceAccount.
	as := "--as=system:serviceaccount:e2e-gc:operator"
	kubectl(t, "", as, "delete", "crd", "postgresql.db.example.com", "--wait=false")
	kubectl(t, "", as, "patch", "statefulset", "web", "-n", "e2e-gc", "--type=merge", "-p",
		`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"ghost","uid":"00000000-0000-0000-0000-000000000000"}]}}`)
	waitGone(t, "pvc/pgdata", "statefulset/web", "pvc/data-web-0")
	t.Log("both claims were deleted by the garbage collector, as reported")
}
