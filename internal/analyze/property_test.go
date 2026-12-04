package analyze

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// Property tests: instead of fixed examples, generate many random RBAC
// setups over a fixed cluster and check rules that must always hold.

// world is a fixed cluster with claims of every kind of interest.
const world = `
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: v1
kind: Namespace
metadata: {name: tools, labels: {pod-security.kubernetes.io/enforce: baseline}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: agent, namespace: shop}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: deployer, namespace: tools}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: db, namespace: shop}
spec: {volumeName: pv-db}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-db}
spec: {persistentVolumeReclaimPolicy: Delete, csi: {driver: d, volumeHandle: h-db}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: files, namespace: shop}
spec: {volumeName: pv-files}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-files}
spec: {persistentVolumeReclaimPolicy: Retain, csi: {driver: d, volumeHandle: h-files}}
---
apiVersion: v1
kind: Pod
metadata: {name: db-0, namespace: shop}
spec: {nodeName: n1, serviceAccountName: agent, volumes: [{name: d, persistentVolumeClaim: {claimName: db}}], containers: [{name: c, image: x}]}
---
apiVersion: v1
kind: Pod
metadata: {name: runner, namespace: tools}
spec: {nodeName: n2, serviceAccountName: deployer, containers: [{name: c, image: x}]}
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: files-snap, namespace: shop}
spec: {source: {persistentVolumeClaimName: files}}
status: {boundVolumeSnapshotContentName: c-files, readyToUse: true}
---
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotContent
metadata: {name: c-files}
spec: {deletionPolicy: Retain, source: {volumeHandle: h-files}, volumeSnapshotRef: {namespace: shop, name: files-snap}}
status: {readyToUse: true}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: web, namespace: shop}
spec:
  persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete, whenScaled: Delete}
  volumeClaimTemplates: [{metadata: {name: data}}]
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data-web-0, namespace: shop}
spec: {volumeName: pv-web}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-web}
spec: {persistentVolumeReclaimPolicy: Delete}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-old}
spec: {persistentVolumeReclaimPolicy: Retain, claimRef: {namespace: shop, name: gone}}
status: {phase: Released}
---
apiVersion: velero.io/v1
kind: Backup
metadata: {name: nightly, namespace: velero}
spec: {includedNamespaces: [shop]}
status: {phase: Completed}
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata: {name: injector}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: postgresql.db.example.com}
spec: {group: db.example.com, scope: Namespaced, names: {kind: Postgres, plural: postgresql}}
---
apiVersion: db.example.com/v1
kind: Postgres
metadata: {name: main, namespace: shop}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: pgdata, namespace: shop, ownerReferences: [{apiVersion: db.example.com/v1, kind: Postgres, name: main, uid: u}]}
spec: {volumeName: pv-pg}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-pg}
spec: {persistentVolumeReclaimPolicy: Delete}
`

// Vocabulary for random rules: real group/resource pairs, so rules mean
// something.
var (
	propResources = []struct{ group, resource string }{
		{`""`, "persistentvolumeclaims"}, {`""`, "persistentvolumes"}, {`""`, "pods"}, {`""`, "pods/exec"},
		{`""`, "pods/ephemeralcontainers"}, {`""`, "namespaces"}, {`""`, "serviceaccounts"},
		{`""`, "serviceaccounts/token"}, {`""`, "secrets"}, {`""`, "nodes/proxy"},
		{"apps", "deployments"}, {"batch", "cronjobs"},
		{"snapshot.storage.k8s.io", "volumesnapshots"}, {"snapshot.storage.k8s.io", "volumesnapshotcontents"},
		{"rbac.authorization.k8s.io", "rolebindings"}, {"rbac.authorization.k8s.io", "clusterroles"},
		{"apps", "statefulsets"}, {"apps", "statefulsets/scale"},
		{"certificates.k8s.io", "certificatesigningrequests"}, {"certificates.k8s.io", "certificatesigningrequests/approval"},
		{"certificates.k8s.io", "signers"}, {"admissionregistration.k8s.io", "mutatingwebhookconfigurations"},
		{"velero.io", "deletebackuprequests"}, {"velero.io", "backups"},
		{"apiextensions.k8s.io", "customresourcedefinitions"}, {"db.example.com", "postgresql"},
		{`"*"`, `"*"`},
	}
	propVerbs = []string{"get", "list", "create", "update", "patch", "delete", "deletecollection", "impersonate", "bind", "escalate", "approve", `"*"`}
	// propNames are object names in the world, for rules with resourceNames.
	propNames = []string{"db", "files", "pv-db", "db-0", "deployer", "nightly", "kubernetes.io/kube-apiserver-client", "postgresql.db.example.com", "main", "web", "nope"}
	propNS    = []string{"shop", "tools", "velero"}
	propSubj  = []string{"{kind: ServiceAccount, name: agent, namespace: shop}", "{kind: ServiceAccount, name: agent, namespace: shop}",
		"{kind: ServiceAccount, name: deployer, namespace: tools}", `{kind: Group, name: "system:serviceaccounts:tools"}`}
)

type propBinding struct {
	cluster bool
	ns      string
	subject string
	rules   []string
}

func randomRule(r *rand.Rand) string {
	res := propResources[r.Intn(len(propResources))]
	verbs := []string{propVerbs[r.Intn(len(propVerbs))]}
	if r.Intn(2) == 0 {
		verbs = append(verbs, propVerbs[r.Intn(len(propVerbs))])
	}
	names := ""
	if r.Intn(4) == 0 {
		names = fmt.Sprintf(", resourceNames: [%q]", propNames[r.Intn(len(propNames))])
	}
	return fmt.Sprintf("{apiGroups: [%s], resources: [%s], verbs: [%s]%s}", res.group, res.resource, strings.Join(verbs, ", "), names)
}

func randomBindings(r *rand.Rand) []propBinding {
	n := 1 + r.Intn(4)
	out := make([]propBinding, n)
	for i := range out {
		out[i] = propBinding{
			cluster: r.Intn(3) == 0,
			ns:      propNS[r.Intn(len(propNS))],
			subject: propSubj[r.Intn(len(propSubj))],
		}
		for j := 0; j < 1+r.Intn(4); j++ {
			out[i].rules = append(out[i].rules, randomRule(r))
		}
	}
	return out
}

// render writes bindings as manifests. prefix renames every role and
// binding, which must not change any verdict.
func render(bs []propBinding, prefix string) []string {
	var docs []string
	for i, b := range bs {
		name := fmt.Sprintf("%sr%d", prefix, i)
		if b.cluster {
			docs = append(docs, fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: %[1]s}
rules: [%[2]s]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: %[1]s}
subjects: [%[3]s]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %[1]s}
`, name, strings.Join(b.rules, ", "), b.subject))
			continue
		}
		docs = append(docs, fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: %[1]s, namespace: %[4]s}
rules: [%[2]s]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: %[1]s, namespace: %[4]s}
subjects: [%[3]s]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: %[1]s}
`, name, strings.Join(b.rules, ", "), b.subject, b.ns))
	}
	return docs
}

// verdicts maps each finding to its verdict, for comparing runs.
func verdicts(t *testing.T, docs []string) map[string]Verdict {
	t.Helper()
	res, err := Run(mustInventory(t, docs...), rbac.ForServiceAccount("shop", "agent"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Verdict{}
	for _, f := range res.Findings {
		out[f.Kind+"/"+f.Namespace+"/"+f.Name] = f.Verdict
	}
	return out
}

const propCases = 1000

func TestPropertyMonotonic(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	seen := map[Verdict]int{}
	defer func() {
		// Guard against a vacuous test: the random cases must produce every
		// verdict often enough to mean something.
		for _, v := range []Verdict{Safe, Recoverable, Unrecoverable} {
			if seen[v] < 20 {
				t.Errorf("only %d %s results in %d cases; the generator is too weak: %v", seen[v], v, propCases, seen)
			}
		}
		t.Logf("verdicts seen: %v", seen)
	}()
	for i := 0; i < propCases; i++ {
		bs := randomBindings(r)
		before := verdicts(t, append([]string{world}, render(bs, "")...))
		for _, v := range before {
			seen[v]++
		}
		// Add one more rule somewhere: no verdict may get better.
		more := slices.Clone(bs)
		k := r.Intn(len(more))
		more[k].rules = append(slices.Clone(more[k].rules), randomRule(r))
		after := verdicts(t, append([]string{world}, render(more, "")...))
		for key, v := range before {
			if after[key] < v {
				t.Fatalf("case %d: adding %s made %s go from %s to %s\nbindings: %+v", i, more[k].rules[len(more[k].rules)-1], key, v, after[key], bs)
			}
		}
	}
}

func TestPropertyNamesAndOrderDoNotMatter(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for i := 0; i < propCases; i++ {
		bs := randomBindings(r)
		base := verdicts(t, append([]string{world}, render(bs, "")...))

		renamed := verdicts(t, append([]string{world}, render(bs, "renamed-")...))
		if fmt.Sprint(base) != fmt.Sprint(renamed) {
			t.Fatalf("case %d: renaming roles changed verdicts\n%v\n%v", i, base, renamed)
		}

		docs := append([]string{world}, render(bs, "")...)
		r.Shuffle(len(docs), func(a, b int) { docs[a], docs[b] = docs[b], docs[a] })
		shuffled := verdicts(t, docs)
		if fmt.Sprint(base) != fmt.Sprint(shuffled) {
			t.Fatalf("case %d: input order changed verdicts\n%v\n%v", i, base, shuffled)
		}
	}
}

func TestPropertyNoPermissionsIsSafe(t *testing.T) {
	for key, v := range verdicts(t, []string{world}) {
		if v != Safe {
			t.Fatalf("%s is %s with no permissions at all", key, v)
		}
	}
}

func TestPropertyOutputIsDeterministic(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for i := 0; i < 50; i++ {
		docs := append([]string{world}, render(randomBindings(r), "")...)
		first, err := Run(mustInventory(t, docs...), agent, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 3; j++ {
			again, err := Run(mustInventory(t, docs...), agent, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%+v", first) != fmt.Sprintf("%+v", again) {
				t.Fatalf("case %d: two runs on the same input differ", i)
			}
		}
	}
}

// Property: the generator reaches the owner cascades, so the properties
// above cover them.
func TestPropertyCascadesAreReached(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	seen := map[string]int{}
	for i := 0; i < propCases; i++ {
		docs := append([]string{world}, render(randomBindings(r), "")...)
		res, err := Run(mustInventory(t, docs...), agent, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			for _, v := range f.Vectors {
				switch {
				case v.Kind == "delete-crd":
					seen["delete-crd"]++
				case v.Kind == "forge-owner" && strings.Contains(strings.Join(v.Steps, "\n"), "replacing its ownerReferences"):
					seen["forge an owner"]++
				}
			}
		}
	}
	for _, k := range []string{"delete-crd", "forge an owner"} {
		if seen[k] < 20 {
			t.Errorf("only %d %s paths in %d cases; the generator is too weak: %v", seen[k], k, propCases, seen)
		}
	}
	t.Logf("cascades seen: %v", seen)
}
