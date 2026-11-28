package analyze

import (
	"fmt"
	"strings"
	"testing"
)

func veleroBackup(name, extra string) string {
	return fmt.Sprintf(`
apiVersion: velero.io/v1
kind: Backup
metadata: {name: %s, namespace: velero}
spec: {includedNamespaces: [shop]%s}
status: {phase: Completed}
`, name, extra)
}

func veleroLocation(mode string) string {
	return fmt.Sprintf(`
apiVersion: velero.io/v1
kind: BackupStorageLocation
metadata: {name: default, namespace: velero}
spec: {default: true, accessMode: %s}
`, mode)
}

// veleroGrant gives shop/agent rules in the velero namespace.
func veleroGrant(rules ...string) string { return agentRole("velero", rules...) }

func TestVeleroBackups(t *testing.T) {
	dbr := `{apiGroups: [velero.io], resources: [deletebackuprequests], verbs: [create]}`
	patchBackup := `{apiGroups: [velero.io], resources: [backups], verbs: [patch]}`
	delBackup := `{apiGroups: [velero.io], resources: [backups], verbs: [delete]}`
	patchBSL := `{apiGroups: [velero.io], resources: [backupstoragelocations], verbs: [patch]}`
	readCreds := `{apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [cloud-credentials]}`

	tests := []struct {
		name string
		docs []string
		want Verdict
		why  string
	}{
		{"a completed backup protects the claim",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadWrite"), grant("rb", delPVC)}, Recoverable, "cannot be deleted"},
		{"DeleteBackupRequest destroys it",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadWrite"), grant("rb", delPVC), veleroGrant(dbr)}, Unrecoverable, "create deletebackuprequests"},
		{"expiring the backup destroys it",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadWrite"), grant("rb", delPVC), veleroGrant(patchBackup)}, Unrecoverable, "expiration in the past"},
		{"deleting the Backup object loses nothing",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadWrite"), grant("rb", delPVC), veleroGrant(delBackup)}, Recoverable, ""},
		{"a ReadOnly location protects it",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadOnly"), grant("rb", delPVC), veleroGrant(dbr)}, Recoverable, "ReadOnly"},
		{"ReadOnly, but the location can be changed",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadOnly"), grant("rb", delPVC), veleroGrant(dbr, patchBSL)}, Unrecoverable, "to make it ReadWrite"},
		{"storage credentials allow deleting the bucket",
			[]string{claim("Delete"), veleroBackup("nightly", ""), veleroLocation("ReadOnly"), grant("rb", delPVC), veleroGrant(readCreds)}, Unrecoverable, "storage credentials"},
		{"a backup of another namespace does not count",
			[]string{claim("Delete"), strings.Replace(veleroBackup("nightly", ""), "[shop]", "[web]", 1), grant("rb", delPVC)}, Unrecoverable, ""},
		{"wildcard namespaces count",
			[]string{claim("Delete"), strings.Replace(veleroBackup("nightly", ""), "[shop]", `["*"]`, 1), grant("rb", delPVC)}, Recoverable, ""},
		{"excluded namespace does not count",
			[]string{claim("Delete"), veleroBackup("nightly", ", excludedNamespaces: [shop]"), grant("rb", delPVC)}, Unrecoverable, ""},
		{"a backup without volume data does not count",
			[]string{claim("Delete"), veleroBackup("nightly", ", snapshotVolumes: false"), grant("rb", delPVC)}, Unrecoverable, ""},
		{"file-system backup counts even without snapshots",
			[]string{claim("Delete"), veleroBackup("nightly", ", snapshotVolumes: false, defaultVolumesToFsBackup: true"), grant("rb", delPVC)}, Recoverable, ""},
		{"a failed backup does not count",
			[]string{claim("Delete"), strings.Replace(veleroBackup("nightly", ""), "Completed", "Failed", 1), grant("rb", delPVC)}, Unrecoverable, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.docs...))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
			if tt.why != "" && !strings.Contains(strings.Join(f.Recovery, " "), tt.why) {
				t.Fatalf("recovery %q does not mention %q", f.Recovery, tt.why)
			}
		})
	}
}

func TestAvailableKeptVolume(t *testing.T) {
	available := `
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-kept, annotations: {pv.kubernetes.io/provisioned-by: hostpath.csi.k8s.io}}
spec: {persistentVolumeReclaimPolicy: Retain}
status: {phase: Available}
`
	volume := func(res Result) *Finding {
		for i := range res.Findings {
			if res.Findings[i].Kind == KindVolume {
				return &res.Findings[i]
			}
		}
		return nil
	}
	// Creating a claim and a pod anywhere is enough to bind and wipe it.
	res := run(t, available, agentRole("tools", `{apiGroups: [""], resources: [persistentvolumeclaims, pods], verbs: [create]}`))
	f := volume(res)
	if f == nil || f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "volumeName pv-kept binds this volume") {
		t.Fatalf("got %+v", res.Findings)
	}
	// Patching the PV is enough too.
	if f := volume(run(t, available, grant("crb", patchPV))); f == nil || f.Verdict != Unrecoverable {
		t.Fatalf("patch: got %+v", f)
	}
	// A static volume (no provisioner annotation) may be empty: not reported.
	static := strings.Replace(available, "annotations: {pv.kubernetes.io/provisioned-by: hostpath.csi.k8s.io}", "", 1)
	if f := volume(run(t, static, grant("crb", patchPV))); f != nil {
		t.Fatalf("static: got %+v", f)
	}
}

func TestVeleroSelection(t *testing.T) {
	labeled := strings.Replace(claim("Delete"), "name: data, namespace: shop}", "name: data, namespace: shop, labels: {tier: db}}", 1)
	tests := []struct {
		name  string
		claim string
		extra string
		want  Verdict
	}{
		{"claims excluded by resource", claim("Delete"), ", excludedResources: [persistentvolumeclaims]", Unrecoverable},
		{"volumes excluded by short name", claim("Delete"), ", excludedResources: [pv]", Unrecoverable},
		{"everything excluded", claim("Delete"), `, excludedResources: ["*"]`, Unrecoverable},
		{"only other kinds included", claim("Delete"), ", includedResources: [configmaps]", Unrecoverable},
		{"claims included", claim("Delete"), ", includedResources: [persistentvolumeclaims, persistentvolumes]", Recoverable},
		{"label selector matches", labeled, ", labelSelector: {matchLabels: {tier: db}}", Recoverable},
		{"label selector does not match", labeled, ", labelSelector: {matchLabels: {tier: web}}", Unrecoverable},
		{"one of the or-selectors matches", labeled, ", orLabelSelectors: [{matchLabels: {tier: web}}, {matchLabels: {tier: db}}]", Recoverable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, run(t, tt.claim, veleroBackup("nightly", tt.extra), grant("rb", delPVC)))
			if f.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s\n%+v", f.Verdict, tt.want, f)
			}
		})
	}
	// Namespace patterns use shell-style wildcards.
	glob := strings.Replace(veleroBackup("nightly", ""), "[shop]", `["sh*"]`, 1)
	if f := only(t, run(t, claim("Delete"), glob, grant("rb", delPVC))); f.Verdict != Recoverable {
		t.Fatalf("include glob: got %s", f.Verdict)
	}
	if f := only(t, run(t, claim("Delete"), veleroBackup("nightly", `, excludedNamespaces: ["s*"]`), grant("rb", delPVC))); f.Verdict != Unrecoverable {
		t.Fatalf("exclude glob: got %s", f.Verdict)
	}
	// The Helm chart's credentials Secret is called velero.
	helmCreds := veleroGrant(`{apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [velero]}`)
	if f := only(t, run(t, claim("Delete"), veleroBackup("nightly", ""), grant("rb", delPVC), helmCreds)); f.Verdict != Unrecoverable {
		t.Fatalf("helm credentials: got %s", f.Verdict)
	}
}

func TestPreBoundAvailableVolume(t *testing.T) {
	prebound := `
apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-kept, annotations: {pv.kubernetes.io/provisioned-by: hostpath.csi.k8s.io}}
spec: {persistentVolumeReclaimPolicy: Retain, claimRef: {namespace: shop, name: restore}}
status: {phase: Available}
`
	res := run(t, prebound, agentRole("shop", `{apiGroups: [""], resources: [persistentvolumeclaims, pods], verbs: [create]}`))
	for _, f := range res.Findings {
		if f.Kind == KindVolume {
			if f.Verdict != Unrecoverable || !strings.Contains(f.Vectors[0].Steps[0], "pre-bound to claim shop/restore") {
				t.Fatalf("got %+v", f)
			}
			return
		}
	}
	t.Fatalf("no volume finding: %+v", res.Findings)
}
