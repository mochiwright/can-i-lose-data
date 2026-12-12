"""Mutation test: plant realistic bugs one at a time in a copy of the repo
and check that the test suite catches each one. A planted bug that survives
points at a missing test. Run: python3 hack/mutants.py  (or make mutation)
"""
import os
import shutil
import subprocess
import sys
import tempfile

repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
root = os.path.join(tempfile.mkdtemp(prefix="cild-mut-"), "src")
shutil.copytree(repo, root, ignore=shutil.ignore_patterns(".git", "bin", ".e2e"))
# (file, original, mutant, description)
mutants = [
 ("internal/rbac/rbac.go", 'return req.Name != "" && slices.Contains(r.ResourceNames, req.Name)', 'return true', "resourceNames ignored"),
 ("internal/rbac/rbac.go", 'if s.Name == subj.ServiceAccount.Name && ns == subj.ServiceAccount.Namespace {', 'if s.Name == subj.ServiceAccount.Name {', "ServiceAccount namespace ignored"),
 ("internal/analyze/analyze.go", 'return reclaim{true, []string{fmt.Sprintf("PV %s has reclaimPolicy Delete, so the disk is deleted with the claim", pv.Name)}}', 'return reclaim{false, []string{"x"}}', "Delete policy treated as kept"),
 ("internal/analyze/analyze.go", 'if !strings.EqualFold(c.DeletionPolicy, "Retain") {', 'if strings.EqualFold(c.DeletionPolicy, "Retain") {', "snapshot policy inverted"),
 ("internal/analyze/analyze.go", 'if b.Phase != "Completed" || ns == "" {', 'if ns == "" {', "failed Velero backups count"),
 ("internal/analyze/analyze.go", 'if nsMatch(b.ExcludedNamespaces, ns) {', 'if false {', "Velero exclusions ignored"),
 ("internal/analyze/analyze.go", 'return pv.Annotations[provisionedByAnnotation] != ""', 'return true', "static Available PVs reported"),
 ("internal/analyze/identity.go", '	if c.inv.Live {\n		return false\n	}', '	if c.inv.Live {\n		return true\n	}', "live pods always have tokens"),
 ("internal/analyze/identity.go", 'return w.Group != "batch" || w.Resource != "jobs"', 'return true', "Job templates mutable"),
 ("internal/analyze/identity.go", 'if g != rbac.SuperuserGroup {', 'if true {', "CSR can mint system:masters"),
 ("internal/analyze/node.go", 'if level == "baseline" || level == "restricted" {', 'if level == "restricted" {', "baseline allows hostPath"),
 ("internal/analyze/analyze.go", 'if hasResource(b.ExcludedResources, claimResourceNames...) {', 'if false {', "Velero excluded resources ignored"),
 ("internal/analyze/analyze.go", 'if err == nil && s.Matches(labels.Set(claimLabels)) {', 'if err == nil {', "Velero label selector ignored"),
 ("internal/analyze/node.go", '	if p != nil && b != nil {', '	if p != nil {', "admission policy without binding counts"),
 ("internal/analyze/rootcause.go", 'after := strings.HasPrefix(rest, ")") || strings.HasPrefix(rest, ";") || strings.HasPrefix(rest, " <")', 'after := true', "root cause matches a longer binding name"),
 ("internal/analyze/rootcause.go", '			if !counted[key] {', '			if true {', "root cause counts paths, not findings"),
 ("internal/analyze/rootcause.go", '			return a.Unrecoverable > b.Unrecoverable', '			return a.Unrecoverable < b.Unrecoverable', "root causes sorted least first"),
 ("internal/analyze/analyze.go", 'rootCauses(res.Findings, c.rootBindings)', 'rootCauses(res.Findings, c.ev.Bindings(subj))', "root bindings read after widening"),
 ("internal/analyze/node.go", '		pod := c.podCreation(id, ns)\n		if pod == "" {', '		pod := ""\n		if _, g := c.allowed(id, rbac.Request{Resource: "pods", Namespace: ns}, "create"); g != nil {\n			pod = "can create pods"\n		}\n		if pod == "" {', "host access ignores controllers"),
 ("cmd/can-i-lose-data/main.go", 'return ma > major', 'return ma >= major', "version compare off by one"),
 ("internal/analyze/analyze.go", '		if !c.Namespaced {\n			ns = ""\n		}', '', "cluster-scoped owner checked in the claim namespace"),
 ("internal/analyze/analyze.go", '		return c.Plural, ns, false', '		return strings.ToLower(c.Kind) + "s", ns, false', "CRD plural ignored"),
 ("internal/analyze/analyze.go", '		if _, builtin := builtinGroups[o.group]; !builtin {', '		if true {', "built-in owners get a CRD path"),
 ("internal/analyze/analyze.go", 'Resource: "customresourcedefinitions", Name: crd}', 'Resource: "customresourcedefinitions"}', "CRD permission not checked by name"),
 ("internal/analyze/analyze.go", '		if id, verb, g, ok := a.can(req, modifyVerbs...); ok {\n			deletions = append(deletions, deletion{"forge-owner"', '		if id, verb, g, ok := a.can(req, "delete"); ok {\n			deletions = append(deletions, deletion{"forge-owner"', "owner forging needs delete"),
 ("internal/inventory/files.go", '		inv.RecordOwners(gvk.Group, gvk.Kind, "", u.GetName(), u.GetOwnerReferences())\n', '', "cluster-scoped custom resource owners lost"),
 ("internal/inventory/live.go", '		out = append(out, inv.owners[k]...)', '		_ = k', "owners of custom resources not followed"),
 ("internal/inventory/inventory.go", 'Namespaced: scope != "Cluster"', 'Namespaced: true', "CRD scope ignored"),
 ("internal/analyze/all.go", '				ns = defaultNS', '', "RoleBinding subject namespace not defaulted"),
 ("internal/analyze/all.go", '			if s.Kind != rbacv1.ServiceAccountKind {', '			if s.Kind == "User" {', "group subjects listed as accounts"),
 ("internal/analyze/all.go", '		return b.Count(Recoverable) - a.Count(Recoverable)', '		return 0', "accounts not ranked by recoverable claims"),
 ("internal/analyze/all.go", '		if err != nil {\n			return nil, err\n		}\n	}\n	// The input', '		_ = err\n	}\n	// The input', "analysis errors dropped"),
 ("internal/report/all.go", '		if shared(n) {', '		if true {', "account notes repeated at the top"),
 ("internal/report/all.go", '		r.Notes = nil // printed once above', '', "notes repeated per account"),
 ("internal/inventory/sources.go", 'if t := strings.TrimSpace(line); cur.line == 0 && t != "" && !strings.HasPrefix(t, "#") {', 'if t := strings.TrimSpace(line); cur.line == 0 && t != "" {', "location on a comment line"),
 ("internal/inventory/sources.go", '			ns = corev1.NamespaceDefault', '', "binding without namespace not located"),
 ("internal/inventory/sources.go", '	if _, seen := inv.sources[key]; !seen {', '	if true {', "last duplicate binding located"),
 ("internal/report/sarif.go", '			if rc.Unrecoverable > 0 {', '			if rc.Recoverable == 0 {', "SARIF rule by recoverable count"),
 ("internal/report/sarif.go", '	if rel, err := filepath.Rel(base, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {', '	if rel, err := filepath.Rel(base, path); err == nil {', "SARIF paths outside the repo made relative"),
 ("internal/report/sarif.go", 'fingerprint(rule, account, grantNames(rc.Grants))', 'fingerprint(rule, account)', "SARIF fingerprints collide"),
 ("internal/report/sarif.go", '			if f.Verdict == analyze.Safe || rootList(f) != "" {', '			if f.Verdict == analyze.Safe {', "SARIF reports rooted findings twice"),
 ("cmd/can-i-lose-data/main.go", '	if *output == "sarif" && len(from) == 0 {', '	if false {', "SARIF allowed without files"),
 ("internal/inventory/files.go", '			u.SetNamespace(inv.DefaultNamespace)', '			u.SetNamespace("default")', "--default-namespace ignored"),
 ("internal/inventory/files.go", '			inv.Unnamespaced++', '', "objects without a namespace not counted"),
 ("internal/inventory/sources.go", '			ns = inv.DefaultNamespace', '			ns = "default"', "binding location ignores --default-namespace"),
 ("internal/inventory/files.go", '			if stdinSeen {', '			if false {', "standard input read twice"),

]
# MUTANTS=word runs only the mutants whose description contains it.
only = os.environ.get("MUTANTS", "")
mutants = [m for m in mutants if only in m[3]]
killed = 0
for f, orig, mut, desc in mutants:
    path = os.path.join(root, f)
    src = open(path).read()
    if orig not in src:
        print(f"SKIP (pattern not found): {desc}"); continue
    open(path, "w").write(src.replace(orig, mut, 1))
    r = subprocess.run(["go", "test", "-count=1", "-timeout=300s", "./..."], cwd=root, capture_output=True, text=True)
    open(path, "w").write(src)
    status = "KILLED " if r.returncode != 0 else "SURVIVED"
    killed += r.returncode != 0
    print(f"{status}  {desc}")
print(f"\n{killed}/{len(mutants)} planted bugs caught")
shutil.rmtree(os.path.dirname(root))
sys.exit(0 if killed == len(mutants) else 1)
