# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.7.1] - 2026-12-17

### Fixed

- The GitHub Action failed on Windows runners: their image no longer has
  `unzip`. It now falls back to PowerShell's `Expand-Archive`.
- Manifests rendered with `helm template` often leave out
  `metadata.namespace`, because `helm install -n` sets it. Those objects
  were put in `default`, so a path through them was missed: an account that
  can patch Flux's controllers in `flux-system` was reported safe although
  it can take over a cluster-admin account. `--default-namespace` now sets
  the namespace for such objects, and a note says when objects had none.
  Found by running v0.7.0 against 22 popular Helm charts.

### Added

- `--from -` reads manifests from standard input, so
  `helm template ... | can-i-lose-data --from -` works.
- A real-world test (`hack/real-world.sh`, weekly in CI) installs 22
  popular Helm charts into a kind cluster and checks that the live analysis
  and the analysis of each chart's `helm template` output agree.

## [0.7.0] - 2026-12-12

### Added

- `--all-serviceaccounts` analyses every ServiceAccount, the ones defined
  and the ones named in bindings, and lists those that can damage data,
  worst first, with each one's main root cause. `--verbose` adds each
  account's full report, and JSON gives every account's report. Accounts
  are analysed in parallel: 300 accounts and 200 claims take about half a
  second.
- `--output sarif` writes SARIF 2.1.0 for GitHub code scanning. Each binding
  that lets an account damage data is one alert, on that binding's line:
  critical when data can be made unrecoverable, medium when a backup can
  restore it. Needs `--from`.
- The GitHub Action takes `all-serviceaccounts: true` and `output: sarif`;
  the job summary stays a readable text report.

## [0.6.0] - 2026-12-05

### Added

- Deleting a CustomResourceDefinition is a way to lose data: it deletes
  every object of its kind, so a claim owned by an operator resource (a
  database cluster, for example) is garbage-collected with it
  (`delete-crd`).
- Changing an owner is a way to lose data: an account that may `patch` a
  StatefulSet or operator resource that owns a claim, but not delete it, can
  point its ownerReferences at an object that does not exist, and the
  garbage collector deletes it and the claim (`forge-owner`).
- CustomResourceDefinitions are read (from the cluster or from `--from`
  files), so the resource names of custom resources are exact instead of
  guessed, and cluster-scoped owners are checked cluster-wide.
- Live: owners of custom resources are read too, so owner chains through
  operators are followed past the first custom resource.
- The end-to-end test checks both cascades on a real cluster: the tool
  reports them, then the ServiceAccount carries them out with only those
  permissions, and the claims are gone.

## [0.5.1] - 2026-12-04

### Fixed

- The Krew manifest template was indented so that krew-release-bot could
  not parse it, so new releases were not proposed to the Krew index. CI now
  renders the template the way the bot does and checks the result.

### Changed

- Kubernetes client libraries updated to v0.37.3, the same Kubernetes
  version the built-in roles are taken from.
- The demo recording shows the root-cause report.

## [0.5.0] - 2026-12-03

On a real cluster, hundreds of findings often come from one or two bindings,
and the report did not say so. It now starts from those bindings.

### Added

- **Root causes.** Every proof path starts with something the analysed
  credential is allowed to do itself. The report groups findings by the
  credential's own bindings that their paths start from, with how many
  claims each one leads to and its shortest example path. Bindings the
  credential would create, and roles it would widen, are traced back to the
  existing binding that allows it.
- `--verbose` (`-v`) prints every path for every claim, as the text report
  did before.
- JSON: a `rootCauses` list, and a `rootCause` id on every path of an unsafe
  finding. These are new fields, so `schemaVersion` stays 2.

### Changed

- The default text report is shorter: the root causes, then one line per
  unsafe claim or volume with the root causes it comes from, and the other
  identities as one line of names. Use `--verbose` for the previous detail.

## [0.4.0] - 2026-12-03

The project moved to the `mochiwright` GitHub account. Old links redirect.

### Changed

- The Go module path is now `github.com/mochiwright/can-i-lose-data`.
  Install with
  `go install github.com/mochiwright/can-i-lose-data/cmd/can-i-lose-data@latest`.
- Homebrew: `brew install mochiwright/tap/can-i-lose-data`.
- Container image: `ghcr.io/mochiwright/can-i-lose-data`.
- GitHub Action: `uses: mochiwright/can-i-lose-data@v0.4.0`.

## [0.3.0] - 2026-12-03

Behaves like a native kubectl plugin.

### Added

- `-n` and `-o` as kubectl-style shorthands for `--namespace` and
  `--output`.
- When run as `kubectl can-i-lose-data`, the help text shows that name.
- Kubeconfigs that use the OIDC auth provider now work.

## [0.2.1] - 2026-12-03

Supply-chain and security-process improvements. The analysis and the
binaries' behaviour are unchanged.

### Added

- Each release carries its signed SLSA provenance as
  `can-i-lose-data_<version>.intoto.jsonl`, which can be verified offline
  with `gh attestation verify --bundle`.
- CodeQL code scanning on every change and weekly.

### Changed

- The security policy links the private reporting form and describes the
  response timeline, disclosure process and scope.

## [0.2.0] - 2026-12-03

Easier to install and to run in CI. The analysis is unchanged.

### Added

- GitHub Action (`uses: mokshitha-y/can-i-lose-data@v0.2.0`): runs the
  check in a workflow, verifies the downloaded binary against
  `checksums.txt`, fails on findings and writes the report to the job
  summary. Tested in CI on Linux, macOS and Windows runners.
- Container image `ghcr.io/mokshitha-y/can-i-lose-data` for `linux/amd64`
  and `linux/arm64`, based on distroless `static:nonroot`.
- Homebrew tap: `brew install mokshitha-y/tap/can-i-lose-data`, which also
  installs the `kubectl can-i-lose-data` plugin name.
- Krew manifest template (`.krew.yaml`) and automatic index updates.
- Signed build provenance for every archive and the image
  (`gh attestation verify`), and an SPDX SBOM per archive.
- OpenSSF Scorecard workflow; all workflow actions are pinned by commit.

### Changed

- Releases are built with GoReleaser. Archives now hold the files directly
  instead of a top-level folder, and a `windows/arm64` build is included.

## [0.1.0] - 2026-12-02

First release.

### Added

- Analysis of every PersistentVolumeClaim for a ServiceAccount, with a
  verdict (UNRECOVERABLE, RECOVERABLE, SAFE) and a proof path naming each
  binding, role and storage setting involved.
- Offline RBAC evaluator that follows the API server: binding scope,
  wildcards, `resourceNames`, subresources, group subjects, transitive
  ClusterRole aggregation and `system:masters`.
- Identity hops: pods and controllers running as other ServiceAccounts,
  exec, attach, ephemeral containers and image changes, token requests and
  token Secrets, impersonation, client certificates through CSRs, `bind` and
  `escalate`, `nodes/proxy`, mutating webhooks and admission policies, and
  host access.
- Data-loss paths: deleting claims, namespaces, owners (through owner chains)
  and StatefulSets, scaling StatefulSets down, forging owner references,
  releasing PVs, overwriting data through pods or from the node.
- Recoverability: reclaim policies (Delete, Recycle, Retain and whether they
  can be changed), VolumeSnapshots matched by volume handle (including group
  snapshots), Velero backups, and released or kept volumes.
- Kubernetes' 73 built-in ClusterRoles (v1.37.3) when reading manifests.
- Live cluster or manifest input, text or JSON output (schema version 2),
  and exit codes for CI.
- Tests: unit, golden, property and fuzz tests, mutation testing, a
  differential test against Kubescape's RBAC rule tests, 100% statement
  coverage, and an end-to-end test against a real API server.

[0.1.0]: https://github.com/mochiwright/can-i-lose-data/releases/tag/v0.1.0
