# can-i-lose-data

[![ci](https://github.com/mochiwright/can-i-lose-data/actions/workflows/ci.yml/badge.svg)](https://github.com/mochiwright/can-i-lose-data/actions/workflows/ci.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/mochiwright/can-i-lose-data)](go.mod)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/mochiwright/can-i-lose-data)](https://github.com/mochiwright/can-i-lose-data/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mochiwright/can-i-lose-data/badge)](https://scorecard.dev/viewer/?uri=github.com/mochiwright/can-i-lose-data)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17434/badge)](https://www.bestpractices.dev/projects/17434)

**Can this Kubernetes credential destroy data that you cannot get back?**

`can-i-lose-data` takes a ServiceAccount, for example the one an AI agent, a
CI job or an operator uses, and shows every PersistentVolumeClaim it can make
**unrecoverable**, with a proof path that explains exactly how.

RBAC scanners tell you *who can delete what*. That is not the same question.
Deleting a claim whose volume uses `reclaimPolicy: Retain` loses nothing. A
snapshot saves you, unless the same credential can delete the snapshot too.
This tool joins RBAC with the real state of your volumes and snapshots and
answers the question that matters.

![can-i-lose-data finds a coding agent that can destroy a database volume and its snapshot](docs/demo.gif)

## Try it in 60 seconds

No cluster needed: the repository ships an example of a real incident pattern.

```sh
brew install mochiwright/tap/can-i-lose-data
git clone --depth 1 https://github.com/mochiwright/can-i-lose-data && cd can-i-lose-data
can-i-lose-data --from examples/agent-incident --serviceaccount prod/coding-agent
```

## Why

In April 2026 an AI coding agent deleted a company's production volume, and
its backups with it, in about nine seconds. The agent's token was broader than
its task, and the backups could be destroyed by the same credential. The same
pattern exists in many clusters today: agents and bots run with roles like
`edit`, volumes use the default `Delete` reclaim policy, and snapshots live in
the same namespace with `deletionPolicy: Delete`.

## Example

The [`examples/agent-incident`](examples/agent-incident) folder recreates that
pattern. A "coding agent" was given a broad `ops` role in `prod`:

```console
$ can-i-lose-data --from examples/agent-incident --serviceaccount prod/coding-agent
can-i-lose-data: serviceaccount prod/coding-agent

Can also act as 2 other identities:
  - serviceaccount prod/default, via: serviceaccount prod/coding-agent can create pods in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops), and such a pod can run as serviceaccount prod/default
  - serviceaccount prod/readonly-agent, via: serviceaccount prod/coding-agent can create pods in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops), and such a pod can run as serviceaccount prod/readonly-agent

UNRECOVERABLE  prod/orders-db
  * serviceaccount prod/coding-agent can delete persistentvolumeclaims in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops)
    -> PV pvc-7f3a has reclaimPolicy Delete, so the disk is deleted with the claim
  * serviceaccount prod/coding-agent can patch persistentvolumeclaims in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops), and an ownerReference to an object that does not exist makes the garbage collector delete the claim
    -> PV pvc-7f3a has reclaimPolicy Delete, so the disk is deleted with the claim
  * serviceaccount prod/coding-agent can create pods in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops)
    -> a new pod can mount the claim and overwrite its data, whatever the reclaim policy
  no backup: VolumeSnapshot orders-db-nightly: serviceaccount prod/coding-agent can delete volumesnapshots in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops), and its content snapcontent-orders-nightly has deletionPolicy Delete, so the stored snapshot is deleted too

RECOVERABLE    prod/uploads
  * serviceaccount prod/coding-agent can delete persistentvolumeclaims in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops)
    -> PV pvc-91c2 has reclaimPolicy Retain, so the disk is kept when the claim is deleted
  * serviceaccount prod/coding-agent can patch persistentvolumeclaims in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops), and an ownerReference to an object that does not exist makes the garbage collector delete the claim
    -> PV pvc-91c2 has reclaimPolicy Retain, so the disk is kept when the claim is deleted
  * serviceaccount prod/coding-agent can create pods in prod (RoleBinding prod/coding-agent-ops -> ClusterRole ops)
    -> a new pod can mount the claim and overwrite its data, whatever the reclaim policy
  protected: VolumeSnapshot uploads-weekly is ready and its content snapcontent-uploads-weekly has deletionPolicy Retain

Summary: 1 unrecoverable, 1 recoverable, 1 safe (of 3 claims)

Notes:
  - The Kubernetes version is unknown, so "get" on pods/exec and pods/attach is counted as allowing exec, as it does before 1.35. Set --kubernetes-version to be exact.
  - Only the RBAC authorizer is modelled. Admission policies, webhooks or finalizers that block deletes are not.
  - Only built-in pod controllers are checked. Operators or custom resources that create pods from a spec the subject can edit are not.
  - Snapshots are trusted as backups. If your CSI driver stores snapshots on the same disk as the volume, they are not real backups.
```

The same cluster with a read-only agent:

```console
$ can-i-lose-data --from examples/agent-incident --serviceaccount prod/readonly-agent
can-i-lose-data: serviceaccount prod/readonly-agent

Summary: 0 unrecoverable, 0 recoverable, 3 safe (of 3 claims)
```

## Install

| Method | Command |
|---|---|
| Homebrew (macOS, Linux) | `brew install mochiwright/tap/can-i-lose-data` |
| Container image | `docker run --rm -v ~/.kube:/home/nonroot/.kube:ro ghcr.io/mochiwright/can-i-lose-data --serviceaccount prod/coding-agent` |
| Go 1.26+ | `go install github.com/mochiwright/can-i-lose-data/cmd/can-i-lose-data@latest` |
| Binaries | Linux, macOS and Windows on the [releases page](https://github.com/mochiwright/can-i-lose-data/releases) |

**As a kubectl plugin.** Homebrew also installs `kubectl-can_i_lose_data`,
so `kubectl can-i-lose-data --serviceaccount prod/coding-agent` works. With
another install method, copy or link the binary under that name anywhere on
your `PATH`.

**Verify a download.** Every archive and image comes with signed build
provenance, made in GitHub Actions from this repository:

```sh
gh attestation verify can-i-lose-data_v0.4.0_linux_amd64.tar.gz --repo mochiwright/can-i-lose-data
gh attestation verify oci://ghcr.io/mochiwright/can-i-lose-data:v0.4.0 --repo mochiwright/can-i-lose-data
```

Each archive also has an SPDX SBOM next to it on the release page.

## Quick start

```sh
# Check the credential an agent or bot uses, in your current cluster
can-i-lose-data --serviceaccount ai-agents/coding-agent

# Or check manifests before you apply them (no cluster needed)
can-i-lose-data --from ./deploy --serviceaccount ai-agents/coding-agent
```

Exit code `1` means at least one claim can be made unrecoverable, so it can
gate a CI pipeline.

## In CI: GitHub Action

Check the credentials in your manifests on every pull request. The step fails
when a claim can be made unrecoverable, and the report appears in the job
summary.

```yaml
- uses: mochiwright/can-i-lose-data@v0.4.0
  with:
    serviceaccount: ai-agents/coding-agent
    from: deploy/        # manifests; leave out to read the cluster in KUBECONFIG
    fail-on: unrecoverable
```

| Input | Default | Meaning |
|---|---|---|
| `serviceaccount` | (required) | `NAMESPACE/NAME` to analyse |
| `from` | | Manifest files or directories, one per line |
| `namespace` | | Only these namespaces, one per line |
| `fail-on` | `unrecoverable` | `unrecoverable`, `recoverable` or `never` |
| `output` | `text` | `text` or `json` |
| `kubernetes-version` | | e.g. `1.35` |
| `version` | the action's tag | Release to run |
| `args` | | Extra flags |

Outputs: `exit-code` and `report` (path of the report file). GitHub drops
an action's outputs when it fails, so when the step fails on findings, read
the report in the job summary or at
`${{ runner.temp }}/can-i-lose-data-report.txt`. To always continue and
decide yourself, set `fail-on: never`.

The action downloads the release binary and checks it against
`checksums.txt` before running it.

## Usage

```sh
# Against a live cluster (uses $KUBECONFIG or ~/.kube/config)
can-i-lose-data --serviceaccount prod/coding-agent

# A specific kubeconfig and context
can-i-lose-data --serviceaccount prod/coding-agent --kubeconfig ./kubeconfig --context staging

# Offline, from manifests (for CI and code review)
can-i-lose-data --serviceaccount prod/coding-agent --from ./manifests

# JSON for tooling, only some namespaces, and stricter CI
can-i-lose-data --serviceaccount prod/coding-agent --output json --namespace prod --fail-on recoverable
```

| Flag | Meaning |
|---|---|
| `--serviceaccount ns/name` | The credential to analyse (required) |
| `--from path` | Read manifests from a file or directory instead of a cluster (repeatable) |
| `--kubeconfig`, `--context` | Which cluster to read |
| `--namespace ns`, `-n ns` | Only analyse claims in this namespace (repeatable) |
| `--output text\|json`, `-o` | Output format (JSON has a `schemaVersion`) |
| `--fail-on unrecoverable\|recoverable\|never` | When to exit with code 1 (default `unrecoverable`) |
| `--no-builtin-roles` | With `--from`, do not add Kubernetes' built-in roles |
| `--kubernetes-version` | The cluster's version (read from the cluster when live); before 1.35, `get` on `pods/exec` allows exec |

Exit codes: `0` no findings at or above `--fail-on`, `1` findings, `2` usage
or input error.

The tool is **read-only**: it only lists objects and never acts as the
credential it analyses. The identity that runs it needs the permissions in
[`deploy/scanner-rbac.yaml`](deploy/scanner-rbac.yaml).

## What it checks

For every bound PersistentVolumeClaim:

| Way to lose data | Needs | Destroys data when |
|---|---|---|
| Delete the claim | `delete` PVCs in its namespace | reclaimPolicy is `Delete` or `Recycle`, or the credential can patch the PV to `Delete` |
| Delete the namespace | `delete` that namespace (a RoleBinding in it is enough) | same |
| Release the PV | `patch`/`update` the PV | always: the PV controller can be made to delete the disk |
| Delete an owner | `delete` an object in the claim's `ownerReferences` | same |
| Delete or scale down the StatefulSet | `delete`, or `patch`/`update` (incl. `statefulsets/scale`), with `whenDeleted`/`whenScaled: Delete` | same |
| Overwrite via a new pod | `create` pods or a pod controller, or `patch`/`update` an existing Deployment, Job, CronJob, ... | always |
| Forge or delete an owner | `patch` the claim (a made-up owner), or delete any object in its owner chain | same |
| Through the node | a hostPath/privileged pod where Pod Security allows it, a hostPath PV, `nodes/proxy`, or a mutating webhook | always, for claims mounted on a node or node-local |
| Overwrite via an existing pod | `pods/exec`, `pods/attach`, `pods/ephemeralcontainers`, or patching the pod's image, on a pod that mounts it | always |

The credential is not checked alone. The tool first finds every identity it
can **become**: by creating a pod that runs as another ServiceAccount, by
exec into a pod, by requesting or reading a token, by impersonation, or by
`bind`/`escalate` on roles. Every check runs for all of them, and the proof
path shows the chain:

```text
UNRECOVERABLE  shop/orders-db
  * serviceaccount botkube/botkube-sa can impersonate any user (...); it can also impersonate group system:masters (...)
    -> user an impersonated user can delete persistentvolumeclaims in shop (group system:masters -> superuser, RBAC does not apply)
    -> PV pv-orders has reclaimPolicy Delete, so the disk is deleted with the claim
```

Snapshots are matched to a volume by its CSI volume handle, so an old
snapshot of a recreated claim with the same name is never mistaken for a
backup. A snapshot counts only if it is ready and the credential cannot
destroy the stored data (by deleting the VolumeSnapshot, its namespace, or a
marked content, or by first switching a `Retain` content to `Delete`).

Velero backups count as backups of the namespaces they cover, unless the
credential can delete them (DeleteBackupRequest, an expiry patch, or the
storage credentials) and the location is not `ReadOnly`.

Released PVs that `reclaimPolicy: Retain` kept after their claim was deleted
are checked too: they are often the only copy of the data.

With `--from`, Kubernetes' built-in roles (`cluster-admin`, `admin`, `edit`,
`view`) are added when the manifests bind them without defining them, since
every cluster has them. Turn this off with `--no-builtin-roles`.

RBAC is evaluated offline, following the API server's rules: RoleBinding
scope, wildcards, `resourceNames`, subresources, group subjects such as
`system:serviceaccounts:<ns>`, and ClusterRole aggregation. The end-to-end
test compares every answer with a real API server's SubjectAccessReview.

The full rules and the test plan are in [docs/DESIGN.md](docs/DESIGN.md).

## Limits

- Only the RBAC authorizer is modelled. Admission policies or webhooks that
  block deletes are not.
- The tool cannot see where your CSI driver stores snapshots. If they live on
  the same disk as the volume, they are not real backups.
- Only built-in pod controllers are checked. Operators that create pods from
  a spec the credential can edit are not.
- With `--from`, include the workload manifests: patching an existing
  Deployment is only reported when it is in the input.
- Namespaces without a Pod Security level are assumed to allow hostPath
  pods. A cluster-wide admission policy that blocks them is not seen.
- Object storage, KubeVirt disks and per-volume Velero opt-outs are not
  analysed yet.

## Roadmap

- SARIF output, so findings appear in GitHub code scanning
- A generated least-privilege Role for the analysed credential
- Inputs from AI-agent configs (for example kagent Agents and MCP servers)

## How it is tested

| Kind | What it checks | Command |
|---|---|---|
| Unit and golden tests | Every rule in [docs/DESIGN.md](docs/DESIGN.md), each with a control case that must stay SAFE; stable text and JSON output | `make test` |
| Property tests | 1000 random RBAC setups per property: adding a permission never makes a verdict safer; renaming or reordering inputs never changes one; no permissions means SAFE. A guard fails the test if the random cases do not produce every verdict | `make test` |
| Race detector | No data races | `make race` |
| Fuzzing | Random manifests never crash the parser or the analysis | `make fuzz` |
| Mutation testing | Realistic bugs are planted one at a time in a copy of the code; the tests must catch every one | `make mutation` |
| Differential testing | The RBAC evaluator gives the same answers as Kubescape's own RBAC rule tests: all 38 cases agree | `make corpus CORPUS_DIR=...` |
| Coverage | Every statement in the project is run by a test (100%), including live mode against a fake API server; CI fails below 100% | `make cover` |
| End to end | Every RBAC answer is compared with a real API server's SubjectAccessReview, in a throwaway kind cluster | `make e2e` (also in CI) |

## Contributing

Bug reports, new data-loss paths and fixes are welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md). A wrong verdict, especially a false SAFE,
is the most valuable report. Please report security problems privately as
described in [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE)
