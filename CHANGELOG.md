# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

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

[0.1.0]: https://github.com/mokshitha-y/can-i-lose-data/releases/tag/v0.1.0
