# can-i-lose-data: design

## The question

> If this credential is misused, by a confused AI agent, a buggy CI job or an
> attacker, can it destroy data in a way that cannot be recovered?

RBAC scanners answer "who can delete what". That is not the same question.
Deleting a PersistentVolumeClaim whose volume uses `reclaimPolicy: Retain`
loses nothing: the disk stays and an admin can bind it again. Deleting a claim
with `reclaimPolicy: Delete` destroys the disk. A snapshot saves you, unless
the same credential can delete the snapshot too.

`can-i-lose-data` joins RBAC with the real state of storage objects and prints
a **proof path** for every volume that the credential can make unrecoverable:

```
UNRECOVERABLE  shop/orders-db
  serviceaccount shop/agent can delete persistentvolumeclaims in shop  (RoleBinding shop/agent-edit -> ClusterRole edit)
  -> PV pvc-1234 has reclaimPolicy Delete, so the disk is deleted with the claim
  -> no snapshot of shop/orders-db survives this credential
```

## Scope (v0.1)

In scope: PersistentVolumeClaims and the data on them. Out of scope for now:
Velero backups, object storage, KubeVirt DataVolumes, databases outside the
cluster. They are on the roadmap.

The tool is **read-only**. It only lists objects. It never creates, changes or
deletes anything, and it never calls the API as the credential it analyses.

## Inputs

- A live cluster (`--kubeconfig`, `--context`), read with list calls.
- Or manifest files (`--from`), so it runs in CI and in tests without a cluster.

The subject is a ServiceAccount (`--serviceaccount ns/name`). It is matched
against RBAC the way the API server does it: by ServiceAccount subject, by the
user name `system:serviceaccount:<ns>:<name>`, and by the groups
`system:serviceaccounts`, `system:serviceaccounts:<ns>` and
`system:authenticated`.

## RBAC evaluation

The tool evaluates RBAC itself instead of asking the API server, because it
must also work offline and it must explain *which* binding grants a permission.

Rules it follows (all covered by tests):

- A RoleBinding grants its role's rules only in the binding's namespace, even
  when the role is a ClusterRole.
- A ClusterRoleBinding grants rules in every namespace and on cluster-scoped
  resources.
- `*` matches any verb, API group and resource. `deletecollection` counts as a
  way to delete.
- `resourceNames` limits a rule to named objects. A rule limited to other names
  does not grant access to this object.
- A request on a Namespace object carries that namespace, so a RoleBinding in
  namespace `shop` that allows `delete namespaces` can delete `shop` itself.
- A ClusterRole with an `aggregationRule` gets the rules of every other
  ClusterRole whose labels match, and this is transitive (`admin` -> `edit`
  -> `view`). Its own `rules` are replaced, as the aggregation controller
  does. Live clusters already store the result; manifests may not, so the
  tool resolves it the same way. Cycles terminate.
- `deletecollection` and `list` requests carry no object name, so rules
  limited by `resourceNames` never allow them.
- Bindings whose role does not exist grant nothing.

Limits: only the RBAC authorizer is modelled. Webhook authorizers, admission
policies that block deletes, and finalizers added by other controllers are not.
The report states this.

## How data can be destroyed

For each PVC the tool looks for these **vectors**:

| Vector | Needs | Destroys data when |
|---|---|---|
| Delete the claim | `delete` PVC in its namespace | the PV's reclaimPolicy is `Delete` or `Recycle`, or the credential can patch the PV to `Delete` |
| Delete the namespace | `delete` that namespace | same as above |
| Delete an owner | `delete` on an object in the claim's `ownerReferences` (the garbage collector then deletes the claim) | same as above |
| Delete the StatefulSet | `delete` statefulsets, and the StatefulSet has `persistentVolumeClaimRetentionPolicy.whenDeleted: Delete` | same as above |
| Scale the StatefulSet down | `patch`/`update` on `statefulsets` or `statefulsets/scale`, and `whenScaled: Delete` | same as above |
| Wipe in place: new pod | `create` pods, or `create` a pod controller (Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, CronJob, ReplicationController) in the namespace, or `patch`/`update` an existing one (checked by name) | always: a pod in the namespace can mount the claim and overwrite it, whatever the reclaim policy |
| Wipe in place: existing pod | `create` or `get` on `pods/exec` or `pods/attach`, `patch`/`update` on `pods/ephemeralcontainers`, or `patch`/`update` on the pod itself (its image can be replaced), for a pod that mounts the claim | always |

`get` on `pods/exec` and `pods/attach` counts because clusters without the
`AuthorizePodWebsocketUpgradeCreatePermission` gate authorize websocket exec
as `get`.

`Recycle` (deprecated, still accepted for NFS and hostPath) runs `rm -rf` on
the volume when the claim is released, so it destroys data like `Delete`.

When reading manifests (`--from`), include the workloads too: patching an
existing Deployment is only reported when that Deployment is in the input.

"Can patch the PV" means `patch` or `update` on persistentvolumes. It turns a
`Retain` policy into `Delete`, so Retain alone is not protection.

Deleting a bound PV object directly is not a vector on its own: the
`kubernetes.io/pv-protection` finalizer keeps it until the claim is gone, and
then the claim vectors above apply. A claim that is mounted is protected by
`kubernetes.io/pvc-protection` only until its pods stop, so that delays loss
but does not prevent it. A `ReadWriteOncePod` claim that is in use cannot be
mounted by a second pod until the first stops; this also only delays loss.

## When is a snapshot a real backup?

A VolumeSnapshot of the claim counts as **surviving** only if it is ready to use
and the credential cannot destroy its stored data:

- If its VolumeSnapshotContent has `deletionPolicy: Delete`, the stored snapshot
  is destroyed when the credential can delete the VolumeSnapshot, delete the
  namespace, or delete the VolumeSnapshotContent.
- If the policy is `Retain`, the stored snapshot survives those deletes, unless
  the credential can also `patch`/`update` VolumeSnapshotContents to flip the
  policy and then delete.
- A snapshot that is not bound to a content or not ready does not count.

Limit: the tool cannot see where the CSI driver stores snapshots. If snapshots
live on the same disk as the volume (as in the PocketOS incident), they are not
real backups. The report says so.

## Verdicts

| Verdict | Meaning |
|---|---|
| `UNRECOVERABLE` | At least one vector destroys the data and no snapshot survives |
| `RECOVERABLE` | A vector exists, but a surviving snapshot or a retained disk lets an admin restore it |
| `SAFE` | The credential has no vector against this claim |

Exit codes: `0` nothing at or above `--fail-on` (default `unrecoverable`), `1`
findings at or above it, `2` usage or input errors.

## Test scenarios

### RBAC
- Role + RoleBinding grants only in its namespace
- ClusterRole + RoleBinding grants only in the binding's namespace
- ClusterRole + ClusterRoleBinding grants everywhere and on cluster-scoped kinds
- Wildcard verbs, groups, resources; `deletecollection` counts as delete
- `resourceNames` match and mismatch
- Subject by ServiceAccount, by User name, by each built-in group
- ServiceAccount subject with a different namespace does not match
- RoleBinding granting `delete namespaces` covers only its own namespace
- Aggregated ClusterRole picks up matching roles, ignores others
- Binding to a missing role grants nothing

### Storage
- Delete policy + delete PVC + no snapshot → UNRECOVERABLE
- Retain policy + delete PVC + no PV patch → RECOVERABLE (disk kept)
- Retain policy + delete PVC + PV patch → UNRECOVERABLE
- Snapshot with content Retain, credential can delete snapshots → RECOVERABLE
- Snapshot with content Delete, credential can delete snapshots → UNRECOVERABLE
- Snapshot not ready / unbound → ignored
- Snapshot of a different claim → ignored
- Namespace delete destroys Delete-policy snapshots in that namespace
- StatefulSet whenDeleted Delete vs Retain; whenScaled Delete with scale access
- Recycle reclaim policy destroys data
- Claim owned by a custom resource that the credential can delete
- Patch a Deployment limited by resourceNames: matching and other names
- Patch the image of a pod that mounts the claim; websocket exec (`get`); attach
- Nested and cyclic ClusterRole aggregation; deletecollection with resourceNames
- Create pods → wipe vector, even with Retain
- Patch a Deployment / create a CronJob in the namespace → wipe vector
- Exec into a pod that mounts the claim → wipe vector; pod not mounting it → none
- Ephemeral containers on a pod that mounts the claim → wipe vector
- Unbound PVC (no PV yet) → reported, no crash
- No permissions at all → every claim SAFE

### Inputs and output
- Multi-document YAML, `List` kinds, JSON, unknown kinds ignored
- Invalid YAML → clear error with file name, exit 2
- Text output is stable (golden file); JSON output is versioned
- `--fail-on` controls the exit code
- Fuzzed manifests never panic
- `go test -race ./...` passes
