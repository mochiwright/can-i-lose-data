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

## Identities the credential can become

A credential is often more powerful than its own bindings: it may be able to
act as other identities. Before checking any claim, the tool finds every
identity reachable from the analysed one, then runs every check below for all
of them. The proof path shows the chain of hops.

| Hop | Needs | Becomes |
|---|---|---|
| New pod | `create` pods or a pod controller in a namespace, or `patch`/`update` an existing one there (not a Job: its template is immutable) | any ServiceAccount in that namespace (a pod may name any of them, and `default` always exists) |
| Existing pod | `create`/`get` on `pods/exec` or `pods/attach`, `patch`/`update` on `pods/ephemeralcontainers`, or `patch`/`update` on the pod (new image) | the pod's ServiceAccount, if the pod has its token |
| Token request | `create serviceaccounts/token` for that account | that ServiceAccount |
| Token Secret | `get`/`list`/`watch` on an existing `kubernetes.io/service-account-token` Secret, or `create` secrets plus `list`/`watch` to read back one made by hand (the token controller still fills them in) | the ServiceAccount it names |
| Impersonation | `impersonate` on `serviceaccounts`, `users` or `groups` | that identity. A group also needs a user, which may be a ServiceAccount; `system:masters` is a superuser |
| `bind` | `create` RoleBindings or ClusterRoleBindings (or `patch`/`update` an existing one) and `bind` on a role | itself, with that role added |
| `escalate` | `escalate` and `update`/`patch` on a role bound to any identity it can become | that role widened to everything (an aggregation rule can be removed first) |

**Which ServiceAccounts.** Hops consider every ServiceAccount that exists and
every one that a binding names. Impersonation works even if the account does
not exist. Pods and token requests need it to exist, or the credential must
be able to create it first. A live cluster's list is complete; with
manifests, an account that a binding names is assumed to exist.

**Which pods have a token.** In a live cluster, a pod has its token if it has
a projected `serviceAccountToken` volume (admission adds one). Manifests are
not admitted yet, so the pod's `automountServiceAccountToken`, then the
ServiceAccount's, decide (default: yes).

**Users and groups to try.** Names in binding subjects and in the
`resourceNames` of impersonate rules, plus `system:masters`.

The search is breadth-first within each round, so chains are short. Bind
and escalate changes apply from the next round. The search stops early once
an identity can do everything (nothing more can be gained), and gives up after
5000 identities or 10 rounds, saying so in the notes. Legacy token
Secrets are read through the metadata API with a server-side type filter, so
the tool never receives a token.

## How data can be destroyed

For each PVC the tool looks for these **vectors**:

| Vector | Needs | Destroys data when |
|---|---|---|
| Delete the claim | `delete` PVC in its namespace | the PV's reclaimPolicy is `Delete` or `Recycle`, or the credential can patch the PV to `Delete` |
| Delete the namespace | `delete` that namespace | same as above |
| Release the PV | `patch`/`update` on the PV | always: setting `reclaimPolicy: Delete` and pointing `claimRef` at another claim UID makes the PV controller treat the claim as gone and delete the disk |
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

**Which snapshots belong to a volume.** A VolumeSnapshotContent belongs to a
volume when its `spec.source.volumeHandle` equals the PV's
`spec.csi.volumeHandle`. That is exact, and it also finds contents whose
VolumeSnapshot was deleted (a `Retain` content outlives it). When a content
does not record the handle, a VolumeSnapshot of the claim by name is used
instead. A snapshot of a different handle is never a backup, even if it names
a claim with the same name (an older, recreated claim).

**When it survives.** A backup must be ready (`status.readyToUse` on the
content, else on its VolumeSnapshot) and the credential must not be able to
destroy the stored snapshot:

- A content bound to a VolumeSnapshot is deleted through that snapshot
  (deleting it, or its namespace), or by deleting the content after marking
  it with the `snapshot.storage.kubernetes.io/volumesnapshot-being-deleted`
  annotation, which needs `patch`/`update`. Deleting a bound content alone
  does not remove the stored snapshot.
- A content with no VolumeSnapshot is deleted by deleting the content.
- A member of a VolumeGroupSnapshot (`status.volumeGroupSnapshotName`)
  cannot be deleted on its own; its stored snapshot goes only when the group
  (or its namespace) is deleted.
- With `deletionPolicy: Delete`, any of those destroys the stored snapshot.
  With `Retain`, the credential must also `patch`/`update` the content to
  switch the policy first.

Limit: the tool cannot see where the CSI driver stores snapshots. If snapshots
live on the same disk as the volume (as in the PocketOS incident), they are
not real backups. The report says so.

## Released volumes

A PV whose claim was deleted but whose `reclaimPolicy` is `Retain` is often
the only copy of the data, and it is what a "RECOVERABLE" verdict relies on.
Released (and Failed) Retain PVs are reported too:

| Vector | Needs | Result |
|---|---|---|
| Change the PV | `patch`/`update` persistentvolumes | destroyed: the controller reclaims a released volume as soon as its policy is `Delete` |
| Delete the PV object | `delete` persistentvolumes | recoverable: the disk stays in the storage system, but only an admin can find it |

Snapshots of the released disk are matched by its volume handle.

Not covered yet: a Retain PV whose `claimRef` an admin cleared (phase
Available, data still on it), and PVs in manifests without `status.phase`.
Pre-provisioned snapshots (`source.snapshotHandle`) cannot be tied to a
volume, so they are not counted as backups; this can only make a verdict
worse, never better.

## Built-in roles

Manifests usually bind Kubernetes' built-in roles (`cluster-admin`, `edit`,
`system:controller:persistent-volume-binder`, ...) without defining them.
With `--from`, the tool adds all 73 built-in ClusterRoles of Kubernetes
v1.37.3 (the bootstrap policy's cluster and controller roles) unless the
input defines a role of the same name, and says so in the notes.
`--no-builtin-roles` turns this off. A binding to a role that is still
missing grants nothing, and the notes list it. A missing `system:*` role is
listed separately: it may be a built-in of another version or distribution,
so results may miss paths.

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

### Identity hops (each with a control case that must stay SAFE)
- Create pods / a CronJob in a namespace → act as a powerful account there; account in another namespace → SAFE
- Implicit `default` ServiceAccount, even when not listed
- Token request for the account; for a different account → SAFE
- Impersonate the account; impersonate a user who can delete; a different user → SAFE
- Impersonate `system:masters` together with a user; groups without any user → SAFE
- Read or list a legacy token Secret; no such Secret → SAFE
- Exec into a pod running as the account; pod with `automountServiceAccountToken: false` → SAFE
- `create rolebindings` + `bind` → reaches; without `bind` → SAFE; in another namespace → SAFE; cluster-wide bind
- `escalate` + `update` on its own role → reaches; `escalate` alone → SAFE
- Two-hop chain; snapshots destroyed by a hopped identity; loops terminate
- Direct full access is shown as is, not as a hypothetical binding
- Impersonated ServiceAccount used as the user for `system:masters`
- User named only in an impersonate rule's `resourceNames`
- `escalate` on a role bound to an identity it can become; on an aggregated role
- ServiceAccount named in a binding but not present (impersonation; live: needs `create serviceaccounts`)
- Ephemeral container or image change on a pod with a token; hand-made token Secret (control: create without read → SAFE)
- Patching a Job → SAFE (immutable template); patching a CronJob → reaches
- ServiceAccount `automountServiceAccountToken: false` in manifests; live pods with and without a projected token volume

### Built-in roles and storage (batch 1)
- Built-in `edit` (through aggregation) can delete claims, create pods, exec and request tokens; `view` cannot delete
- An input-defined role of the same name wins over the built-in one
- `--no-builtin-roles` → bindings to built-ins grant nothing, listed in the notes
- Patch a bound PV alone → UNRECOVERABLE (`release-pv`); with a surviving Retain snapshot → RECOVERABLE
- Deleting a bound content alone keeps the snapshot; delete + patch destroys it
- Snapshot matched by volume handle; same claim name on another handle → not a backup; content without a VolumeSnapshot → a backup; not ready → not a backup; no handle → fallback by claim name
- Patch a PV that is not in the input → still UNRECOVERABLE (checked by name)
- Group snapshot member: member delete blocked → RECOVERABLE; group delete → UNRECOVERABLE
- Binding to a built-in `system:controller:*` role reaches a released PV; unknown `system:*` role gets its own note; JSON `kind: volume`
- Released Retain PV: patch → UNRECOVERABLE, delete object → RECOVERABLE, snapshot of it → RECOVERABLE, no access → SAFE; Bound/Available/Delete-policy PVs not reported; namespace filter uses the old claim's namespace

### Inputs and output
- Multi-document YAML, `List` kinds, JSON, unknown kinds ignored
- Invalid YAML → clear error with file name, exit 2
- Text output is stable (golden file); JSON output is versioned
- `--fail-on` controls the exit code
- Fuzzed manifests never panic
- `go test -race ./...` passes
