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
- Or manifest files (`--from`, `-` for standard input), so it runs in CI and in tests without a cluster.
  A namespaced object without a namespace is put in `--default-namespace`
  (`default` unless set), as `kubectl apply -n` or `helm install -n` would.
  Rendered Helm charts often leave the namespace out; when any object had
  none and the flag is not set, a note says so, since paths through those
  objects (a Deployment whose pods run as a powerful account, say) are only
  found in the right namespace.

The subject is a ServiceAccount (`--serviceaccount ns/name`). It is matched
against RBAC the way the API server does it: by ServiceAccount subject, by the
user name `system:serviceaccount:<ns>:<name>`, and by the groups
`system:serviceaccounts`, `system:serviceaccounts:<ns>` and
`system:authenticated`.

With `--all-serviceaccounts`, every ServiceAccount is a subject in turn: the
ones in the input, and the ones named as subjects of a RoleBinding (without
a namespace: the binding's) or ClusterRoleBinding. Each is analysed exactly
as with `--serviceaccount`, in parallel; the report ranks them by
unrecoverable, then recoverable findings. An account that exists only in a
group binding (`system:serviceaccounts:<ns>`) and nowhere else is not
known, so it is not listed; with `--from`, include the ServiceAccount
manifests.

## SARIF

`--output sarif` turns each root cause of each account into one result,
placed on the first of its bindings that was read from a file (file and the
line its YAML document starts on), with any other bindings it needs as
related locations. A fix changes a binding, so that is where the alert
belongs. The rule is `unrecoverable-data-loss` (security severity 9.1,
critical) when the root cause leads to an unrecoverable finding, otherwise
`recoverable-data-loss` (5.0, medium). The fingerprint hashes the rule, the
account and the bindings, not the line, so editing other parts of the file
keeps the same alert. An unsafe finding whose paths start from none of the account's
bindings becomes a result without a location. Live clusters have no files,
so SARIF needs `--from`.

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
| Existing pod | `create` (and before Kubernetes 1.35, `get`) on `pods/exec` or `pods/attach`, `patch`/`update` on `pods/ephemeralcontainers`, or `patch`/`update` on the pod (new image) | the pod's ServiceAccount, if the pod has its token |
| Token request | `create serviceaccounts/token` for that account | that ServiceAccount |
| Token Secret | `get`/`list`/`watch` on an existing `kubernetes.io/service-account-token` Secret, or `create` secrets plus `list`/`watch` to read back one made by hand (the token controller still fills them in) | the ServiceAccount it names |
| Impersonation | `impersonate` on `serviceaccounts`, `users` or `groups` | that identity. A group also needs a user, which may be a ServiceAccount; `system:masters` is a superuser |
| Client certificate | `create` and approve (`update` `certificatesigningrequests/approval`) CSRs, and `approve` on signer `kubernetes.io/kube-apiserver-client` | any user, ServiceAccount user name or group, except `system:masters` (blocked by CertificateSubjectRestriction); one certificate can combine a user with every group |
| Node, kubelet or webhook | host access (as above: a pod's token is a file on its node), `nodes/proxy` on a pod's node, or a mutating webhook or policy | the ServiceAccount of a pod with a token |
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
| Delete an owner | `delete` on any object in the claim's owner chain (operator resource -> StatefulSet -> claim); the garbage collector cascades | same as above |
| Forge an owner | `patch`/`update` on the claim: an ownerReference to an object that does not exist makes the garbage collector delete it | same as above |
| Delete the owner's CRD | `delete customresourcedefinitions` on `<plural>.<group>` of a custom resource in the owner chain; deleting a CRD deletes every object of that kind | same as above |
| Forge an owner's owner | `patch`/`update` on an object in the owner chain: replacing its ownerReferences with one to an object that does not exist makes the garbage collector delete it, and the cascade reaches the claim | same as above |
| Delete the StatefulSet | `delete` statefulsets, and the StatefulSet has `persistentVolumeClaimRetentionPolicy.whenDeleted: Delete` | same as above |
| Scale the StatefulSet down | `patch`/`update` on `statefulsets` or `statefulsets/scale`, and `whenScaled: Delete` | same as above |
| Wipe in place: new pod | `create` pods, or `create` a pod controller (Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, CronJob, ReplicationController) in the namespace, or `patch`/`update` an existing one (checked by name) | always: a pod in the namespace can mount the claim and overwrite it, whatever the reclaim policy |
| Node: host filesystem | `create` pods or a pod controller (or change an existing one) in a namespace whose Pod Security level allows hostPath (none, or `privileged`; or the credential can relabel the namespace), or `create` a hostPath PersistentVolume, which Pod Security does not check | the claim is mounted by a running pod on a node, or is a node-local volume: a pod on that node can overwrite it from the host, in any namespace |
| Node: kubelet API | `get`/`create` on `nodes/proxy` for the node | the claim is mounted there: commands run in the mounting pod through the kubelet, with no API audit log |
| Mutating webhook or policy | `create` mutatingwebhookconfigurations, `patch`/`update` an existing one (to point it at another server), or `create` a mutatingadmissionpolicy and its binding | the claim is mounted by a pod: the next pod in its place can get an added container |
| Wipe in place: existing pod | `create` or `get` on `pods/exec` or `pods/attach`, `patch`/`update` on `pods/ephemeralcontainers`, or `patch`/`update` on the pod itself (its image can be replaced), for a pod that mounts the claim | always |

**Owners and CRDs.** An owner's resource name and scope come from its
CustomResourceDefinition when the input has one, so an irregular plural
(`postgresql`) is exact and a cluster-scoped owner needs a cluster-wide
grant. Without the CRD the plural is guessed from the kind, the owner is
assumed to be in the claim's namespace, and the step says the name was
guessed. Only kinds outside the API server's own groups can have a CRD.
The garbage collector deletes an object only when none of its owners exist;
an account that can `patch` an owner can replace the whole ownerReferences
list, so a real owner listed next to the fake one is no obstacle. Live, the
tool lists only the custom resources whose kinds appear as owners, level by
level, and notes any it may not list.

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

## Kubernetes version

From Kubernetes 1.35 the `AuthorizePodWebsocketUpgradeCreatePermission` gate
is on by default, so exec and attach need `create`; before that `get` was
enough. The version comes from `--kubernetes-version`, or from the cluster
when live. When it is unknown, `get` is counted, which is the cautious choice,
and the notes say so.

## Velero backups

A completed Velero Backup counts as a backup of a claim's volume when:

- its namespace is included (no list, `*`, a name or a shell-style pattern)
  and not excluded;
- claims and volumes are not in `excludedResources`, and `includedResources`
  (if set) includes them;
- the claim's labels match `labelSelector` or one of `orLabelSelectors`
  (if set);
- volume data was taken (`snapshotVolumes` not false, or
  `defaultVolumesToFsBackup`).

Per-volume opt-outs, and whether a volume snapshotter is configured, are not
modelled.

| Way to lose it | Needs | Result |
|---|---|---|
| DeleteBackupRequest | `create` deletebackuprequests in Velero's namespace | destroyed, unless the location is `ReadOnly` |
| Expire it | `patch`/`update` the Backup (it has no status subresource, so `status.expiration` can be set) | destroyed, unless `ReadOnly` |
| Make the location writable | `patch`/`update` the BackupStorageLocation | lifts `ReadOnly` for the two rows above |
| Storage credentials | `get`/`list`/`watch` on the location's credentials Secret (`spec.credential`, else `cloud-credentials` from `velero install` or `velero` from the Helm chart) | destroyed directly in the bucket, unless it has object lock |
| Delete the Backup object | `delete` backups | nothing: Velero syncs it back from storage |

## Kept volumes whose claim link was cleared

An admin may clear `claimRef` on a kept volume to reuse it. Such a PV is
`Available` but still holds data. Available Retain PVs that a provisioner
created (`pv.kubernetes.io/provisioned-by`) are reported: patching the PV
(policy Delete plus a claimRef to a missing claim) destroys it, and so does
creating a claim that names it plus a pod to overwrite it. Static Available
volumes may be empty and are not reported. A PV pre-bound to a claim that does
not exist yet (`claimRef` without a uid) goes to whoever creates that claim.
Patching an Available PV only destroys it if the fake claimRef has a uid.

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

### Batch 2: owners, CSRs, nodes, Velero
- Owner chain operator resource -> StatefulSet -> claim; owner cycles terminate
- Forged owner with `patch` on the claim; Retain keeps the disk; status-only access → SAFE
- CSR: user, signer by domain wildcard, ServiceAccount user name; no signer / no approval → SAFE; `system:masters` never minted
- `get pods/exec`: counts before 1.35, not from 1.35
- hostPath from another namespace (no level, `privileged`); `baseline`/`restricted` → SAFE; relabel the namespace → reaches; claim not mounted → SAFE; local volume; hostPath PV bypasses Pod Security
- `nodes/proxy` on the node; on another node → SAFE; mutating webhook; both also steal pod tokens
- Review round: a Deployment counts for host access; host access steals node pod tokens; patching an existing webhook or a mutating admission policy (with binding; without → SAFE); Velero resource and label selection, namespace patterns, Helm credentials; pre-bound Available PV; CSR certificate combining user and groups
- Velero: completed backup protects; DeleteBackupRequest, expiry patch, credentials destroy; delete Backup object → kept; ReadOnly protects; relabel location; namespace include/exclude/wildcard; no volume data; failed backup
- Available Retain PV from a provisioner: new claim + pod, or PV patch → UNRECOVERABLE; static Available PV → not reported

### v0.6: cascades through owners and CRDs
Each behaviour below was checked on a kind cluster before it was modelled.
- Delete the CRD of a custom resource that owns the claim → UNRECOVERABLE (`delete-crd`); `resourceNames` on another CRD → no vector; Retain → RECOVERABLE
- CRD in the input gives the exact plural (an irregular one) and the CRD name; without it the plural is guessed and the step says so
- An owner from a built-in group (StatefulSet) never gets a `delete-crd` vector
- Two levels: the CRD of the owner's owner also cascades
- `patch` on the StatefulSet or custom resource that owns the claim → `forge-owner` naming that owner; `patch` limited to another name → no vector; status-only access → no vector
- Cluster-scoped custom resource (from its CRD) as owner: a RoleBinding in the claim's namespace does not allow deleting it; a ClusterRoleBinding does
- Live: CRDs are listed and used the same way; a cluster without permission to list them still runs, with a note
- Properties: the vocabulary includes `customresourcedefinitions`, the world has a claim owned by a custom resource, and the generator hits `delete-crd` and owner forging at least 20 times each

### Properties (1000 random RBAC setups each)
- Adding a permission never makes any verdict safer
- Renaming roles and bindings, or shuffling the input, never changes a verdict
- No permissions → everything SAFE; repeated runs give identical results
- The generator must produce at least 20 of each verdict, so the test cannot pass vacuously
- The rule vocabulary covers CSRs, webhooks, Velero, StatefulSets and `resourceNames`, and the cluster has a StatefulSet, a released volume, a Velero backup and a webhook, so the properties reach the newer rules

### Inputs and output
- Multi-document YAML, `List` kinds, JSON, unknown kinds ignored
- Invalid YAML → clear error with file name, exit 2
- Text output is stable (golden file); JSON output is versioned
- `--fail-on` controls the exit code
- Fuzzed manifests never panic
- `go test -race ./...` passes
