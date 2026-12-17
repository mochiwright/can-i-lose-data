#!/usr/bin/env bash
# Real-world test: installs the charts in test/real-world/charts.txt into the
# cluster of the current kubeconfig context, gives every chart namespace a
# claim, and runs can-i-lose-data on it twice:
#
#   live   --all-serviceaccounts against the cluster
#   files  --all-serviceaccounts on each chart's `helm template` output
#
# and compares the two (hack/real-world-compare.py). A difference is a bug
# on one side, or in the chart. Run it only against a throwaway cluster
# (CI uses kind): it installs 20+ charts.
#
# Usage: hack/real-world.sh OUTDIR
set -euo pipefail

out=${1:?usage: hack/real-world.sh OUTDIR}
mkdir -p "$out/rendered" "$out/files"
list=test/real-world/charts.txt
bin="$out/can-i-lose-data"
go build -o "$bin" ./cmd/can-i-lose-data

charts() { grep -v '^\s*#' "$list" | grep -v '^\s*$'; }

charts | awk '{print $2, $3}' | sort -u | while read -r name url; do
  helm repo add "$name" "$url" --force-update >/dev/null
done
helm repo update >/dev/null

# Admission webhooks of installed charts (Gatekeeper, Kyverno, ...) would
# reject later installs, since their pods are not running. Their names stay,
# which is all the analysis reads; only the failure policy changes.
ignore_webhooks() {
  local kind
  for kind in validatingwebhookconfigurations mutatingwebhookconfigurations; do
    kubectl get "$kind" -o json \
      | jq '.items[] |= (.webhooks[]?.failurePolicy = "Ignore")' \
      | kubectl replace -f - > /dev/null 2>&1 \
      || echo "could not relax $kind (none, or changed meanwhile); continuing"
  done
}

: > "$out/installed.txt"
namespaces=(prod)
while read -r release _ _ chart ns rest; do
  # shellcheck disable=SC2206 # extra flags are split on spaces on purpose
  extra=($rest)
  namespaces+=("$ns")
  if ! helm template "$release" "$chart" -n "$ns" --include-crds "${extra[@]}" > "$out/rendered/$release.yaml" 2> "$out/rendered/$release.err"; then
    echo "::warning::helm template $chart failed: $(head -c 300 "$out/rendered/$release.err")"
    continue
  fi
  # No --wait: only the objects matter, not running pods.
  if helm install "$release" "$chart" -n "$ns" --create-namespace --no-hooks --timeout 5m "${extra[@]}" > /dev/null 2> "$out/rendered/$release.install.err"; then
    version=$(helm list -n "$ns" -f "^$release\$" -o json | jq -r '.[0].chart')
    echo "$release $ns $version" >> "$out/installed.txt"
    echo "installed $version in $ns"
    ignore_webhooks
  else
    echo "::warning::helm install $chart failed: $(head -c 300 "$out/rendered/$release.install.err")"
  fi
done < <(charts)

# Running pods are not needed and would crowd the node.
for ns in "${namespaces[@]}"; do
  kubectl get ns "$ns" > /dev/null 2>&1 || continue
  kubectl -n "$ns" scale deployment,statefulset --all --replicas=0 > /dev/null 2>&1 || true
done

# Controllers (Kyverno, ...) may have added webhooks of their own by now.
ignore_webhooks

# One claim per namespace on a static volume: Delete policy, Retain in prod.
world="$out/world.yaml"
: > "$world"
for ns in "${namespaces[@]}"; do
  policy=Delete
  [ "$ns" = prod ] && policy=Retain
  cat >> "$world" <<EOF
---
apiVersion: v1
kind: Namespace
metadata: {name: $ns}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: rw-$ns}
spec:
  storageClassName: ""
  persistentVolumeReclaimPolicy: $policy
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  claimRef: {namespace: $ns, name: data}
  csi: {driver: ebs.csi.aws.com, volumeHandle: vol-$ns}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: $ns}
spec:
  storageClassName: ""
  volumeName: rw-$ns
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 1Gi}}
EOF
done
kubectl apply -f "$world" > /dev/null
for ns in "${namespaces[@]}"; do
  kubectl -n "$ns" wait --for=jsonpath='{.status.phase}'=Bound pvc/data --timeout=120s > /dev/null
done

version=$(kubectl version -o json | jq -r '.serverVersion.major + "." + (.serverVersion.minor | sub("[^0-9]"; ""; "g"))')
echo "cluster version $version"

# Exit 1 means findings; only 2 (usage or input error) is a failure here.
run() {
  local code=0
  "$bin" "$@" || code=$?
  if [ "$code" -gt 1 ]; then
    echo "::error::can-i-lose-data $* exited with $code"
    return 1
  fi
}

run --all-serviceaccounts --timeout 5m -o json > "$out/live.json"
run --all-serviceaccounts --timeout 5m > "$out/live.txt"
while read -r release ns _; do
  run --from "$world" --from - --default-namespace "$ns" --kubernetes-version "$version" \
    --all-serviceaccounts -o json < "$out/rendered/$release.yaml" > "$out/files/$release.json"
done < "$out/installed.txt"

python3 hack/real-world-compare.py "$out"
