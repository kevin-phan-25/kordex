#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HELM="${HELM:-helm}"
CLUSTER_ID=80bd80f9-f097-4474-86f4-b80986fd5423
DIGEST=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

operator_render="$("$HELM" template operator-owner "$ROOT/deployments/helm/kordex-operator" \
  --kube-version 1.30.0 \
  --namespace kordex-system \
  --set clusterID="$CLUSTER_ID" \
  --set hubPublicKeysConfigMap=hub-trust \
  --set-string registrationRecoveryAdmission.caBundle=TEST_CA_PEM \
  --set-string image.digest="$DIGEST")"
operator_connection_lease="$(awk 'BEGIN { RS = "---" } /kind: Lease/ && /name: kordex-hub-connection/ { print }' <<<"$operator_render")"
if [[ -n "$operator_connection_lease" ]]; then
  echo 'operator chart must not claim the agent-owned connection Lease' >&2
  exit 1
fi

agent_render="$("$HELM" template agent-owner "$ROOT/deployments/helm/kordex-agent" \
  --namespace kordex-system \
  --set controlPlaneURL=https://hub.example \
  --set clusterID="$CLUSTER_ID" \
  --set enrollmentSecretName=enrollment \
  --set maintenance.enabled=true \
  --set-string image.digest="$DIGEST")"
agent_connection_lease="$(awk 'BEGIN { RS = "---" } /kind: Lease/ && /name: kordex-hub-connection/ { print }' <<<"$agent_render")"
if [[ -z "$agent_connection_lease" ]]; then
  echo 'agent chart must create the connection Lease when maintenance is enabled' >&2
  exit 1
fi
if ! grep -Fq 'helm.sh/resource-policy: keep' <<<"$agent_connection_lease"; then
  echo 'agent-owned connection Lease must be retained on chart uninstall' >&2
  exit 1
fi

echo 'Helm connection Lease ownership checks passed'
