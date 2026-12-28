#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KUBECTL="${KUBECTL:-kubectl}"
HELM="${HELM:-helm}"
IMAGE_REPO="${DASHBOARD_TEST_IMAGE_REPO:-localhost/kordex/operator}"
IMAGE_TAG="${DASHBOARD_TEST_IMAGE_TAG:-ci}"
NS="kordex-dash-proxy-test-$$"

cleanup() {
  "$KUBECTL" delete namespace "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for_config_error() {
  local expected_substring="$1"
  local label="$2"
  local reason=""
  local message=""
  local ready=""
  local started=""
  for _ in $(seq 1 45); do
    local pod
    pod="$("$KUBECTL" -n "$NS" get pods -l app.kubernetes.io/name=kordex-dashboard -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
    if [[ -n "$pod" ]]; then
      reason="$("$KUBECTL" -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true)"
      message="$("$KUBECTL" -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].state.waiting.message}' 2>/dev/null || true)"
      ready="$("$KUBECTL" -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || true)"
      started="$("$KUBECTL" -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].started}' 2>/dev/null || true)"
      if [[ "$reason" == "CreateContainerConfigError" && "$message" == *"$expected_substring"* ]]; then
        if [[ "$ready" == "true" || "$started" == "true" ]]; then
          echo "FAIL ($label): container unexpectedly reported ready=$ready started=$started" >&2
          exit 1
        fi
        echo "PASS ($label): pod blocked with $reason ($message)"
        return 0
      fi
    fi
    sleep 1
  done
  echo "FAIL ($label): expected CreateContainerConfigError containing '$expected_substring'; got reason='$reason' message='$message'" >&2
  "$KUBECTL" -n "$NS" describe pods >&2 || true
  exit 1
}

"$KUBECTL" create namespace "$NS"
"$KUBECTL" -n "$NS" create secret generic kordex-dashboard-identity \
  --from-literal=session-secret=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

"$HELM" template kordex-dashboard "$ROOT/deployments/helm/kordex-dashboard" \
  --namespace "$NS" \
  --set replicaCount=1 \
  --set "image.repository=$IMAGE_REPO" \
  --set "image.tag=$IMAGE_TAG" \
  --set image.pullPolicy=Never \
  --set dashboardURL=https://dashboard.example \
  --set apiURL=https://api.example \
  --set oidc.issuer=https://identity.example \
  --set oidc.clientID=kordex-dashboard \
  --set oidc.secretName=kordex-dashboard-identity \
  --set proxy.secretName=kordex-outbound-proxy \
  | "$KUBECTL" -n "$NS" apply -f -

# Case 1: Missing proxy Secret prevents Pod startup (fail closed)
wait_for_config_error "kordex-outbound-proxy" "missing proxy Secret"

# Case 2: Proxy Secret exists but is missing required key https-proxy
"$KUBECTL" -n "$NS" create secret generic kordex-outbound-proxy \
  --from-literal=http-proxy=http://proxy.corp.example:3128 \
  --from-literal=no-proxy=.svc,.cluster.local
"$KUBECTL" -n "$NS" delete pods -l app.kubernetes.io/name=kordex-dashboard --force --grace-period=0 >/dev/null 2>&1 || true

wait_for_config_error "https-proxy" "missing required key https-proxy"
echo "Dashboard proxy Secret fail-closed Pod startup checks passed."
