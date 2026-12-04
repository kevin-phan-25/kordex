#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OVERLAYS="$ROOT/deployments/kustomize/overlays"
TEST_OVERLAY="$(mktemp -d "$OVERLAYS/.k3s-admission-test.XXXXXX")"
trap 'rm -rf "$TEST_OVERLAY"' EXIT

printf '{}\n' > "$TEST_OVERLAY/keys.json"
cat > "$TEST_OVERLAY/kustomization.yaml" <<'EOF'
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../base
components:
  - ../../components/operator
  - ../../components/operator-k3s-admission
configMapGenerator:
  - name: kordex-hub-trust
    namespace: kordex-system
    files:
      - keys.json
patches:
  - target:
      group: admissionregistration.k8s.io
      version: v1
      kind: ValidatingWebhookConfiguration
      name: kordex-operator-k3s
    patch: |-
      apiVersion: admissionregistration.k8s.io/v1
      kind: ValidatingWebhookConfiguration
      metadata:
        name: kordex-operator-k3s
      webhooks:
        - name: plans.k3s-admission.kordex.io
          clientConfig:
            caBundle: dGVzdC1jYS1idW5kbGU=
        - name: jobs.k3s-admission.kordex.io
          clientConfig:
            caBundle: dGVzdC1jYS1idW5kbGU=
        - name: pods.k3s-admission.kordex.io
          clientConfig:
            caBundle: dGVzdC1jYS1idW5kbGU=
  - target:
      group: networking.k8s.io
      version: v1
      kind: NetworkPolicy
      name: kordex-operator-admission-ingress
    patch: |-
      apiVersion: networking.k8s.io/v1
      kind: NetworkPolicy
      metadata:
        name: kordex-operator-admission-ingress
        namespace: kordex-system
      spec:
        ingress:
          - from:
              - ipBlock:
                  cidr: 192.0.2.10/32
            ports:
              - protocol: TCP
                port: 9443
EOF

kubectl kustomize "$TEST_OVERLAY" > "$TEST_OVERLAY/rendered.yaml"

rendered="$TEST_OVERLAY/rendered.yaml"
grep -Fq 'name: kordex-operator-k3s' "$rendered"
grep -Fq 'failurePolicy: Fail' "$rendered"
[[ "$(grep -Fc 'caBundle: dGVzdC1jYS1idW5kbGU=' "$rendered")" -eq 3 ]]
grep -Fq 'k3sAdmissionEnabled: "true"' "$rendered"
grep -Fq 'k3sExecutorEnabled: "false"' "$rendered"
grep -Fq 'name: kordex-k3s-upgrade' "$rendered"
grep -Fq 'cidr: 192.0.2.10/32' "$rendered"
grep -Fq 'KORDEX_ENABLE_K3S_ADMISSION' "$rendered"
grep -Fq 'KORDEX_ENABLE_K3S_EXECUTOR' "$rendered"
printf 'Kustomize K3s admission component renders fail-closed and keeps native mutation disabled.\n'
