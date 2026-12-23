#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PRIVATE_ROOT="${HOME}/.local/state/kordex/private-candidates"
STATE_DIR="${PRIVATE_ROOT}/tools"
BIN_DIR="${STATE_DIR}/bin"
DOWNLOAD_DIR="${STATE_DIR}/downloads"
LOCK="${ROOT}/scripts/community-local-build-tools.json"
mkdir -p -m 0700 "$PRIVATE_ROOT" "$BIN_DIR" "$DOWNLOAD_DIR"
chmod 0700 "$PRIVATE_ROOT" "$STATE_DIR" "$BIN_DIR" "$DOWNLOAD_DIR"
[[ ! -L "$PRIVATE_ROOT" && ! -L "$STATE_DIR" && ! -L "$BIN_DIR" && ! -L "$DOWNLOAD_DIR" ]]

lock_value() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$LOCK" "$1"; }
fetch() { curl --fail --location --silent --show-error --retry 3 "$1" --output "$2"; }
verify_sha() {
  local file="$1" expected="$2" observed
  observed="$(sha256sum "$file" | cut -d' ' -f1)"
  [[ "$observed" == "$expected" ]] || { echo "checksum mismatch: $(basename "$file")" >&2; exit 1; }
}

GO_VERSION="$(lock_value go)"
GO_ARCHIVE="${DOWNLOAD_DIR}/${GO_VERSION}.linux-amd64.tar.gz"
fetch "https://go.dev/dl/${GO_VERSION}.linux-amd64.tar.gz" "$GO_ARCHIVE"
verify_sha "$GO_ARCHIVE" "$(lock_value goArchiveSha256)"
mkdir -p "${STATE_DIR}/go"
tar -xzf "$GO_ARCHIVE" -C "${STATE_DIR}/go" --no-same-owner
ln -sfn "${STATE_DIR}/go/go/bin/go" "${BIN_DIR}/go"

HELM_VERSION="$(lock_value helm)"
HELM_ARCHIVE="${DOWNLOAD_DIR}/helm-${HELM_VERSION}-linux-amd64.tar.gz"
fetch "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz" "$HELM_ARCHIVE"
verify_sha "$HELM_ARCHIVE" "$(lock_value helmArchiveSha256)"
mkdir -p "${STATE_DIR}/helm"
tar -xzf "$HELM_ARCHIVE" -C "${STATE_DIR}/helm" --no-same-owner
ln -sfn "${STATE_DIR}/helm/linux-amd64/helm" "${BIN_DIR}/helm"

KUBECTL_VERSION="$(lock_value kubectl)"
fetch "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" "${BIN_DIR}/kubectl"
verify_sha "${BIN_DIR}/kubectl" "$(lock_value kubectlSha256)"
chmod 0755 "${BIN_DIR}/kubectl"

TRIVY_VERSION="$(lock_value trivy)"
TRIVY_ARCHIVE="${DOWNLOAD_DIR}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "$TRIVY_ARCHIVE"
verify_sha "$TRIVY_ARCHIVE" "$(lock_value trivyArchiveSha256)"
mkdir -p "${STATE_DIR}/trivy"
tar -xzf "$TRIVY_ARCHIVE" -C "${STATE_DIR}/trivy" --no-same-owner trivy
ln -sfn "${STATE_DIR}/trivy/trivy" "${BIN_DIR}/trivy"

# Bootstrap cosign is checked against the checksum embedded in the exact
# cosign-installer action commit used by the Community workflow. It then
# verifies both release signatures for the requested cosign binary.
COSIGN_BOOTSTRAP="$(lock_value cosignBootstrap)"
COSIGN_BOOTSTRAP_BIN="${DOWNLOAD_DIR}/cosign-bootstrap"
fetch "https://github.com/sigstore/cosign/releases/download/${COSIGN_BOOTSTRAP}/cosign-linux-amd64" "$COSIGN_BOOTSTRAP_BIN"
verify_sha "$COSIGN_BOOTSTRAP_BIN" "$(lock_value cosignBootstrapSha256)"
chmod 0700 "$COSIGN_BOOTSTRAP_BIN"
COSIGN_VERSION="$(lock_value cosign)"
COSIGN_RELEASE_BIN="${DOWNLOAD_DIR}/cosign-${COSIGN_VERSION}"
COSIGN_BUNDLE="${DOWNLOAD_DIR}/cosign-${COSIGN_VERSION}.sigstore.json"
COSIGN_KMS_BUNDLE="${DOWNLOAD_DIR}/cosign-${COSIGN_VERSION}-kms.sigstore.json"
COSIGN_PUBLIC_KEY="${DOWNLOAD_DIR}/cosign-release.pub"
fetch "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64" "$COSIGN_RELEASE_BIN"
fetch "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64.sigstore.json" "$COSIGN_BUNDLE"
fetch "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64-kms.sigstore.json" "$COSIGN_KMS_BUNDLE"
fetch "https://raw.githubusercontent.com/sigstore/cosign/${COSIGN_VERSION}/release/release-cosign.pub" "$COSIGN_PUBLIC_KEY"
verify_sha "$COSIGN_PUBLIC_KEY" "f4cea466e5e887a45da5031757fa1d32655d83420639dc1758749b744179f126"
"$COSIGN_BOOTSTRAP_BIN" verify-blob --certificate-identity=keyless@projectsigstore.iam.gserviceaccount.com \
  --certificate-oidc-issuer=https://accounts.google.com --bundle "$COSIGN_BUNDLE" "$COSIGN_RELEASE_BIN"
"$COSIGN_BOOTSTRAP_BIN" verify-blob --key "$COSIGN_PUBLIC_KEY" --bundle "$COSIGN_KMS_BUNDLE" "$COSIGN_RELEASE_BIN"
install -m 0755 "$COSIGN_RELEASE_BIN" "${BIN_DIR}/cosign"

python3 -m venv "${STATE_DIR}/venv"
"${STATE_DIR}/venv/bin/python" -m pip install --disable-pip-version-check \
  "PyYAML==$(lock_value pyyaml)" "jsonschema==$(lock_value jsonschema)" "packaging==$(lock_value packaging)"

PATH="${BIN_DIR}:$(dirname "$(command -v buildah)"):${PATH}" \
  "${STATE_DIR}/venv/bin/python" - <<'PY'
import os, subprocess, sys
expected = {"go": "go1.26.12", "helm": "v3.19.0", "kubectl": "v1.36.4", "cosign": "v3.1.4", "trivy": "0.69.3"}
commands = {"go": ["go", "version"], "helm": ["helm", "version", "--short"],
            "kubectl": ["kubectl", "version", "--client", "--output=yaml"],
            "cosign": ["cosign", "version"], "trivy": ["trivy", "--version"]}
for name, command in commands.items():
    print(name, subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE).stdout.splitlines()[0])
print("python", sys.version.split()[0])
PY
echo "Pinned local Community release tools installed under ${STATE_DIR}"
