#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/store" "$TMP/gnupg" "$TMP/repo/scripts"
chmod 0700 "$TMP/gnupg"
cp "$ROOT/scripts/acquire-offline-tools.sh" "$ROOT/scripts/verify-offline-tools-lock.sh" "$TMP/repo/scripts/"
cat > "$TMP/cosign-fixture" <<'EOF_COSIGN_FIXTURE'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == verify-blob && "${KORDEX_FAKE_COSIGN_FAIL:-}" != 1 ]]
if [[ "$*" == *'--key '* ]]; then
  [[ "${KORDEX_FAKE_COSIGN_KMS_FAIL:-}" != 1 ]]
  [[ "$*" == *'--bundle '* && "$*" == *cosign-*.kms.sigstore.json* ]]
else
  [[ "${KORDEX_FAKE_COSIGN_KEYLESS_FAIL:-}" != 1 ]]
  [[ "$*" == *'--certificate-identity krel-staging@k8s-releng-prod.iam.gserviceaccount.com'* ]]
  [[ "$*" == *'--certificate-oidc-issuer https://accounts.google.com'* ]]
fi
EOF_COSIGN_FIXTURE
chmod 0755 "$TMP/cosign-fixture"
printf 'fixture cosign release public key\n' > "$TMP/cosign-release.pub"
COSIGN_FIXTURE_SHA="$(sha256sum "$TMP/cosign-fixture" | awk '{print $1}')"
COSIGN_TEST_KEY_SHA="$(sha256sum "$TMP/cosign-release.pub" | awk '{print $1}')"
# The copied verifier's fixed upstream signer is replaced only in this isolated
# fixture so its synthetic release key can exercise the same generated-lock path.
sed -i "s/f4cea466e5e887a45da5031757fa1d32655d83420639dc1758749b744179f126/$COSIGN_TEST_KEY_SHA/" "$TMP/repo/scripts/verify-offline-tools-lock.sh"
python3 - "$ROOT/scripts/community-local-build-tools.json" "$TMP/repo/scripts/community-local-build-tools.json" "$COSIGN_FIXTURE_SHA" "$COSIGN_TEST_KEY_SHA" <<'PY'
import json, pathlib, sys
source, target, digest, key_digest = sys.argv[1:]
data = json.loads(pathlib.Path(source).read_text(encoding="utf-8"))
data["cosignBootstrapSha256"] = digest
data["quickstartVerifier"]["cosignReleaseKeySha256"] = key_digest
for arch in ("linux-amd64", "linux-arm64"):
    data["quickstartVerifier"]["cosign"][arch]["sha256"] = digest
pathlib.Path(target).write_text(json.dumps(data), encoding="utf-8")
PY

cat > "$TMP/bin/curl" <<'EOF_CURL'
#!/usr/bin/env bash
set -euo pipefail
out=""; url=""
while (($#)); do
  case "$1" in
    --output) shift; out="$1" ;;
    http://*|https://*) url="$1" ;;
  esac
  shift
done
[[ -n "$out" && -n "$url" ]]
if [[ "$url" == *"/cosign-"* ]]; then printf '%s\n' "$url" >> "$KORDEX_FAKE_COSIGN_URL_LOG"; fi
mkdir -p "$(dirname "$out")"
case "$url" in
  https://get.helm.sh/helm-*-linux-*.tar.gz)
    arch="${url##*-linux-}"; arch="${arch%.tar.gz}"
    work="$(mktemp -d)"; mkdir -p "$work/linux-$arch"
    printf '#!/bin/sh\necho helm fixture\n' > "$work/linux-$arch/helm"; chmod 0755 "$work/linux-$arch/helm"
    tar -czf "$out" -C "$work" "linux-$arch/helm"
    sha256sum "$out" | awk '{print $1}' > "$KORDEX_FAKE_CURL_STORE/helm-$arch.sha"
    rm -rf "$work"
    ;;
  https://get.helm.sh/*.tar.gz.sha256sum)
    arch="${url%%.tar.gz.sha256sum}"; arch="${arch##*-linux-}"
    digest="$(cat "$KORDEX_FAKE_CURL_STORE/helm-$arch.sha")"
    [[ "${KORDEX_FAKE_BAD_HELM_SHA:-}" != 1 ]] || digest=0000000000000000000000000000000000000000000000000000000000000000
    printf '%s  helm-linux-%s.tar.gz\n' "$digest" "$arch" > "$out"
    ;;
  https://get.helm.sh/*.tar.gz.asc) printf 'fixture signature\n' > "$out" ;;
  https://dl.k8s.io/release/*/bin/linux/*/kubectl)
    arch="${url%/kubectl}"; arch="${arch##*/}"
    printf '#!/bin/sh\necho kubectl %s fixture\n' "$arch" > "$out"; chmod 0755 "$out"
    sha256sum "$out" | awk '{print $1}' > "$KORDEX_FAKE_CURL_STORE/kubectl-$arch.sha"
    ;;
  https://dl.k8s.io/release/*/bin/linux/*/kubectl.sha256)
    arch="${url%/kubectl.sha256}"; arch="${arch##*/}"
    digest="$(cat "$KORDEX_FAKE_CURL_STORE/kubectl-$arch.sha")"
    [[ "${KORDEX_FAKE_BAD_KUBECTL_SHA:-}" != 1 ]] || digest=0000000000000000000000000000000000000000000000000000000000000000
    printf '%s\n' "$digest" > "$out"
    ;;
  https://dl.k8s.io/release/*/bin/linux/*/kubectl.sig) printf 'fixture signature\n' > "$out" ;;
  https://dl.k8s.io/release/*/bin/linux/*/kubectl.cert) printf 'fixture certificate\n' > "$out" ;;
  https://github.com/sigstore/cosign/releases/download/*/cosign-linux-amd64|https://github.com/sigstore/cosign/releases/download/*/cosign-linux-arm64)
    cp "$KORDEX_COSIGN_FIXTURE" "$out" ;;
  https://github.com/sigstore/cosign/releases/download/*/cosign-linux-amd64-kms.sigstore.json|https://github.com/sigstore/cosign/releases/download/*/cosign-linux-arm64-kms.sigstore.json)
    printf 'fixture KMS bundle\n' > "$out" ;;
  https://raw.githubusercontent.com/sigstore/cosign/*/release/release-cosign.pub)
    cp "$KORDEX_COSIGN_PUBLIC_KEY" "$out" ;;
  https://raw.githubusercontent.com/helm/helm/*/LICENSE) printf 'Helm license fixture\n' > "$out" ;;
  https://raw.githubusercontent.com/kubernetes/kubernetes/*/LICENSE) printf 'Kubernetes license fixture\n' > "$out" ;;
  *) echo "unexpected acquisition URL: $url" >&2; exit 1 ;;
esac
EOF_CURL
cat > "$TMP/bin/gpg" <<'EOF_GPG'
#!/usr/bin/env bash
set -euo pipefail
[[ "${KORDEX_FAKE_GPG_FAIL:-}" != 1 ]] || exit 1
fingerprint="${KORDEX_FAKE_GPG_FINGERPRINT:-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}"
signing_subkey="${KORDEX_FAKE_GPG_SUBKEY:-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB}"
printf '[GNUPG:] VALIDSIG %s 20261117 0 0 4 0 1 8 00 %s\n' "$signing_subkey" "$fingerprint"
EOF_GPG
cp "$TMP/cosign-fixture" "$TMP/bin/cosign"
chmod +x "$TMP/bin/curl" "$TMP/bin/gpg" "$TMP/bin/cosign"
export KORDEX_COSIGN_FIXTURE="$TMP/cosign-fixture" KORDEX_COSIGN_PUBLIC_KEY="$TMP/cosign-release.pub"
export KORDEX_FAKE_COSIGN_URL_LOG="$TMP/store/cosign-urls.log"
openssl genpkey -algorithm ED25519 -out "$TMP/acquisition-private.pem"
openssl pkey -in "$TMP/acquisition-private.pem" -pubout -out "$TMP/acquisition-public.pem"
printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' > "$TMP/helm-signers.txt"

PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" \
  KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$TMP/repo/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/acquired"
[[ "$(wc -l < "$TMP/acquired/offline-tools.tsv")" -eq 6 ]]
for row in $'helm\tv3.16.4\tlinux-amd64' $'helm\tv3.16.4\tlinux-arm64' $'kubectl\tv1.31.3\tlinux-amd64' $'kubectl\tv1.31.3\tlinux-arm64'; do
  grep -Fq "$row" "$TMP/acquired/offline-tools.tsv"
done
for row in $'cosign\tv3.1.4\tlinux-amd64' $'cosign\tv3.1.4\tlinux-arm64'; do
  grep -Fq "$row" "$TMP/acquired/offline-tools.tsv"
done
cmp -s "$TMP/cosign-fixture" "$TMP/acquired/linux-amd64/cosign"
cmp -s "$TMP/cosign-fixture" "$TMP/acquired/linux-arm64/cosign"
"$TMP/repo/scripts/verify-offline-tools-lock.sh" "$TMP/acquired/offline-tools.tsv" \
  "$TMP/acquired/offline-tools.tsv.sig" "$TMP/acquisition-public.pem" "$TMP/helm-signers.txt" >/dev/null

if PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" \
  KORDEX_FAKE_COSIGN_KMS_FAIL=1 KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" \
  KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$TMP/repo/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/rejected-cosign-signature" >/dev/null 2>&1; then
  echo 'Cosign release binary with an untrusted KMS signature was accepted' >&2
  exit 1
fi
[[ ! -e "$TMP/rejected-cosign-signature" ]]

# Acquisition on ARM64 must bootstrap with the ARM64 Cosign binary, not the
# previously hard-coded amd64 executable.
mkdir -p "$TMP/arm-bin"
cat > "$TMP/arm-bin/uname" <<'EOF_UNAME'
#!/usr/bin/env bash
[[ "$1" == -m ]] || exit 2
printf 'aarch64\n'
EOF_UNAME
chmod 0755 "$TMP/arm-bin/uname"
: > "$KORDEX_FAKE_COSIGN_URL_LOG"
PATH="$TMP/arm-bin:$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" \
  KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$TMP/repo/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/arm-acquired" >/dev/null
[[ "$(head -n 1 "$KORDEX_FAKE_COSIGN_URL_LOG")" == *"/v3.1.4/cosign-linux-arm64" ]]

# The optional M3 rows are checked against the committed architecture-specific
# RPM pin by the real signed-lock verifier. Synthetic rows exercise only the
# local policy decision and are not customer provenance or qualification data.
python3 - "$ROOT" "$TMP/skopeo-lock.tsv" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
rows = [
    "helm\tv3.16.4\tlinux-amd64\t" + "a" * 64 + "\t" + "b" * 64 +
    "\thttps://get.helm.sh/helm-v3.16.4-linux-amd64.tar.gz\topenpgp\t" + "A" * 40,
    "helm\tv3.16.4\tlinux-arm64\t" + "c" * 64 + "\t" + "d" * 64 +
    "\thttps://get.helm.sh/helm-v3.16.4-linux-arm64.tar.gz\topenpgp\t" + "A" * 40,
    "kubectl\tv1.31.3\tlinux-amd64\t" + "e" * 64 + "\t" + "f" * 64 +
    "\thttps://dl.k8s.io/release/v1.31.3/bin/linux/amd64/kubectl\tcosign-keyless\t" +
    "krel-staging@k8s-releng-prod.iam.gserviceaccount.com|https://accounts.google.com",
    "kubectl\tv1.31.3\tlinux-arm64\t" + "1" * 64 + "\t" + "2" * 64 +
    "\thttps://dl.k8s.io/release/v1.31.3/bin/linux/arm64/kubectl\tcosign-keyless\t" +
    "krel-staging@k8s-releng-prod.iam.gserviceaccount.com|https://accounts.google.com",
]
for architecture in ("linux-amd64", "linux-arm64"):
    rows.append("\t".join(("cosign", "v3.1.4", architecture, "3" * 64, "4" * 64,
                           f"https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-{architecture}",
                           "cosign-kms", "f4cea466e5e887a45da5031757fa1d32655d83420639dc1758749b744179f126")))
for architecture in ("linux-amd64", "linux-arm64"):
    result = subprocess.run([sys.executable, str(root / "scripts/m3_skopeo_tool.py"),
                             "lock-row", "--architecture", architecture],
                            check=True, capture_output=True, text=True)
    item = json.loads(result.stdout)
    rows.append("\t".join(item[key] for key in (
        "name", "version", "architecture", "binaryDigest", "artifactDigest",
        "artifactUrl", "verification", "signer")))
Path(sys.argv[2]).write_text("\n".join(rows) + "\n", encoding="utf-8")
PY
openssl pkeyutl -sign -rawin -inkey "$TMP/acquisition-private.pem" \
  -in "$TMP/skopeo-lock.tsv" -out "$TMP/skopeo-lock.tsv.sig"
"$ROOT/scripts/verify-offline-tools-lock.sh" "$TMP/skopeo-lock.tsv" \
  "$TMP/skopeo-lock.tsv.sig" "$TMP/acquisition-public.pem" "$TMP/helm-signers.txt" >/dev/null
sed 's/1\.24\.0/1.24.1/' "$TMP/skopeo-lock.tsv" > "$TMP/tampered-skopeo-lock.tsv"
openssl pkeyutl -sign -rawin -inkey "$TMP/acquisition-private.pem" \
  -in "$TMP/tampered-skopeo-lock.tsv" -out "$TMP/tampered-skopeo-lock.tsv.sig"
if "$ROOT/scripts/verify-offline-tools-lock.sh" "$TMP/tampered-skopeo-lock.tsv" \
  "$TMP/tampered-skopeo-lock.tsv.sig" "$TMP/acquisition-public.pem" "$TMP/helm-signers.txt" >/dev/null 2>&1; then
  echo 'Skopeo lock row with an unpinned version was accepted' >&2; exit 1
fi

if PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" KORDEX_FAKE_GPG_FAIL=1 \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" \
  KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$TMP/repo/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/rejected-gpg" >/dev/null 2>&1; then
  echo 'unverified Helm artifact was accepted' >&2; exit 1
fi
[[ ! -e "$TMP/rejected-gpg" ]]
if PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" \
  KORDEX_FAKE_GPG_FINGERPRINT=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" \
  KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$TMP/repo/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/rejected-unapproved-key" >/dev/null 2>&1; then
  echo 'Helm signature from an unapproved key was accepted' >&2; exit 1
fi
[[ ! -e "$TMP/rejected-unapproved-key" ]]
if PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" KORDEX_FAKE_BAD_HELM_SHA=1 \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" \
  KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$TMP/repo/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/rejected-helm-checksum" >/dev/null 2>&1; then
  echo 'Helm artifact with a mismatched upstream checksum was accepted' >&2; exit 1
fi
[[ ! -e "$TMP/rejected-helm-checksum" ]]
if PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" KORDEX_FAKE_COSIGN_FAIL=1 \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" \
  KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$ROOT/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/rejected-cosign" >/dev/null 2>&1; then
  echo 'unverified kubectl artifact was accepted' >&2; exit 1
fi
[[ ! -e "$TMP/rejected-cosign" ]]
if PATH="$TMP/bin:$PATH" GNUPGHOME="$TMP/gnupg" KORDEX_FAKE_CURL_STORE="$TMP/store" KORDEX_FAKE_BAD_KUBECTL_SHA=1 \
  KORDEX_OFFLINE_TOOLS_HELM_SIGNERS_FILE="$TMP/helm-signers.txt" KORDEX_TOOLS_LOCK_PRIVATE_KEY="$TMP/acquisition-private.pem" \
  KORDEX_TOOLS_LOCK_PUBLIC_KEY="$TMP/acquisition-public.pem" \
  "$ROOT/scripts/acquire-offline-tools.sh" v3.16.4 1.31.3 "$TMP/rejected-kubectl-checksum" >/dev/null 2>&1; then
  echo 'kubectl artifact with a mismatched upstream checksum was accepted' >&2; exit 1
fi
[[ ! -e "$TMP/rejected-kubectl-checksum" ]]
if find "$TMP" -maxdepth 1 -name '.rejected-*.acquire.*' -print -quit | grep -q .; then
  echo 'failed acquisition left a partial temporary tree' >&2; exit 1
fi
echo 'Offline tool acquisition verification tests passed.'
