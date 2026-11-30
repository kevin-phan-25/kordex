#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 BUNDLE_DIRECTORY ED25519_PRIVATE_KEY" >&2
  exit 2
fi
BUNDLE_SOURCE="$1"
KEY="$2"
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd -P)"
SOURCE_CANONICAL="$(cd -- "$BUNDLE_SOURCE" && pwd -P)"
case "$SCRIPT_DIR/" in
  "$SOURCE_CANONICAL/"*)
    echo "signer scripts must come from a trusted directory outside the candidate bundle" >&2
    exit 1
    ;;
esac
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kordex-offline-sign.XXXXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT
BUNDLE="$TMP_DIR/bundle"
python3 -I "$SCRIPT_DIR/snapshot_offline_bundle.py" snapshot -- "$BUNDLE_SOURCE" "$BUNDLE"
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 2; }
[[ -r "$KEY" ]] || { echo "private signing key is not readable" >&2; exit 2; }
bash "$SCRIPT_DIR/check-offline-manifest.sh" --staged "$BUNDLE"
(cd "$BUNDLE" && sha256sum -c -- SHA256SUMS)
openssl pkeyutl -sign -rawin -inkey "$KEY" \
  -in "$BUNDLE/SHA256SUMS" -out "$TMP_DIR/SHA256SUMS.sig"
openssl pkey -in "$KEY" -pubout -out "$TMP_DIR/signing-public.pem"
openssl pkeyutl -verify -pubin -inkey "$TMP_DIR/signing-public.pem" -rawin \
  -in "$BUNDLE/SHA256SUMS" -sigfile "$TMP_DIR/SHA256SUMS.sig"
python3 -I "$SCRIPT_DIR/snapshot_offline_bundle.py" publish-signature \
  -- "$BUNDLE_SOURCE" "$BUNDLE" "$TMP_DIR/SHA256SUMS.sig"
echo "Signed the verified staged SHA256SUMS; source content was revalidated before signature publication."
