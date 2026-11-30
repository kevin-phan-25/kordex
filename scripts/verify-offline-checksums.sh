#!/usr/bin/env bash
set -euo pipefail

# Trusted non-executing preflight. The snapshot helper hashes bytes read from
# no-follow descriptors while copying; callers must validate the staged tree.
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 BUNDLE_DIRECTORY" >&2
  exit 2
fi
BUNDLE_SOURCE="$1"
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd -P)"
SOURCE_CANONICAL="$(cd -- "$BUNDLE_SOURCE" && pwd -P)"
case "$SCRIPT_DIR/" in
  "$SOURCE_CANONICAL/"*)
    echo "checksum verifier must come from a trusted directory outside the candidate bundle" >&2
    exit 1
    ;;
esac
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kordex-offline-checksums.XXXXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT
BUNDLE="$TMP_DIR/bundle"
python3 -I "$SCRIPT_DIR/snapshot_offline_bundle.py" snapshot -- "$BUNDLE_SOURCE" "$BUNDLE"
(cd "$BUNDLE" && sha256sum -c -- SHA256SUMS)
