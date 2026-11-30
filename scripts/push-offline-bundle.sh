#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 BUNDLE_DIRECTORY PRIVATE_REGISTRY_HOST_OR_PATH" >&2
  echo "Example: $0 ./kordex-offline-0.8.0 registry.dc.example/platform" >&2
  exit 2
fi
BUNDLE_INPUT="$1"
BUNDLE_SOURCE="$(cd -- "$BUNDLE_INPUT" && pwd -P)"
SCRIPT_PATH="$(readlink -f -- "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd -P)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "$SCRIPT_PATH")"
REGISTRY="${2%/}"
ENGINE="${KORDEX_CONTAINER_ENGINE:-podman}"
REGISTRY_TLS_VERIFY="${KORDEX_REGISTRY_TLS_VERIFY:-true}"
LOCK_FILE_INPUT="${KORDEX_IMAGE_LOCK_FILE:-$(dirname -- "$BUNDLE_SOURCE")/$(basename -- "$BUNDLE_SOURCE")-image-digests.tsv}"
TRUSTED_VERIFIER_INPUT="${KORDEX_TRUSTED_BUNDLE_VERIFIER:?set path to independently trusted verify-offline-bundle.sh}"

is_in_bundle_source() {
  local candidate="$1"
  if [[ "$BUNDLE_SOURCE" == / ]]; then
    [[ "$candidate" == /* ]]
  else
    [[ "$candidate" == "$BUNDLE_SOURCE" || "$candidate" == "$BUNDLE_SOURCE/"* ]]
  fi
}
require_outside_bundle_source() {
  local candidate="$1" label="$2"
  if is_in_bundle_source "$candidate"; then
    echo "$label must resolve outside the candidate bundle: $candidate" >&2
    return 1
  fi
}

[[ -f "$SCRIPT_PATH" && ! -L "$SCRIPT_PATH" ]] || { echo "push wrapper must resolve to a regular non-symlink file" >&2; exit 2; }
require_outside_bundle_source "$SCRIPT_PATH" "trusted push wrapper"
command -v "$ENGINE" >/dev/null || { echo "container engine not found: $ENGINE" >&2; exit 2; }
case "$REGISTRY_TLS_VERIFY" in
  true|false) ;;
  *) echo "KORDEX_REGISTRY_TLS_VERIFY must be true or false" >&2; exit 2 ;;
esac
if [[ ! "$REGISTRY" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)*$ ]]; then
  echo "registry must be a lowercase host[:port][/path] without a URL scheme or trailing slash" >&2
  exit 2
fi
registry_port="${REGISTRY%%/*}"
if [[ "$registry_port" == *:* ]]; then
  registry_port="${registry_port##*:}"
  if (( 10#$registry_port < 1 || 10#$registry_port > 65535 )); then
    echo "registry port must be between 1 and 65535" >&2
    exit 2
  fi
fi
: "${KORDEX_RELEASE_PUBLIC_KEY:?set path to trusted Ed25519 release public key}"
: "${KORDEX_RELEASE_PRIVATE_KEY:?set path to the protected Ed25519 release private key for signing the mirror lock}"
LOCK_PARENT_INPUT="$(dirname -- "$LOCK_FILE_INPUT")"
LOCK_BASENAME="$(basename -- "$LOCK_FILE_INPUT")"
[[ -n "$LOCK_BASENAME" && "$LOCK_BASENAME" != . && "$LOCK_BASENAME" != .. ]] || {
  echo "image lock path must name a file" >&2; exit 2;
}
[[ -d "$LOCK_PARENT_INPUT" ]] || { echo "image lock parent directory must already exist" >&2; exit 2; }
LOCK_PARENT="$(cd -- "$LOCK_PARENT_INPUT" && pwd -P)"
LOCK_FILE="$LOCK_PARENT/$LOCK_BASENAME"
LOCK_SIGNATURE="${LOCK_FILE}.sig"
require_outside_bundle_source "$LOCK_FILE" "image lock file"
require_outside_bundle_source "$LOCK_SIGNATURE" "image lock signature"
[[ ! -L "$LOCK_FILE" && ! -L "$LOCK_SIGNATURE" ]] || { echo "image lock and signature cannot be symlinks" >&2; exit 2; }
[[ -r "$KORDEX_RELEASE_PRIVATE_KEY" ]] || { echo "release private signing key is not readable" >&2; exit 2; }
[[ -f "$TRUSTED_VERIFIER_INPUT" && -x "$TRUSTED_VERIFIER_INPUT" && ! -L "$TRUSTED_VERIFIER_INPUT" ]] || {
  echo "trusted bundle verifier must be an executable, regular file" >&2; exit 2;
}
TRUSTED_VERIFIER="$(readlink -f -- "$TRUSTED_VERIFIER_INPUT")"
TRUSTED_VERIFIER_DIR="$(cd -- "$(dirname -- "$TRUSTED_VERIFIER")" && pwd -P)"
TRUSTED_VERIFIER="$TRUSTED_VERIFIER_DIR/$(basename -- "$TRUSTED_VERIFIER")"
require_outside_bundle_source "$TRUSTED_VERIFIER" "trusted bundle verifier"
: "${TMPDIR:=/tmp}"
TMP_DIR="$(mktemp -d "$TMPDIR/kordex-offline-push.XXXXXXXX")"
TMP_DIR_ID=""
cleanup_staging_dir() {
  [[ -n "${TMP_DIR:-}" ]] || return 0
  if [[ -z "${TMP_DIR_ID:-}" || -L "$TMP_DIR" || ! -d "$TMP_DIR" ]]; then
    echo "warning: preserving temporary path whose identity cannot be verified: $TMP_DIR" >&2
    return 0
  fi
  local current_id
  current_id="$(python3 -I -c 'import os,sys; s=os.stat(sys.argv[1], follow_symlinks=False); print(f"{s.st_dev}:{s.st_ino}")' "$TMP_DIR")" || {
    echo "warning: preserving temporary path whose identity could not be read: $TMP_DIR" >&2
    return 0
  }
  if [[ "$current_id" != "$TMP_DIR_ID" ]]; then
    echo "warning: preserving temporary path replaced since creation: $TMP_DIR" >&2
    return 0
  fi
  rm -rf -- "$TMP_DIR"
  TMP_DIR=""
}
trap cleanup_staging_dir EXIT
TMP_DIR_ID="$(python3 -I -c 'import os,sys; s=os.stat(sys.argv[1], follow_symlinks=False); print(f"{s.st_dev}:{s.st_ino}")' "$TMP_DIR")" || {
  echo "cannot record private staging directory identity" >&2
  exit 2
}
BUNDLE="$TMP_DIR/bundle"
SNAPSHOT_HELPER="$TRUSTED_VERIFIER_DIR/snapshot_offline_bundle.py"
[[ -f "$SNAPSHOT_HELPER" && -r "$SNAPSHOT_HELPER" && ! -L "$SNAPSHOT_HELPER" ]] || {
  echo "trusted offline snapshot helper must be installed beside the trusted verifier as a regular non-symlink file" >&2; exit 2;
}
SNAPSHOT_HELPER="$(readlink -f -- "$SNAPSHOT_HELPER")"
require_outside_bundle_source "$SNAPSHOT_HELPER" "trusted snapshot helper"
python3 -I "$SNAPSHOT_HELPER" snapshot -- "$BUNDLE_INPUT" "$BUNDLE"
# The verifier must accept the staged-input contract. It validates and checks
# this private snapshot; the mirror reads archives from that same tree rather
# than reopening mutable paths in the original bundle after verification.
"$TRUSTED_VERIFIER" --staged "$BUNDLE" "$KORDEX_RELEASE_PUBLIC_KEY"
python3 -I "$SNAPSHOT_HELPER" validate-staged -- "$BUNDLE"
LOCK_TMP="$(mktemp "${LOCK_FILE}.tmp.XXXXXX")"
SIGNATURE_TMP="$(mktemp "${LOCK_SIGNATURE}.tmp.XXXXXX")"
digest_file=""
manifest_tags=()
cleanup() {
  [[ -z "$digest_file" ]] || rm -f "$digest_file"
  rm -f "$LOCK_TMP"
  rm -f "$SIGNATURE_TMP"
  cleanup_staging_dir
  for manifest_tag in "${manifest_tags[@]}"; do
    "$ENGINE" manifest rm "$manifest_tag" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT
declare -A seen_images=()
while IFS=$'\t' read -r name source; do
  [[ -n "$name" && -n "$source" ]] || continue
  case "$name" in
    control-plane|agent|operator|dashboard|ansible-ee|postgres) ;;
    *) echo "unsupported or malformed image name in bundle: $name" >&2; exit 1 ;;
  esac
  [[ -z "${seen_images[$name]:-}" ]] || { echo "duplicate image in bundle: $name" >&2; exit 1; }
  [[ "$source" =~ ^localhost/kordex/${name}:[A-Za-z0-9._+-]+$ ]] || { echo "invalid local image reference for $name" >&2; exit 1; }
  seen_images[$name]=1
done < "$BUNDLE/images.txt"
for required in control-plane agent operator dashboard ansible-ee postgres; do
  [[ -n "${seen_images[$required]:-}" ]] || { echo "required bundle image is missing: $required" >&2; exit 1; }
done

while IFS=$'\t' read -r name source; do
  [[ -n "$name" && -n "$source" ]] || continue
  archive=""
  case "$name" in
    postgres) archive="$BUNDLE/images/postgres-17-alpine.oci.tar" ;;
    *) tag="${source##*:}"; archive="$BUNDLE/images/${name}-${tag}.oci.tar" ;;
  esac
  [[ -f "$archive" ]] || { echo "missing image archive for $name: $archive" >&2; exit 1; }
  target="$REGISTRY/kordex/$name:${source##*:}"
  local_manifest="localhost/kordex-mirror/${name}:${source##*:}-$$"
  manifest_tags+=("$local_manifest")
  # Load every platform directly from the signed OCI archive. `podman push`
  # has no --all option; manifest create/push is the supported multi-arch path.
  "$ENGINE" manifest create --all "$local_manifest" "oci-archive:$archive"
  digest_file="$(mktemp)"
  "$ENGINE" manifest push --all --digestfile "$digest_file" \
    --tls-verify="$REGISTRY_TLS_VERIFY" "$local_manifest" "docker://$target"
  digest="$(tr -d '\r\n' < "$digest_file")"
  rm -f "$digest_file"
  digest_file=""
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || { echo "registry did not return a valid digest for $target" >&2; exit 1; }
  printf '%s\t%s@%s\n' "$name" "${target%:*}" "$digest" | tee -a "$LOCK_TMP"
done < "$BUNDLE/images.txt"
openssl pkeyutl -sign -rawin -inkey "$KORDEX_RELEASE_PRIVATE_KEY" -in "$LOCK_TMP" -out "$SIGNATURE_TMP"
chmod 0444 "$SIGNATURE_TMP"
mv "$SIGNATURE_TMP" "$LOCK_SIGNATURE"
mv "$LOCK_TMP" "$LOCK_FILE"
cleanup_staging_dir
trap - EXIT

echo "Push complete. Signed registry digest lock written to $LOCK_FILE and $LOCK_SIGNATURE"
