#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
TMP_ROOT="$(mktemp -d)"
TMP="$TMP_ROOT/test workspace"
mkdir -p "$TMP"
trap 'rm -rf -- "$TMP_ROOT"' EXIT
BUNDLE="$TMP/bundle"
mkdir -p "$TMP/bin" "$BUNDLE/scripts" "$BUNDLE/images"
printf 'linux/amd64,linux/arm64\n' > "$BUNDLE/images/platforms.txt"
openssl genpkey -algorithm ED25519 -out "$TMP/release-private.pem"
openssl pkey -in "$TMP/release-private.pem" -pubout -out "$TMP/release-public.pem"
cat > "$TMP/trusted-verifier.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --staged && $# -eq 3 ]]; then
  [[ -d "$2" && -r "$3" ]]
  if [[ -n "${VERIFIER_MARKER:-}" ]]; then
    printf 'trusted verifier invoked\n' > "$VERIFIER_MARKER"
  fi
  if [[ "${FAKE_MUTATE_SOURCE:-}" == 1 ]]; then
    printf 'changed after snapshot\n' >> "$SOURCE_BUNDLE/images/agent-0.8.0.oci.tar"
    printf 'tampered\tlocalhost/kordex/agent:evil\n' >> "$SOURCE_BUNDLE/images.txt"
  fi
  if [[ "${FAKE_REPLACE_STAGE_ROOT:-}" == 1 ]]; then
    stage_parent="${2%/*}"
    mv -- "$stage_parent" "${stage_parent}.displaced"
    mkdir -m 700 -- "$stage_parent"
    printf 'preserve replaced stage root\n' > "$stage_parent/unrelated-sentinel"
    printf '%s' "$stage_parent" > "$FAKE_REPLACEMENT_MARKER"
  fi
else
  [[ $# -eq 2 && -d "$1" && -r "$2" ]]
fi
EOF
chmod +x "$TMP/trusted-verifier.sh"
cp "$ROOT/scripts/snapshot_offline_bundle.py" "$TMP/snapshot_offline_bundle.py"
export KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh"
cp "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE/scripts/"
cat > "$BUNDLE/scripts/verify-offline-bundle.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exit 0
EOF
chmod +x "$BUNDLE/scripts/verify-offline-bundle.sh"
cat > "$BUNDLE/scripts/snapshot_offline_bundle.py" <<EOF
from pathlib import Path
Path("$TMP/untrusted-helper-ran").write_text("candidate helper executed", encoding="ascii")
raise SystemExit(91)
EOF
cat > "$BUNDLE/images.txt" <<'EOF'
control-plane	localhost/kordex/control-plane:0.8.0
agent	localhost/kordex/agent:0.8.0
operator	localhost/kordex/operator:0.8.0
dashboard	localhost/kordex/dashboard:0.8.0
ansible-ee	localhost/kordex/ansible-ee:0.8.0
postgres	localhost/kordex/postgres:17-alpine
EOF
for image in control-plane agent operator dashboard ansible-ee postgres; do
  case "$image" in
    postgres) archive="$BUNDLE/images/postgres-17-alpine.oci.tar" ;;
    *) archive="$BUNDLE/images/${image}-0.8.0.oci.tar" ;;
  esac
  printf 'fixture OCI archive bytes for %s\n' "$image" > "$archive"
done
mkdir -p "$BUNDLE/embedded-tools" "$BUNDLE/embedded-locks"
cat > "$BUNDLE/embedded-tools/verify.sh" <<EOF
#!/usr/bin/env bash
printf 'candidate verifier executed\n' > "$TMP/untrusted-verifier-ran"
exit 0
EOF
chmod +x "$BUNDLE/embedded-tools/verify.sh"
ln -s "$BUNDLE/embedded-tools" "$TMP/verifier-alias"
ln -s "$BUNDLE/embedded-locks" "$TMP/lock-alias"
resign_bundle() {
  (
    cd "$BUNDLE"
    find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig -printf '%P\n' \
      | LC_ALL=C sort \
      | while IFS= read -r path; do sha256sum -- "$path"; done > SHA256SUMS
    openssl pkeyutl -sign -rawin -inkey "$TMP/release-private.pem" \
      -in SHA256SUMS -out SHA256SUMS.sig
  )
}
resign_bundle
export SOURCE_BUNDLE="$BUNDLE"
cat > "$TMP/bin/podman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  manifest)
    printf '%s\n' "$*" >> "${FAKE_PODMAN_LOG:-/dev/null}"
    case "$2" in
      create)
        [[ "$3" == --all && "$5" == oci-archive:* ]] || exit 10
        archive="${5#oci-archive:}"
        printf 'archive-path=%s\n' "$archive" >> "${FAKE_PODMAN_LOG:-/dev/null}"
        sha256sum -- "$archive" >> "${FAKE_PODMAN_LOG:-/dev/null}"
        ;;
      push)
        [[ "$3" == --all && "$4" == --digestfile && "$6" == --tls-verify=true && "$8" == docker://* ]] || exit 10
        if [[ "${FAIL_PUSH:-}" == 1 ]]; then exit 11; fi
        case "$8" in
          */agent:*) digest_number=1 ;;
          */operator:*) digest_number=2 ;;
          */control-plane:*) digest_number=3 ;;
          */dashboard:*) digest_number=4 ;;
          */ansible-ee:*) digest_number=5 ;;
          */postgres:*) digest_number=6 ;;
          */trust-state:*) digest_number=7 ;;
          *) exit 13 ;;
        esac
        printf 'sha256:%064d\n' "$digest_number" > "$5"
        ;;
      rm) ;;
      *) exit 12 ;;
    esac
    ;;
  *) exit 12 ;;
esac
EOF
chmod +x "$TMP/bin/podman"
LOCK="$TMP/image-digests.tsv"
printf 'previous-complete-lock\n' > "$LOCK"
openssl pkeyutl -sign -rawin -inkey "$TMP/release-private.pem" -in "$LOCK" -out "$LOCK.sig"
cp "$BUNDLE/images.txt" "$TMP/complete-images.txt"
for invalid_registry in 'https://registry.example/platform' 'registry..example/platform' 'registry.example:65536/platform' 'registry.example/platform;bad'; do
  if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY=/dev/null KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
    KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
    "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" "$invalid_registry" >/dev/null 2>&1; then
    echo "expected invalid registry reference to be rejected: $invalid_registry" >&2
    exit 1
  fi
done
[[ "$(cat "$LOCK")" == previous-complete-lock ]]
[[ ! -f "$TMP/podman.log" ]]

if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" \
  KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" \
  KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$BUNDLE/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example/platform \
  >"$TMP/candidate-wrapper.log" 2>&1; then
  echo 'push wrapper located in candidate bundle was accepted' >&2
  exit 1
fi
grep -Fq 'trusted push wrapper must resolve outside the candidate bundle' "$TMP/candidate-wrapper.log"
[[ ! -f "$TMP/untrusted-helper-ran" ]]

if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" \
  KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" \
  KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/verifier-alias/verify.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example/platform \
  >"$TMP/verifier-alias.log" 2>&1; then
  echo 'verifier reached through a symlinked ancestor into the bundle was accepted' >&2
  exit 1
fi
grep -Fq 'trusted bundle verifier must resolve outside the candidate bundle' "$TMP/verifier-alias.log"
[[ ! -f "$TMP/untrusted-verifier-ran" ]]
[[ ! -f "$TMP/podman.log" ]]

if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" \
  KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" \
  KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$TMP/lock-alias/image-digests.tsv" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example/platform \
  >"$TMP/lock-alias.log" 2>&1; then
  echo 'image lock reached through a symlinked ancestor into the bundle was accepted' >&2
  exit 1
fi
grep -Fq 'image lock file must resolve outside the candidate bundle' "$TMP/lock-alias.log"
[[ ! -f "$BUNDLE/embedded-locks/image-digests.tsv" ]]
[[ ! -f "$BUNDLE/embedded-locks/image-digests.tsv.sig" ]]
[[ ! -f "$TMP/podman.log" ]]
rmdir "$BUNDLE/embedded-locks"

ln -s "$BUNDLE" "$TMP/bundle-link"
if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY=/dev/null KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$TMP/bundle-link/" registry.example/platform >/dev/null 2>&1; then
  echo 'mirror helper accepted a symlinked bundle root' >&2
  exit 1
fi
[[ ! -f "$TMP/podman.log" ]]

cp -a "$BUNDLE" "$TMP/-dash-bundle"
(
  cd -- "$TMP"
  PATH="$TMP/bin:$PATH" TMPDIR="$TMP" KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" \
    KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" \
    KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
    KORDEX_IMAGE_LOCK_FILE="$TMP/dash-image-digests.tsv" \
    FAKE_PODMAN_LOG="$TMP/podman.log" \
    "$ROOT/scripts/push-offline-bundle.sh" -dash-bundle registry.example/platform >/dev/null
)
[[ "$(wc -l < "$TMP/dash-image-digests.tsv")" -eq 6 ]]
[[ -s "$TMP/dash-image-digests.tsv.sig" ]]
rm -f "$TMP/podman.log" "$TMP/dash-image-digests.tsv" "$TMP/dash-image-digests.tsv.sig"

if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" \
  KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" \
  KORDEX_TRUSTED_BUNDLE_VERIFIER="$BUNDLE/scripts/verify-offline-bundle.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example/platform >/dev/null 2>&1; then
  echo 'mirror helper accepted a verifier from inside the bundle' >&2
  exit 1
fi
[[ ! -f "$TMP/podman.log" ]]

rm -f "$TMP/podman.log"
if PATH="$TMP/bin:$PATH" FAKE_REPLACE_STAGE_ROOT=1 FAKE_REPLACEMENT_MARKER="$TMP/replacement-path" \
  KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" \
  KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" KORDEX_IMAGE_LOCK_FILE="$LOCK" \
  FAKE_PODMAN_LOG="$TMP/podman.log" "$ROOT/scripts/push-offline-bundle.sh" \
  "$BUNDLE" registry.example/platform >"$TMP/replaced-stage.log" 2>&1; then
  echo 'mirror helper accepted a staging root replaced after verification' >&2
  exit 1
fi
REPLACED_STAGE_PARENT="$(cat "$TMP/replacement-path")"
[[ "$(cat "$REPLACED_STAGE_PARENT/unrelated-sentinel")" == 'preserve replaced stage root' ]]
grep -Fq 'preserving temporary path replaced since creation' "$TMP/replaced-stage.log"
[[ ! -f "$TMP/podman.log" ]]

if PATH="$TMP/bin:$PATH" KORDEX_REGISTRY_TLS_VERIFY=maybe KORDEX_RELEASE_PUBLIC_KEY=/dev/null KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example/platform >/dev/null 2>&1; then
  echo 'invalid registry TLS setting was accepted' >&2
  exit 1
fi
[[ ! -f "$TMP/podman.log" ]]

printf 'agent\tlocalhost/kordex/agent:0.8.0\n' > "$BUNDLE/images.txt"
resign_bundle
if PATH="$TMP/bin:$PATH" KORDEX_RELEASE_PUBLIC_KEY=/dev/null KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example/platform >/dev/null 2>&1; then
  echo "expected incomplete bundle image inventory to be rejected" >&2
  exit 1
fi
[[ "$(cat "$LOCK")" == previous-complete-lock ]]
[[ ! -f "$TMP/podman.log" ]]
cp "$TMP/complete-images.txt" "$BUNDLE/images.txt"
resign_bundle

if PATH="$TMP/bin:$PATH" FAIL_PUSH=1 KORDEX_RELEASE_PUBLIC_KEY=/dev/null KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" "$ROOT/scripts/push-offline-bundle.sh" \
  "$BUNDLE" registry.example/platform >/dev/null 2>&1; then
  echo "expected injected registry push failure" >&2
  exit 1
fi
[[ "$(cat "$LOCK")" == previous-complete-lock ]]
openssl pkeyutl -verify -pubin -inkey "$TMP/release-public.pem" -rawin -in "$LOCK" -sigfile "$LOCK.sig" >/dev/null
if compgen -G "$LOCK.tmp.*" >/dev/null; then
  echo "partial image lock temporary file was not cleaned up" >&2
  exit 1
fi

rm -f "$TMP/podman.log" "$TMP/verifier-used"
expected_agent_digest="$(printf 'fixture OCI archive bytes for agent\n' | sha256sum | cut -d' ' -f1)"
PATH="$TMP/bin:$PATH" TMPDIR="$TMP" FAKE_MUTATE_SOURCE=1 KORDEX_RELEASE_PUBLIC_KEY=/dev/null KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" VERIFIER_MARKER="$TMP/verifier-used" "$ROOT/scripts/push-offline-bundle.sh" \
  "$BUNDLE" registry.example:5443/platform >/dev/null
[[ "$(wc -l < "$LOCK")" -eq 6 ]]
grep -Fqx 'trusted verifier invoked' "$TMP/verifier-used"
[[ ! -e "$TMP/untrusted-helper-ran" ]]
staged_agent_archive="$(sed -n 's/^archive-path=//p' "$TMP/podman.log" | grep '/images/agent-0.8.0.oci.tar$')"
[[ "$staged_agent_archive" == "$TMP"/kordex-offline-push.*/bundle/images/agent-0.8.0.oci.tar ]]
expected_agent_hash_line="$(printf '%s  %s' "$expected_agent_digest" "$staged_agent_archive")"
grep -Fxq -- "$expected_agent_hash_line" "$TMP/podman.log"
if grep -Fq -- "$BUNDLE/images/" "$TMP/podman.log"; then
  echo 'container engine consumed an OCI archive from the mutable source bundle' >&2
  exit 1
fi
grep -Fq 'changed after snapshot' "$BUNDLE/images/agent-0.8.0.oci.tar"
grep -Fq $'tampered\tlocalhost/kordex/agent:evil' "$BUNDLE/images.txt"
grep -Fq 'manifest create --all ' "$TMP/podman.log"
grep -Fq 'manifest push --all --digestfile ' "$TMP/podman.log"
for image in agent operator control-plane dashboard ansible-ee postgres; do
  case "$image" in
    agent) digest_number=1 ;;
    operator) digest_number=2 ;;
    control-plane) digest_number=3 ;;
    dashboard) digest_number=4 ;;
    ansible-ee) digest_number=5 ;;
    postgres) digest_number=6 ;;
  esac
  expected_lock_row="$(printf '%s\t%s@sha256:%s' "$image" "registry.example:5443/platform/kordex/$image" "$(printf '%064d' "$digest_number")")"
  grep -Fxq "$expected_lock_row" "$LOCK"
done
openssl pkeyutl -verify -pubin -inkey "$TMP/release-public.pem" -rawin -in "$LOCK" -sigfile "$LOCK.sig" >/dev/null

# Restore the source bundle after the staged-consumer race check so subsequent
# offline configuration tests receive a valid, signed bundle fixture.
printf 'fixture OCI archive bytes for agent\n' > "$BUNDLE/images/agent-0.8.0.oci.tar"
cp "$TMP/complete-images.txt" "$BUNDLE/images.txt"
mkdir -p "$BUNDLE/images/supporting/trust-state"
printf 'test-only supporting trust-state OCI archive bytes\n' > "$BUNDLE/images/supporting/trust-state/trust-state.oci.tar"
support_archive_sha="$(sha256sum "$BUNDLE/images/supporting/trust-state/trust-state.oci.tar" | awk '{print $1}')"
printf 'trust-state\tghcr.io/kevin-phan-25/kordex-trust-state@sha256:%064d\timages/supporting/trust-state/trust-state.oci.tar\t%s\n' 8 "$support_archive_sha" \
  > "$BUNDLE/supporting-images.tsv"
resign_bundle
rm -f "$TMP/podman.log"
PATH="$TMP/bin:$PATH" TMPDIR="$TMP" KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" \
  KORDEX_RELEASE_PRIVATE_KEY="$TMP/release-private.pem" KORDEX_TRUSTED_BUNDLE_VERIFIER="$TMP/trusted-verifier.sh" \
  KORDEX_IMAGE_LOCK_FILE="$LOCK" FAKE_PODMAN_LOG="$TMP/podman.log" \
  "$ROOT/scripts/push-offline-bundle.sh" "$BUNDLE" registry.example:5443/platform >/dev/null
[[ "$(wc -l < "$LOCK")" -eq 6 ]]
[[ "$(wc -l < "$LOCK.supporting.tsv")" -eq 1 ]]
grep -Fxq $'trust-state\tregistry.example:5443/platform/kordex/trust-state@sha256:'"$(printf '%064d' 7)" "$LOCK.supporting.tsv"
openssl pkeyutl -verify -pubin -inkey "$TMP/release-public.pem" -rawin -in "$LOCK.supporting.tsv" \
  -sigfile "$LOCK.supporting.tsv.sig" >/dev/null
grep -Fq 'manifest create --all localhost/kordex-mirror/trust-state:' "$TMP/podman.log"
grep -E -q 'oci-archive:.*/kordex-offline-push\.[^/]*/bundle/images/supporting/trust-state/trust-state\.oci\.tar' "$TMP/podman.log"
if grep -Fq -- "$BUNDLE/images/supporting/" "$TMP/podman.log"; then
  echo 'container engine consumed the supporting image from the mutable source bundle' >&2
  exit 1
fi
rm -f "$TMP/podman.log"

# Exercise the actual handoff from the digest emitted by the mirror push into
# both installation paths. The same per-image registry digest must survive
# unchanged into Kustomize image refs, Helm values, and the EE allowlist.
mkdir -p "$BUNDLE/manifests" "$BUNDLE/charts"
cp -a "$ROOT/deployments/kustomize" "$BUNDLE/manifests/"
printf '{"keys":[]}\n' > "$TMP/keys.json"
for chart in agent operator control-plane dashboard; do
  : > "$BUNDLE/charts/kordex-$chart-0.8.0.tgz"
done
resign_bundle
KUSTOMIZE_OUT="$TMP/configured-kustomize"
HELM_OUT="$TMP/configured-helm"
TEST_CLUSTER_ID=733ff86d-5dd0-4ad9-8476-0910f9eac046
KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" "$ROOT/scripts/configure-offline-kustomize.sh" \
  "$BUNDLE" "$LOCK" "$TEST_CLUSTER_ID" https://hub.dc.example "$TMP/keys.json" "$KUSTOMIZE_OUT" >/dev/null
KORDEX_RELEASE_PUBLIC_KEY="$TMP/release-public.pem" "$ROOT/scripts/configure-offline-helm.sh" \
  "$BUNDLE" "$LOCK" "$HELM_OUT" >/dev/null
grep -Fq "clusterID: $TEST_CLUSTER_ID" "$KUSTOMIZE_OUT/overlays/self-managed/agent-settings.patch.yaml"
grep -Fq "managedClusterID: $TEST_CLUSTER_ID" "$KUSTOMIZE_OUT/overlays/self-managed/agent-settings.patch.yaml"
for image in agent operator; do
  case "$image" in agent) digest_number=1 ;; operator) digest_number=2 ;; esac
  digest="sha256:$(printf '%064d' "$digest_number")"
  grep -Fq "newName: registry.example:5443/platform/kordex/$image" \
    "$KUSTOMIZE_OUT/overlays/self-managed/kustomization.yaml" || {
      cat "$LOCK" >&2; cat "$KUSTOMIZE_OUT/overlays/self-managed/kustomization.yaml" >&2; exit 1;
    }
  grep -Fq "digest: $digest" "$KUSTOMIZE_OUT/overlays/self-managed/kustomization.yaml"
  grep -Fq "repository: registry.example:5443/platform/kordex/$image" "$HELM_OUT/kordex-$image-images.yaml"
  grep -Fq "digest: $digest" "$HELM_OUT/kordex-$image-images.yaml"
done
for image in control-plane dashboard; do
  case "$image" in control-plane) digest_number=3 ;; dashboard) digest_number=4 ;; esac
  digest="sha256:$(printf '%064d' "$digest_number")"
  grep -Fq "repository: registry.example:5443/platform/kordex/$image" "$HELM_OUT/kordex-$image-images.yaml"
  grep -Fq "digest: $digest" "$HELM_OUT/kordex-$image-images.yaml"
done
grep -Fq 'registry.example:5443/platform/kordex/ansible-ee@sha256:'"$(printf '%064d' 5)" \
  "$KUSTOMIZE_OUT/overlays/self-managed/operator-settings.patch.yaml"
grep -Fq 'registry.example:5443/platform/kordex/ansible-ee@sha256:'"$(printf '%064d' 5)" \
  "$HELM_OUT/kordex-operator-images.yaml"
grep -Fq 'repository: registry.example:5443/platform/kordex/trust-state' "$HELM_OUT/kordex-trust-state-images.yaml"
support_digest="sha256:$(printf '%064d' 7)"
grep -Fq "digest: $support_digest" "$HELM_OUT/kordex-trust-state-images.yaml"
grep -Fq 'name: kordex-registry' "$HELM_OUT/kordex-trust-state-images.yaml"
grep -Fq 'newName: registry.example:5443/platform/kordex/trust-state' \
  "$KUSTOMIZE_OUT/overlays/trust-state-supporting/kustomization.yaml"
grep -Fq "digest: $support_digest" "$KUSTOMIZE_OUT/overlays/trust-state-supporting/kustomization.yaml"
kubectl kustomize "$KUSTOMIZE_OUT/overlays/trust-state-supporting" > "$TMP/trust-state-rendered.yaml"
grep -Fq "image: registry.example:5443/platform/kordex/trust-state@$support_digest" "$TMP/trust-state-rendered.yaml"
cp "$LOCK" "$TMP/tampered-lock.tsv"
printf 'tampered\n' >> "$TMP/tampered-lock.tsv"
if "$ROOT/scripts/verify-image-lock.sh" "$TMP/tampered-lock.tsv" "$LOCK.sig" "$TMP/release-public.pem" >/dev/null 2>&1; then
  echo 'tampered mirror image lock was accepted' >&2
  exit 1
fi
echo "offline image mirror lock tests passed"
