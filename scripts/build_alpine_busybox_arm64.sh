#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 OUTPUT_DIRECTORY (requires a native AArch64 host and Docker)" >&2
  exit 2
fi
if [[ "$(uname -m)" != aarch64 ]]; then
  echo "A native AArch64 runner is required; cross-emulated package builds are not accepted" >&2
  exit 2
fi
command -v docker >/dev/null || { echo "Docker is required" >&2; exit 2; }

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
# shellcheck source=../integrations/alpine-busybox/source.lock
source "$ROOT/integrations/alpine-busybox/source.lock"
OUTPUT="$(mkdir -p "$1" && cd "$1" && pwd -P)"
chmod 0777 "$OUTPUT"

docker run --rm --interactive --pull=always --platform linux/arm64 \
  --volume "$OUTPUT:/out" \
  --env APORTS_REPOSITORY="$APORTS_REPOSITORY" \
  --env APORTS_COMMIT="$APORTS_COMMIT" \
  --env APKBUILD_SHA256="$APKBUILD_SHA256" \
  --env BUSYBOX_VERSION="$BUSYBOX_VERSION" \
  --env BUSYBOX_PATCH_SHA512="$BUSYBOX_PATCH_SHA512" \
  --env BUILDER_IMAGE="$BUILDER_IMAGE" \
  "$BUILDER_IMAGE" /bin/sh -s <<'BUILDER'
set -eu
test "$(uname -m)" = aarch64
repo="$HOME/aports"
git clone --filter=blob:none --no-checkout "$APORTS_REPOSITORY" "$repo"
git -C "$repo" fetch --depth=1 origin "$APORTS_COMMIT"
git -C "$repo" checkout --detach "$APORTS_COMMIT"
test "$(git -C "$repo" rev-parse HEAD)" = "$APORTS_COMMIT"
apkbuild="$repo/main/busybox/APKBUILD"
test "$(sha256sum "$apkbuild" | cut -d' ' -f1)" = "$APKBUILD_SHA256"
grep -Fq "pkgrel=13" "$apkbuild"
grep -Fq "0045-wget-fix-heap-overflow-on-FTP-resume-past-reported-file-size.patch" "$apkbuild"
grep -Fq "$BUSYBOX_PATCH_SHA512" "$apkbuild"
export PACKAGER='KORDEX CI source build <build@kordex.invalid>'
cd "$repo/main/busybox"
abuild-keygen -a -i -n
abuild -r
packages="$HOME/packages"
for name in busybox busybox-binsh ssl_client; do
  package="$(find "$packages" -type f -name "$name-$BUSYBOX_VERSION.apk" -print -quit)"
  test -n "$package"
  metadata="$(tar -xzOf "$package" .PKGINFO)"
  printf '%s\n' "$metadata" | grep -Fx "pkgname = $name"
  printf '%s\n' "$metadata" | grep -Fx "pkgver = $BUSYBOX_VERSION"
  case "$name" in
    busybox-binsh) printf '%s\n' "$metadata" | grep -Fx 'arch = noarch' ;;
    *) printf '%s\n' "$metadata" | grep -Fx 'arch = aarch64' ;;
  esac
  cp "$package" /out/
done
public_key="$(find "$HOME/.abuild" -maxdepth 1 -type f -name '*.rsa.pub' -print -quit)"
test -n "$public_key"
test "$(find "$HOME/.abuild" -maxdepth 1 -type f -name '*.rsa.pub' | wc -l)" -eq 1
cp "$public_key" /out/
cat > /out/BUILD-METADATA <<EOF
aports_commit=$APORTS_COMMIT
apkbuild_sha256=$APKBUILD_SHA256
busybox_version=$BUSYBOX_VERSION
busybox_patch_sha512=$BUSYBOX_PATCH_SHA512
builder_image=$BUILDER_IMAGE
architecture=aarch64
EOF
cd /out
sha256sum busybox-*.apk ssl_client-*.apk *.rsa.pub > SHA256SUMS
chmod 0444 busybox-*.apk ssl_client-*.apk *.rsa.pub BUILD-METADATA SHA256SUMS
BUILDER

[[ -s "$OUTPUT/BUILD-METADATA" && -s "$OUTPUT/SHA256SUMS" ]]
(
  cd "$OUTPUT"
  sha256sum -c SHA256SUMS
  test "$(find . -maxdepth 1 -type f -name 'busybox-*.apk' | wc -l)" -eq 2
  test "$(find . -maxdepth 1 -type f -name 'ssl_client-*.apk' | wc -l)" -eq 1
  test "$(find . -maxdepth 1 -type f -name '*.rsa.pub' | wc -l)" -eq 1
)
