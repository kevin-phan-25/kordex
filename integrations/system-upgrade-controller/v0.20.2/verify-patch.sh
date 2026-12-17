#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_dir=${SUC_SOURCE_DIR:-}
if [ -z "$source_dir" ] || ! git -C "$source_dir" rev-parse --show-toplevel >/dev/null 2>&1; then
	printf '%s\n' 'Set SUC_SOURCE_DIR to a clean SUC v0.20.2 source checkout.' >&2
	exit 2
fi
expected=96eced818739186f46a0ce1e343fe0aed6d499c7
actual=$(git -C "$source_dir" rev-parse HEAD)
if [ "$actual" != "$expected" ]; then
	printf 'SUC source SHA mismatch: got %s, want %s\n' "$actual" "$expected" >&2
	exit 1
fi
if [ -n "$(git -C "$source_dir" status --porcelain)" ]; then
	printf '%s\n' 'SUC source checkout must be clean before applying the compatibility patch.' >&2
	exit 1
fi
for patch_file in \
	"$here/patches/0001-kubernetes-label-safe-version.patch" \
	"$here/patches/0002-disable-runtime-crd-registration.patch"; do
	git -C "$source_dir" apply --check "$patch_file"
	git -C "$source_dir" apply "$patch_file"
done
(
	cd "$source_dir"
	(cd pkg/apis && go test ./upgrade.cattle.io)
	go test ./pkg/upgrade/job ./pkg/upgrade
)
