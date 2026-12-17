#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
SCRIPT="$ROOT/scripts/prepare-release-image-build-args.sh"
BASE='registry.example/kordex/ee-base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

# The EE build entrypoint enforces the same canonical grammar before invoking
# the builder. A tagged digest or malformed digest must never reach Podman.
mkdir -p "$TMP/bin"
cat >"$TMP/bin/podman" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${KORDEX_PODMAN_LOG:?}"
EOF
chmod 0555 "$TMP/bin/podman"
for invalid in \
  'registry.example/ee:mutable' \
  'registry.example/ee:tag@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  'registry.example/ee@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  'registry.example//ee@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; do
  if PATH="$TMP/bin:$PATH" KORDEX_PODMAN_LOG="$TMP/build-ee.log" \
    KORDEX_ANSIBLE_EE_BASE="$invalid" KORDEX_ANSIBLE_EE_TAG=localhost/kordex/ee:test \
    KORDEX_ANSIBLE_EE_PLATFORMS=linux/amd64 "$ROOT/integrations/ansible-ee/build-ee.sh" 2>/dev/null; then
    echo "Ansible EE build accepted an invalid base: $invalid" >&2
    exit 1
  fi
done
[[ ! -e "$TMP/build-ee.log" ]]


if KORDEX_ANSIBLE_EE_BASE= bash "$SCRIPT" ansible-ee 2>/dev/null; then
  echo 'missing GitHub output path and EE base were accepted' >&2
  exit 1
fi
if GITHUB_OUTPUT="$TMP/empty" KORDEX_ANSIBLE_EE_BASE= bash "$SCRIPT" ansible-ee 2>/dev/null; then
  echo 'missing EE base was accepted' >&2
  exit 1
fi
for invalid in \
  'registry.example/ee:mutable' \
  'registry.example/ee:tag@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  'registry.example/ee@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  'registry.example//ee@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; do
  if GITHUB_OUTPUT="$TMP/empty" KORDEX_ANSIBLE_EE_BASE="$invalid" bash "$SCRIPT" ansible-ee 2>/dev/null; then
    echo "invalid EE base was accepted: $invalid" >&2
    exit 1
  fi
done
GITHUB_OUTPUT="$TMP/ee" KORDEX_ANSIBLE_EE_BASE="$BASE" bash "$SCRIPT" ansible-ee
grep -Fxq "KORDEX_EE_BASE=$BASE" "$TMP/ee"
grep -Fxq "KORDEX_ACTION_MARKER_VERSION=1" "$TMP/ee"
grep -Fxq "KORDEX_DEBIAN_PLAYBOOK_SHA256=$(sha256sum "$ROOT/integrations/ansible-ee/upgrade-debian.yml" | awk '{print $1}')" "$TMP/ee"
grep -Fxq "KORDEX_DEBIAN_RESTRICTED_PLAYBOOK_SHA256=$(sha256sum "$ROOT/integrations/ansible-ee/upgrade-debian-restricted.yml" | awk '{print $1}')" "$TMP/ee"
grep -Fxq "KORDEX_RHEL_PLAYBOOK_SHA256=$(sha256sum "$ROOT/integrations/ansible-ee/upgrade-rhel.yml" | awk '{print $1}')" "$TMP/ee"
grep -Fxq "KORDEX_REQUIREMENTS_SHA256=$(sha256sum "$ROOT/integrations/ansible-ee/requirements.lock" | awk '{print $1}')" "$TMP/ee"

if GITHUB_OUTPUT="$TMP/pg" KORDEX_POSTGRES_BASE='postgres:17-alpine' bash "$SCRIPT" postgres 2>/dev/null; then
  echo 'mutable PostgreSQL base was accepted' >&2
  exit 1
fi
if GITHUB_OUTPUT="$TMP/pg" KORDEX_POSTGRES_BASE='docker.io/library/postgres:17-alpine@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' bash "$SCRIPT" postgres 2>/dev/null; then
  echo 'tagged PostgreSQL digest reference was accepted' >&2
  exit 1
fi
GITHUB_OUTPUT="$TMP/pg" KORDEX_POSTGRES_BASE='docker.io/library/postgres@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' bash "$SCRIPT" postgres
grep -Fxq 'KORDEX_POSTGRES_BASE=docker.io/library/postgres@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' "$TMP/pg"

GITHUB_OUTPUT="$TMP/other" bash "$SCRIPT" control-plane
grep -Fxq 'args<<KORDEX_BUILD_ARGS' "$TMP/other"
grep -Fxq 'KORDEX_BUILD_ARGS' "$TMP/other"
GITHUB_OUTPUT="$TMP/trust-state" bash "$SCRIPT" trust-state
grep -Fxq 'args<<KORDEX_BUILD_ARGS' "$TMP/trust-state"
grep -Fxq 'KORDEX_BUILD_ARGS' "$TMP/trust-state"
GITHUB_OUTPUT="$TMP/replay-registry" bash "$SCRIPT" replay-registry
grep -Fxq 'args<<KORDEX_BUILD_ARGS' "$TMP/replay-registry"
grep -Fxq 'KORDEX_BUILD_ARGS' "$TMP/replay-registry"
if GITHUB_OUTPUT="$TMP/unknown" bash "$SCRIPT" unknown-component 2>/dev/null; then
  echo 'unknown release image component was accepted' >&2
  exit 1
fi
echo 'release image build-argument checks passed (test-only base references)'
