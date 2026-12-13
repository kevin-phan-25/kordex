#!/usr/bin/env bash
# KORDEX P0 secure shell diagnostic helpers.
# Source this file from qualification or deployment scripts:
#   source scripts/lib/safe-diag.sh

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  echo "safe-diag.sh must be sourced into the calling shell" >&2
  exit 2
fi

_KORDEX_SAFE_DIAG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Execute a command with bash xtrace (-x) and verbose (-v) temporarily disabled,
# restoring exact prior shell flags on return. Prevents accidental credential
# exposure in CI/qualification logs when callers enable `set -x`.
# IMPORTANT: Pass a 0600 secret file path (never a raw secret value) in argv,
# because bash traces the outer call line before entering this function.
kordex_with_trace_disabled() (
  # A subshell keeps the caller's exact flags and preserves errexit inside a
  # wrapped shell function. Do not put the wrapped function in an `||` list.
  set +x +v
  "$@"
)

# Create a mode-0600 temporary file for credentials or sensitive payloads.
kordex_mktemp_secret_file() {
  local prefix="${1:-kordex-secret}"
  local base f
  [[ "$prefix" =~ ^[A-Za-z0-9._-]{1,64}$ && "$prefix" != *..* ]] || return 2
  base="${TMPDIR:-/tmp}"
  base="$(cd -- "$base" && pwd -P)" || return 1
  f="$(umask 0077; mktemp -- "${base%/}/${prefix}.XXXXXXXXXX")" || return 1
  chmod 0600 -- "$f" || { rm -f -- "$f"; return 1; }
  printf '%s\n' "$f"
}

# Create a mode-0700 temporary directory for sensitive staging.
kordex_mktemp_secret_dir() {
  local prefix="${1:-kordex-secret-dir}"
  local base d
  [[ "$prefix" =~ ^[A-Za-z0-9._-]{1,64}$ && "$prefix" != *..* ]] || return 2
  base="${TMPDIR:-/tmp}"
  base="$(cd -- "$base" && pwd -P)" || return 1
  d="$(umask 0077; mktemp -d -- "${base%/}/${prefix}.XXXXXXXXXX")" || return 1
  chmod 0700 -- "$d" || { rmdir -- "$d" 2>/dev/null || true; return 1; }
  printf '%s\n' "$d"
}

# Sanitize stdin through kordex-safe-diag so diagnostic logs never contain
# raw credentials, tokens, private keys, or base64 secret payloads.
kordex_sanitize_stream() {
  python3 "${_KORDEX_SAFE_DIAG_DIR}/kordex_safe_diag.py" sanitize "$@"
}

# Allowlist-inspect a Kubernetes resource (Secrets emit metadata + key names only).
kordex_kubectl_safe_inspect() {
  kordex_with_trace_disabled python3 "${_KORDEX_SAFE_DIAG_DIR}/kordex_safe_diag.py" k8s-inspect "$@"
}
