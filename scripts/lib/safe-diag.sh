#!/usr/bin/env bash
# KORDEX P0 secure shell diagnostic helpers.
# Source this file from qualification or deployment scripts:
#   source scripts/lib/safe-diag.sh

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  echo "scripts/lib/safe-diag.sh must be sourced, not executed directly" >&2
  exit 2
fi

_KORDEX_SAFE_DIAG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Execute a command with bash xtrace (-x) and verbose (-v) temporarily disabled,
# restoring exact prior shell flags on return. Prevents accidental credential
# exposure in CI/qualification logs when callers enable `set -x`.
# IMPORTANT: Pass a 0600 secret file path (never a raw secret value) in argv,
# because bash traces the outer call line before entering this function.
kordex_with_trace_disabled() {
  local had_x=0 had_v=0 rc=0
  [[ $- == *x* ]] && had_x=1
  [[ $- == *v* ]] && had_v=1
  { set +x +v; } 2>/dev/null
  "$@" || rc=$?
  (( had_x )) && set -x
  (( had_v )) && set -v
  return "$rc"
}

# Create a mode-0600 temporary file for credentials or sensitive payloads.
kordex_mktemp_secret_file() {
  local prefix="${1:-kordex-secret}"
  local old_umask f
  old_umask="$(umask)"
  umask 0077
  f="$(mktemp "/tmp/${prefix}.XXXXXXXXXX")"
  chmod 0600 "$f"
  umask "$old_umask"
  printf '%s\n' "$f"
}

# Create a mode-0700 temporary directory for sensitive staging.
kordex_mktemp_secret_dir() {
  local prefix="${1:-kordex-secret-dir}"
  local old_umask d
  old_umask="$(umask)"
  umask 0077
  d="$(mktemp -d "/tmp/${prefix}.XXXXXXXXXX")"
  chmod 0700 "$d"
  umask "$old_umask"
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
