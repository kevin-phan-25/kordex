# Secure Diagnostics and Credential Disclosure Prevention

The extracted Community installer includes these reviewed tools under
`tools/` (including `tools/lib/safe-diag.sh`) and this guide under `docs/`.
Their contents are covered by `SHA256SUMS` and `release-manifest.json`. In a
source checkout, the tools are under `scripts/`.

KORDEX provides reusable, dependency-free diagnostic helpers to prevent
accidental credential disclosure during local development, CI, qualification,
and customer-support workflows.

## Tools

- `scripts/kordex-safe-diag` (`scripts/kordex_safe_diag.py`):
  - `k8s-inspect`: explicit metadata-only allowlist inspection for Kubernetes
    resources. For `Secret` objects, `.data`, `.stringData`, and
    all labels and annotations are omitted; only fixed metadata fields, `type`,
    `immutable`, `dataKeys`, and decoded byte lengths are returned. For
    `ConfigMap` objects, data values are omitted and only keys and byte lengths
    are returned. For `Pod`, `Deployment`, `StatefulSet`, and `DaemonSet`,
    inline `env[].value` fields are omitted from output while `env[].name` and
    `valueFrom` references remain visible. Free-form condition, container-state,
    and Event messages are omitted. Unknown resource kinds fail closed to
    fixed metadata fields and metadata key names only.
  - `sanitize`: scrubs PEM private keys, Bearer and Basic auth headers, JWTs,
    `Cookie`/`Set-Cookie` headers, database DSN passwords, Docker/OCI registry
    `auth` fields, sensitive headers (`CF-Access-Client-Secret`,
    `X-Kordex-Enrollment-Token`), sensitive `KEY=VALUE` assignments, and
    base64-encoded credential blobs.
  - `run`: executes a command without shell interpolation (`shell=False`),
    strips `BASH_XTRACEFD`, and emits structured JSON with sanitized `argv`,
    `stdout`, and `stderr`.
- `scripts/lib/safe-diag.sh`:
  - `kordex_with_trace_disabled <cmd...>`: temporarily disables `set -x` /
    `set -v` around credential-handling commands and restores the caller's exact
    shell flags afterward.
  - `kordex_mktemp_secret_file` / `kordex_mktemp_secret_dir`: creates `0600`
    files and `0700` directories under `umask 0077`.
  - `kordex_kubectl_safe_inspect` / `kordex_sanitize_stream`: shell wrappers
    around `kordex_safe_diag.py`.

## Usage Examples

```bash
# Inspect Secrets safely (metadata + key names/sizes only, never values):
tools/kordex-safe-diag k8s-inspect -n kordex-system --resource secrets

# Pipe kubectl JSON directly into allowlisted inspection:
kubectl -n kordex-system get pods -o json | tools/kordex-safe-diag k8s-inspect

# Run a diagnostic command with sanitized JSON output:
tools/kordex-safe-diag run -- kubectl -n kordex-system get events

# Protect sensitive shell steps from `set -x` trace leaks:
source tools/lib/safe-diag.sh
kordex_with_trace_disabled curl -sS --config "$curl_cfg_0600" https://hub.example/healthz
```

## Residual Limitations

Application-level redaction and shell trace guards are defense-in-depth
controls, **not** a complete containment boundary:

1. Arbitrary shell commands run outside these helpers (such as
   `kubectl get secret -o yaml`, `env`, `printenv`, or `cat` on secret files)
   can still print raw credentials directly to a terminal or log file.
2. Pattern-based redaction cannot detect arbitrary high-entropy unstructured
   secrets that lack recognizable framing, key names, or encoding markers unless
   explicitly supplied via `extra_secrets`. The `sanitize` and `run` commands
   use pattern-based redaction and are not safe for arbitrary credential-bearing
   commands or unstructured outputs.
3. Passing credentials in command-line arguments (`argv`) exposes them to
   same-host process listings (`/proc/<pid>/cmdline`); always pass secrets via
   stdin, file descriptors, or mode-`0600` files.
4. Enforce Kubernetes RBAC least privilege so diagnostic identities cannot read
   `Secret` objects where only metadata or workload status is required.
