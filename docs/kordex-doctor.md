# KORDEX Doctor (`scripts/kordex-doctor`)

`kordex-doctor` unifies KORDEX's credential-safe diagnostics
(`scripts/kordex_safe_diag.py`) and installer preflight validation
(`scripts/kordex_install_preflight.py`) into a single read-only CLI.

## Usage

```bash
# Default read-only host + security posture check
./scripts/kordex-doctor

# Fully disconnected / air-gapped check (zero network or live K8s API calls)
./scripts/kordex-doctor --offline --security --preflight --package-dir /path/to/pkg

# Read-only cluster metadata check (never reads Kubernetes Secret data)
./scripts/kordex-doctor --cluster --namespace kordex-system

# Machine-readable JSON + sanitized 0700 support bundle
./scripts/kordex-doctor --offline --security --output json --bundle-dir ./kordex-support-bundle
```

## Safety Guarantees

- **Read-only by default:** never alters firewall rules, rotates credentials,
  deletes Kubernetes objects, or mutates trust state.
- **Credential-safe:** uses allowlisted metadata inspection and redacts sensitive
  patterns before printing or writing support bundles.
- **Disconnected-ready:** `--offline` guarantees zero external network calls.
