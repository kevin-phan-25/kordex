# KORDEX Installer Preflight and Artifact Validation

The extracted Community installer provides `tools/kordex-install-preflight`.
In a source checkout, the equivalent wrapper is
`scripts/kordex-install-preflight`. The package carries the Python
implementation and checksums both files through `SHA256SUMS` and
`release-manifest.json`.

`tools/kordex-install-preflight` validates KORDEX customer packages, overlays,
TLS certificates, enrollment/Lease state, and live infrastructure prerequisites
before workloads are deployed.

## Modes

### 1. Offline Static Validation (`static`)

Requires no network access or Kubernetes API connectivity. Validates:

- **Artifact integrity:** either the legacy/custom `manifest.json` or official
  `release-manifest.json` (`sourceRevision`, `architecture`),
  `SHA256SUMS` verification, required SQL files (e.g. `postgres-runtime-grants.sql`),
  required bootstrap helpers, OCI payload presence & digest alignment, Helm chart
  structure, and Kustomize `kustomization.yaml`.
- **Registry configuration:** detects stale private IP addresses in overlays/charts
  when `--expected-registry` is supplied and verifies every image digest pin matches
  the selected package manifest.
- **TLS certificates:** inspects X.509 certificate files (`--cert`, repeatable) and
  rejects expired or unparseable certificates.
- **Enrollment & protected Lease state:** rejects retired, revoked, or abandoned
  registration IDs, disabled relay identities, revoked/expired enrollment
  authorizations, duplicate active cluster UIDs, stale retired IDs embedded in
  overlays, and protected connection Leases bound to a foreign registration.
- **Network manifests:** verifies NetworkPolicy `podSelector.matchLabels` match
  actual workload template labels and verifies consistent relay Service/URL ports.

```bash
./tools/kordex-install-preflight static \
  --package-dir /path/to/extracted-package \
  --overlay-dir /path/to/overlay \
  --expected-registry registry.internal:5000 \
  --cert /path/to/registry.crt \
  --enrollment-config /path/to/enrollment.json \
  --lease-file /path/to/connection-lease.yaml \
  --expected-relay-port 8443
```

Add `--json` for machine-readable CI/automation output.

### 2. Live Connectivity & Runtime Prerequisites (`live`)

Checks live DNS resolution, registry TLS + `/v2/` reachability (with optional
`--ca-bundle`), OIDC discovery (`/.well-known/openid-configuration`), PostgreSQL
TCP reachability (never logs credentials), and host `fs.inotify.max_user_instances`.

```bash
./tools/kordex-install-preflight live \
  --registry-url https://registry.internal:5000 \
  --ca-bundle /path/to/internal-ca.pem \
  --oidc-issuer https://oidc.internal/realms/kordex \
  --postgres-endpoint db.internal:5432
```

## Exit Codes

- `0`: All checks passed (warnings may be present).
- `1`: One or more `ERROR` checks failed; output includes `Expected`, `Actual`,
  and `Action` remediation guidance.
- `2`: Invalid CLI invocation.

## Security & Residual Limitations

- All human and JSON outputs pass through built-in credential redaction for
  private keys, bearer tokens, enrollment tokens, and PostgreSQL password URLs.
- Static manifest parsing is dependency-free (Python 3 stdlib + `openssl` for
  X.509 expiry) and does not execute arbitrary Helm templates or cluster mutations.
- Live checks verify network/TLS reachability and OIDC discovery; full RBAC,
  PostgreSQL schema migration, and admission-policy enforcement still occur during
  cluster installation and qualification.
