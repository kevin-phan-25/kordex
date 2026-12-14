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
./scripts/kordex-doctor --cluster --namespace kordex-system \
  --kubeconfig "$KUBECONFIG" --context "$KUBE_CONTEXT" \
  --expected-cluster-uid "$EXPECTED_KUBE_SYSTEM_UID"

# Read-only validation of an explicitly installed restricted Debian host profile
./scripts/kordex-doctor --host-executor --output json

# Machine-readable JSON + sanitized 0700 support bundle
./scripts/kordex-doctor --offline --security --output json --bundle-dir ./kordex-support-bundle
```

The Community installation package includes the explicit administrator installer
at `tools/host-executor/install-host-executor.sh`, its exact no-argument
sudoers rule, and the shared profile validator. Use those files only after
independent review and explicit node-administrator authorization. The installer
does not provision SSH keys, enable the KORDEX host-execution capability, or
verify Debian repository signatures on your behalf.

## Safety Guarantees

- **Read-only by default:** never alters firewall rules, rotates credentials,
  deletes Kubernetes objects, or mutates trust state.
- **Explicit cluster target:** live cluster inspection requires an absolute
  kubeconfig path, an explicit context, and the expected `kube-system`
  namespace UID. A mismatch stops before namespace resource inspection.
- **Credential-safe:** uses allowlisted metadata inspection and redacts sensitive
  patterns before printing or writing support bundles.
- **Disconnected-ready:** `--offline` guarantees zero external network calls.
- **Restricted host executor:** `--host-executor` checks helper/config/sudoers/state
  ownership and modes, exact no-argument sudo scope, profile schema and public-key
  fingerprints. It does not read SSH credentials or Kubernetes Secret values.
  It reports SSH/known-hosts validation and Debian repository-signature
  provenance as incomplete because those are managed by the Operator and the
  administrator respectively. A passing file check does not enable execution.
- **Metrics coverage:** `--cluster` compares the selected cluster's node list
  with `kubectl top nodes`. Missing metrics are reported as a warning separate
  from Kubernetes API or Agent connectivity. The remediation points to
  metrics-server, kubelet TCP 10250 reachability, certificate trust, and the
  node firewall/CNI path; Doctor never disables TLS verification.
