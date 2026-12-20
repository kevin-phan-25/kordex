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

# Read-only recovery prerequisites (use a private, 0600 bearer-token file)
./scripts/kordex-doctor --recovery-readiness \
  --api-url https://kordex.example.internal \
  --token-file /secure/path/admin-bearer-token \
  --organization-id 11111111-1111-4111-8111-111111111111 \
  --cluster-id 22222222-2222-4222-8222-222222222222 \
  --recovery-id 33333333-3333-4333-8333-333333333333 \
  --agent-cert /secure/path/agent-client.crt --api-ca /secure/path/hub-ca.pem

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
- **Access diagnosis:** Doctor checks whether the named context exists before
  contacting Kubernetes. It distinguishes missing context, API route failure,
  TLS verification failure, insufficient read permission, and a mismatched
  Kubernetes UID. A missing context in an administrator's laptop kubeconfig
  does not change a registered Agent's state or make that Agent depend on the
  laptop kubeconfig.
- **Credential-safe:** uses allowlisted metadata inspection and redacts sensitive
  patterns before printing or writing support bundles.
- **Disconnected-ready:** `--offline` guarantees zero external network calls.
- **Restricted host executor:** `--host-executor` checks helper/config/sudoers/state
  ownership and modes, exact no-argument sudo scope, profile schema and public-key
  fingerprints. It does not read SSH credentials or Kubernetes Secret values.
  It reports SSH/known-hosts validation and Debian repository-signature
  provenance as incomplete because those are managed by the Operator and the
  administrator respectively. A passing file check does not enable execution.
- **Recovery readiness:** `--recovery-readiness` reads only the supplied public
  Agent certificate metadata and GETs the recovery-operator-key and organization
  membership APIs over HTTPS with certificate and hostname verification enabled.
  The bearer-token file must be owned by the invoking user and mode 0600 or
  stricter; its contents, membership subjects, key IDs, and public key material
  are not included in output. `--api-ca` adds trust roots without disabling
  verification. Two administrator accounts are reported as configured accounts,
  never as proof of two available humans. The current API does not expose
  enrollment-token status or proactive-renewal telemetry, so Doctor reports
  those checks as incomplete and gives the supported cancellation/recovery next
  step. An expired certificate does not prove that the identity was revoked.
  This check is read-only and cannot initiate cancellation, key rotation, or
  registration recovery. With `--offline`, no Hub request is made.
- **Hub, inventory, and recovery diagnosis:** the same check verifies the Hub
  health endpoint and reads the selected cluster's authoritative identity and
  connectivity fields. It distinguishes expired/revoked identity from stale or
  absent inventory and reports whether a fresh Agent heartbeat currently
  reaches the Hub. If the Agent report is absent, relay reachability is reported
  as unverified: Hub health from the administrator host cannot prove the remote
  Agent's network path. Pass `--recovery-id` to inspect whether a saved request
  awaits approval, is authorized for local Operator checks, was applied, or was
  closed. This remains read-only; it cannot approve recovery, transfer a Lease,
  advance fencing, retire a candidate, or rotate credentials.
- **Metrics coverage:** `--cluster` compares the selected cluster's node list
  with `kubectl top nodes`. Missing metrics are reported as a warning separate
  from Kubernetes API or Agent connectivity. The remediation points to
  metrics-server, kubelet TCP 10250 reachability, certificate trust, and the
  node firewall/CNI path; Doctor never disables TLS verification.

## Requirement evidence

This recovery-readiness increment contributes partial evidence for UPG-10
(recovery prerequisites), UPG-12 (separation of duties), UPG-14 (actionable
readiness), and UPG-18 (operator-facing recovery evidence). The focused tests
verify safe output, expiry classification, HTTPS-only API selection, protected
token-file handling, role-count wording, offline behavior, kubeconfig context
classification, API/TLS failures, stale Hub inventory, expired identity, and
pending recovery status. They do not verify two distinct humans, live credential
revocation, Agent renewal telemetry, enrollment-token status, relay reachability
when the Agent report is absent, recovery execution, or a deployed customer
workflow.
