# Start Here — KORDEX Quickstart

Get from a verified KORDEX bundle to your first live cluster inventory in one linear path. Run these commands from the extracted, verified release directory; no source checkout is required.

> **Safety by default:** Quickstart installs KORDEX in **read-only Observer mode**. It never enables node maintenance, never prints generated secrets, never disables TLS verification, and never creates cloud resources.

---

## Prerequisites
- `kubectl` configured for a disposable evaluation Kubernetes cluster (e.g., Kind or K3s)
- Python 3.12+, Helm (`v3.19+`), and OpenSSL
- KORDEX Community release bundle and its published verification evidence
- Outbound access to the bundle's digest-pinned public OCI images for this online Quickstart profile

---

## 0. Verify the Release Bundle

From the extracted release directory, verify the packaged files and each image
against the exact digest in `release-manifest.json`:

```bash
sha256sum -c SHA256SUMS
```

The checksum file detects changed or incomplete package contents; it does not
identify who produced the archive. Verify the image signatures and provenance
using [Community release supply-chain verification](docs/community-release-supply-chain.md)
before installing. Stop if a checksum, signature, provenance identity, or image
digest does not match.

---

## 1. Install the KORDEX Hub (One Command)

```bash
./tools/kordex install \
  --kube-context <your-eval-context> \
  --profile quickstart
```

This uses the digest-pinned charts from the release bundle. It configures bundled PostgreSQL, bundled Keycloak OIDC, unique `0600` per-install secrets (stored locally under `~/.local/state/kordex/quickstart/secrets/`, never printed), private TLS CA, Ed25519 signing keys, database migrations, the initial organization/site/fleet, and the KORDEX Hub. The installer prompts you to set the initial administrator password and opens the browser login flow; it does not ask you to copy tokens or manage generated keys.

---

## 2. Sign In to the Dashboard
1. Open the Hub dashboard HTTPS URL reported by the installer.
2. Sign in through the bundled Keycloak OIDC login page using your administrator account.

---

## 3. Connect Your First Cluster (Read-Only Observer)

```bash
./tools/kordex connect \
  --spoke-context <your-spoke-context> \
  --cluster-name eval-cluster-1 \
  --profile observer
```

Run the command again for a second cluster using its own Kubernetes context:

```bash
./tools/kordex connect \
  --spoke-context <second-spoke-context> \
  --cluster-name eval-cluster-2 \
  --profile observer
```

Use `./tools/kordex status` to confirm each cluster reports `connected` with a
fresh observation time. If a cluster remains disconnected or stale, status
includes its registration lifecycle and Agent identity state; the dashboard
does not treat old inventory as current. Once fresh inventory arrives, open
**Fleet** in the dashboard to see:
- Live node health and Kubernetes version
- Workload observations and PDB / storage blockers
- **Operation-Specific Maintenance Readiness** (advisory visibility; execution remains disabled)
- **Advisory Dry-Run Maintenance Planning** (waves, canaries, deferred nodes, remediation guidance)

Check connection and freshness from the same release bundle:

```bash
./tools/kordex status
./tools/kordex doctor --offline --output text
```

---

## 4. Optional: Enable Supported Maintenance (`DrainAndVerify`)
Read-only Observer mode never mutates clusters. When you are ready to evaluate supported maintenance (`DrainAndVerify`), install the local `kordex-operator`, configure a `MaintenancePolicy` + separate human approver, and run a `ValidateOnly` dry-run first.

---

## 5. Safe Uninstall

```bash
./tools/kordex uninstall \
  --kube-context <your-eval-context>
```

Safe uninstall removes the Hub Helm release while preserving CRDs and safety state. See [Safe Removal Guide](community-uninstall.md) for full cleanup steps.

---

## Next Guides (When You Need Them)
- **Production & External Dependencies:** [Control-Plane Deployment](community-private-registry.md) · [Hardening Assessment](hardening-assessment.md)
- **Air-Gapped & Offline Bundles:** [Air-Gapped Deployment](air-gapped-deployment.md)
- **Disconnected Cluster Recovery:** [Agent Registration Recovery](agent-registration-recovery.md) · `./scripts/kordex-recover-cluster`
- **Preflight & Diagnostics:** [Kordex Doctor](kordex-doctor.md) · [Installer Preflight](installer-preflight.md)
