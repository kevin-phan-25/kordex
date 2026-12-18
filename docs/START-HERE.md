# Start Here — KORDEX Quickstart

Get from a verified KORDEX bundle to your first live cluster inventory and maintenance readiness report in one linear path.

> **Safety by default:** Quickstart installs KORDEX in **read-only Observer mode**. It never enables node maintenance, never prints generated secrets, never disables TLS verification, and never creates cloud resources.

---

## Prerequisites
- `kubectl` configured for a disposable evaluation Kubernetes cluster (e.g., Kind or K3s)
- `helm` (`v3.19+`) and `openssl`
- Verified KORDEX release bundle (`SHA256SUMS` and signature verified)

---

## 1. Install the KORDEX Hub (One Command)

```bash
./scripts/kordex-quickstart up \
  --kube-context <your-eval-context> \
  --profile quickstart
```

This automatically configures bundled PostgreSQL, bundled Keycloak OIDC, unique `0600` per-install secrets (stored locally under `~/.local/state/kordex/quickstart/secrets/`, never printed), private TLS CA, Ed25519 signing keys, database migrations, default organization/site/fleet, and the KORDEX Hub Helm release.

---

## 2. Sign In to the Dashboard
1. Open the Hub dashboard HTTPS URL reported by the installer.
2. Sign in through the bundled Keycloak OIDC login page using your administrator account.

---

## 3. Connect Your First Cluster (Read-Only Observer)

```bash
./scripts/kordex-quickstart connect \
  --spoke-context <your-spoke-context> \
  --cluster-name eval-cluster-1 \
  --profile observer
```

Within ~30 seconds, open **Fleet** in the dashboard to see:
- Live node health and Kubernetes version
- Workload observations and PDB / storage blockers
- **Operation-Specific Maintenance Readiness** (advisory visibility; execution remains disabled)
- **Advisory Dry-Run Maintenance Planning** (waves, canaries, deferred nodes, remediation guidance)

---

## 4. Optional: Enable Supported Maintenance (`DrainAndVerify`)
Read-only Observer mode never mutates clusters. When you are ready to evaluate supported maintenance (`DrainAndVerify`), install the local `kordex-operator`, configure a `MaintenancePolicy` + separate human approver, and run a `ValidateOnly` dry-run first.

---

## 5. Safe Uninstall

```bash
./scripts/kordex-quickstart down \
  --kube-context <your-eval-context>
```

Safe uninstall removes the Hub Helm release while preserving CRDs and safety state. See [Safe Removal Guide](community-uninstall.md) for full cleanup steps.

---

## Next Guides (When You Need Them)
- **Production & External Dependencies:** [Control-Plane Deployment](community-private-registry.md) · [Hardening Assessment](hardening-assessment.md)
- **Air-Gapped & Offline Bundles:** [Air-Gapped Deployment](air-gapped-deployment.md)
- **Disconnected Cluster Recovery:** [Agent Registration Recovery](agent-registration-recovery.md) · `./scripts/kordex-recover-cluster`
- **Preflight & Diagnostics:** [Kordex Doctor](kordex-doctor.md) · [Installer Preflight](installer-preflight.md)
