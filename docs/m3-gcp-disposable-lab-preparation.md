# Kordex M3 Disposable GCP Qualification Lab Preparation

> **Lab-Only Scope:** Google Cloud is strictly a disposable qualification test environment, not a Kordex product dependency. Core Kordex host maintenance, trust-state, replay-registry, and inventory contracts are vendor-neutral (`docs/m3-portable-qualification-inventory.md`).
>
> **Authorization Gate:** Nothing in this document authorizes provisioning, `terraform apply`, IAM changes, firewall edits, fault injection, or cloud spend. Every cloud mutation requires explicit owner authorization first.

## 1. Disposable Lab Defaults and Cost Guardrails

- **Project:** `kordex-fleet-platform-515416` (project number `209068399397`)
- **Region / Zone:** `us-east1` / `us-east1-b`
- **Mandatory Disposable Label:** `kordex-disposable=qualification`
- **Budget Ceiling (Proposed — NOT authorization):** `$300.00` maximum total envelope, `$60.00` reserve (`$240.00` working ceiling).
- **Live Quota Baseline (Verified Read-Only 2026-11-30, `$0.00` spend):**
  - `CPUS_ALL_REGIONS`: `0 / 12` vCPUs in use.
  - Sequential execution topology (one 3-node cluster at a time: 1 control-plane + 2 workers, `e2-standard-2` = 6 vCPUs) fits cleanly within the 12-vCPU global quota without parallel cluster overlap.
- **Estimated Sequential Lab Compute Cost (Planning Estimate Only — Confirm RHEL EUS Rate in Cloud Console Billing):**
  - Debian 13.8 3-node cluster (`3 x e2-standard-2`, 50 GiB PD-balanced each, no public IPs, ~8–12 hours): ~$3–$6 compute/disk + private mirror/registry egress.
  - RHEL 9.8 PAYG EUS 3-node cluster (`3 x e2-standard-2`, 50 GiB PD-balanced each, no public IPs, ~8–12 hours): base compute/disk + per-vCPU RHEL PAYG EUS license fee (owner must verify exact live SKU rate and Free Trial balance/expiry in Cloud Console before `APPROVE_M3_APPLY`).

## 2. Verified Genuine OS Images and K3s Artifacts

| Component | Status (Verified 2026-11-30) | Verified Reference / Digest | Action Required Before Run |
|---|---|---|---|
| **RHEL 9.8+ (PAYG EUS)** | **VERIFIED LIVE (`READY`)** | `projects/rhel-cloud/global/images/rhel-9-8-eus-v20261113` (`id: 1956089454365693535`, `X86_64`) | Never substitute AlmaLinux, Rocky Linux, or CentOS. Confirm live EUS SKU rate in Cloud Console. |
| **Debian 13.8 (Trixie)** | **UPSTREAM GCE GAP DETECTED** | GCP `debian-cloud` latest `debian-13-trixie-v20261116` (`id: 5913446147369107523`) maps to Debian `20261116-2664` (`base-files: 13.8+deb13u7` = **Debian 13.7**, NOT `13.8`). Upstream Debian released `13.8` (`20261123-2671`, `base-files: 13.8+deb13u8`) on `2026-11-21`. | Re-check `gcloud compute images list --project=debian-cloud --filter="name~'^debian-13-trixie-'"` for `v20261123+` OR verify official Debian `13.8` cloud image SHA-512 + GPG signature and import into the disposable project. Never use Ubuntu or Debian `13.7` as `13.8` evidence. |
| **K3s `v1.36.6+k3s1` binary** | **VERIFIED UPSTREAM SHA-256** | `66ceb8e67edfa547195135d74783bfadc2ecc04a91059e90ae5f70a3dbc98c15` | Stage in private mirror / offline bundle before cluster bootstrap. |
| **K3s `v1.36.6+k3s1` air-gap images (`amd64`)** | **VERIFIED UPSTREAM SHA-256** | `b1a6593cb27b5d2dcfb9e575fcd148872786b0d521dfbec83bd22133a017a13e` | Stage in private mirror / offline bundle before cluster bootstrap. |

## 3. Open Human-Owned Prerequisites (Genuine Blockers)

1. **Billing & Budget Controls:** Confirm active Cloud Billing Free Trial/payment headroom in Cloud Console (CLI cannot read trial balance/expiry) and authorize enabling `billingbudgets.googleapis.com` + setting `$240`/`$300` budget alerts.
2. **IAM Drift Remediation:** `kordex-lab-tf` currently holds overly broad predefined admin roles (`0` custom roles observed live). Remediate to least-privilege custom roles before running `terraform apply`.
3. **CI Base-Image Repository Variables:** The proposed patched Alpine 3.25 bases are `KORDEX_ANSIBLE_EE_BASE=docker.io/library/python@sha256:f7fe79c2ed17558835aaeeaa1a5236a14834ce5341bd1ef89d93646b9feaa7b3` and `KORDEX_POSTGRES_BASE=docker.io/library/postgres@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428`. Verify owner approval and configure these protected GitHub Actions variables before hosted multi-platform evaluation. They are proposed build inputs, not accepted release artifacts.
4. **Internal Signing Key Ceremony & Role Appointments:** Provision distinct company-owned Ed25519 keys for qualification root, trust-state attestor, recovery authority, replay registry, collector, release-lock signer, release-lock verifier, fault approver, and independent reviewer; publish signed conformance reports and trust configuration.
5. **Independent Witness & Signing Isolation (Codex Track):** Complete Codex's recovery-authority review fixes, independent rollback witness, and signing-key isolation before production/qualification deployment.

## 4. Authorized Execution Sequence (Do NOT Execute Until Approved)

```bash
# Step A — Re-verify read-only Debian 13.8 and RHEL 9.8+ image availability ($0.00):
gcloud compute images list --project=debian-cloud --filter="name~'^debian-13-trixie-'" --format="table(name,id,creationTimestamp,status)"
gcloud compute images describe rhel-9-8-eus-v20261113 --project=rhel-cloud --format="yaml(name,id,status,licenses,architecture)"

# Step B — Validate provider-neutral inventory before provisioning/execution:
python3 scripts/m3_host_inventory.py validate \
  --inventory tests/fixtures/inventory/gcp-disposable-lab-rhel98.json \
  --require-disposable

# Step C — Only after explicit APPROVE_M3_PLAN and APPROVE_M3_APPLY:
# 1. Provision isolated private-IP-only 3-node Debian 13.8 cluster (no public VM IPs).
# 2. Deploy trust-state, replay-registry, private OCI registry, and OS package mirror.
# 3. Execute all 11 canonical scenarios (4 runner + 7 individually signed bounded fault authorizations).
# 4. Collect, corroborate, and independently verify all 11 Debian 13.8 evidence artifacts.
# 5. Teardown Debian 13.8 cluster cleanly and verify zero remaining compute instances/disks.
# 6. Repeat Steps 1-5 for genuine RHEL 9.8+ (11 scenarios -> 22/22 total real-host rows).
# 7. Submit complete signed evidence package for independent human reviewer acceptance.
```

## 5. Mandatory Teardown Verification

After each OS run completes and evidence is exported off-cluster:

1. Run `terraform destroy` for the active disposable lab state.
2. Verify zero residual compute instances, forwarding rules, NAT gateways, or orphaned persistent disks in `kordex-fleet-platform-515416` (`us-east1` / `us-east1-b`):
   ```bash
   gcloud compute instances list --project=kordex-fleet-platform-515416
   gcloud compute disks list --project=kordex-fleet-platform-515416
   ```
3. Retain teardown command logs alongside the qualification evidence archive.
