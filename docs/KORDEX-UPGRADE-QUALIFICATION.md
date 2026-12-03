# Kordex upgrade qualification

The authoritative [matrix, lab prerequisites and evidence rules](production-upgrade-requirements.md)
remain unchanged. All 22 canonical M3 acceptance rows remain NOT RUN. There is
no lab-qualified or production-qualified upgrade driver.

## Real-host package demo (lab) — PASS — 2026-12-03 UTC

Kordex completed one package maintenance campaign on disposable Debian 13
worker `kordex-dev-k3s-worker-2`:

- Campaign `2bcdb0f8-33e2-4058-aef2-846377a5d81f`; operation
  `1d5ed821-5a0b-44fa-8a1c-ca5f758b931a`.
- `google-cloud-cli` changed from `593.0.0-0` to `594.0.1-0` under the
  `IfNeeded` reboot policy. Kordex verified the reboot and recovery; the host
  booted kernel `6.12.118+deb13-cloud-amd64`, returned Ready and schedulable,
  the campaign ended `Succeeded` / `RolloutCompleted`, and the operation and
  target ended `RecoveryVerified`.
- The receipt/TMPDIR fix is present in candidate
  `51b383f3cbaace7cebc5d1e020ff1eb69f08e51b` (`ansible_remote_tmp` and
  `TMPDIR` use the writable `/var/run/kordex/tmp` path).
- Owner-held evidence archive (not included in this source change):
  `qualification/evidence/real-host-package-20261203/campaign-2bcdb0f8-33e2-4058-aef2-846377a5d81f/`
  with 55/55 checksums verified.

This is evidence of one package transaction, controlled reboot, and host
recovery in this lab only. Worker-2 had no application pods, so this is not
workload-drain or zero-downtime evidence. It is not production qualification,
does not meet the Debian/RHEL M3 matrix, and does not accept any M3 row. M3
remains NOT COMPLETE with 0/22 accepted. The lab upgrade gate is off and the
repository default remains disabled.

Traceability only (no requirement completion claimed): UPG-02, UPG-03,
UPG-09, UPG-12, and UPG-18. The single demonstration does not satisfy their
full acceptance criteria.

## M3 frozen status — 2026-12-03

Local-only, uncommitted controller snapshot:
`qualification/evidence/m3/controller-status-20261203.json` (captured
2026-12-03 19:04:40 UTC; SHA-256
`1d9d84162fc2a48cbdcd265a58fe198b0c3b515443a28804a4daadf9fb095b51`), from
main `ce4d69278f753594c81876f837e6b277432b70b8`. Result: **M3 NOT COMPLETE,
0/22 accepted, 22 NOT RUN, `qualificationAccepted: false`, 47 missing inputs,
23 open dependencies**. No row was accepted in this session.

The earlier package archive above exists and its 55 checksums were verified,
but the controller/evidence verifier does not ingest that single campaign as a
canonical accepted row; it requires all 22 signed, corroborated matrix records
and independent acceptance. The worker now has `google-cloud-cli` 594.0.1-0
installed and as its APT candidate, with no reboot-required marker. No new
campaign is justified or was started. The four lab VMs were RUNNING, nodes
Ready, and the shutdown timer remained set for 2026-12-04 08:00 UTC at the
last read-only check (2026-12-03 19:02 UTC).

All canonical rows remain **NOT RUN — OWNER** (the prerequisite trust,
artifact, identity, and approval inputs are absent; actual row execution also
requires the approved lab): `clean-upgrade-debian`, `clean-upgrade-rhel`,
`cancel-during-executing-debian`, `cancel-during-executing-rhel`,
`cancel-during-reboot-debian`, `cancel-during-reboot-rhel`,
`operator-restart-during-executing-debian`,
`operator-restart-during-executing-rhel`, `ssh-loss-during-apply-debian`,
`ssh-loss-during-apply-rhel`, `partial-package-application-debian`,
`partial-package-application-rhel`, `reboot-never-returns-debian`,
`reboot-never-returns-rhel`, `ssh-loss-after-reboot-request-debian`,
`ssh-loss-after-reboot-request-rhel`, `wrong-machine-id-debian`,
`wrong-machine-id-rhel`, `node-replaced-during-recovery-debian`,
`node-replaced-during-recovery-rhel`, `wrong-kernel-after-reboot-debian`,
`wrong-kernel-after-reboot-rhel`.

Missing-input classification (all 47 controller inputs): **OWNER_ARTIFACT** —
`applyApproval`, `collectorIdentity`, `debianAptMetadata`,
`debianArtifactPreflightInputs`, `debianArtifactPreflightReport`,
`debianImageApproval`, `debianPackageArtifacts`, `debianPackagePolicy`,
`evidenceCustody`, `executionWindow`, `faultInjectionApprovals`,
`gcpApiIamReview`, `gcpBillingBudget`, `gcpDisposableLabDesignation`,
`gcpIapOsLoginSerial`, `gcpPrincipalAttestation`, `gcpProjectOwnership`,
`gcpQuotaCapacity`, `helmSignerAllowlist`, `k3sBinaryLockAndSignature`,
`k3sSystemImagesAndLock`, `kordexOciDigestLock`, `labDesignApproval`,
`maintenanceApproval`, `maintenanceTrustConfiguration`, `networkApproval`,
`planReviewApproval`, `relayPkiEvidence`, `replayRegistryConformance`,
`reviewerIdentity`, `rhelArtifactPreflightInputs`,
`rhelArtifactPreflightReport`, `rhelEntitlement`, `rhelImageApproval`,
`rhelPackageArtifacts`, `rhelPackagePolicy`, `rhelRpmMetadata`,
`signedReleaseBundle`, `toolProvenance`, `trustStateBackendConformance`.
**LAB** — `connectivityEvidence`, `debianImageIdentityEvidence`,
`hostInventory`, `networkConfiguration`, `postCreationImageEvidence`,
`privateRegistryVerification`, `rhelImageIdentityEvidence`. **CODE: none;
TIME: none** among the 47 inputs. The evidence-binding path intentionally
fails closed; no acceptance shortcut was added.

Open dependencies: **NOT PROVIDED** — `M3-TRUST-ROOTS`, `M3-IDENTITIES`,
`M3-DEBIAN-IMAGE`, `M3-RHEL-IMAGE`, `M3-PACKAGE-ARTIFACTS`,
`M3-K3S-ARTIFACTS`, `M3-KORDEX-ARTIFACTS`, `M3-LAB-DESIGN`,
`M3-IMAGE-RISK-ACCEPTANCE`, `M3-FAULT-MECHANISMS`; **BLOCKED** —
`M3-TRUST-STATE-BACKEND`, `M3-REPLAY-REGISTRY`, `M3-PRIVATE-REGISTRY`,
`M3-GCP-IDENTITY`, `M3-BILLING-COST`, `M3-NETWORK-PKI`,
`M3-PLAN-APPLY-AUTH`; **NOT RUN** — `M3-POSTCREATE-IDENTITY`,
`M3-CONNECTIVITY-RECOVERY`, `M3-QUAL-PREFLIGHT`, `M3-22-REAL-HOST-ROWS`,
`M3-EVIDENCE-ACCEPTANCE`, `M3-FINAL-SIGNOFF`.

## Earlier failed disposable lab package attempt — 2026-12-03

This historical attempt was superseded by the successful demonstration above;
its failure record and evidence remain preserved.

Kordex created and independently approved a fresh signed campaign for
`google-cloud-cli` on disposable Debian 13 worker-2, with reboot policy
`Never`. The scheduler admitted operation
`99ac5f04-1338-4a76-9631-99462b6752d8`, but the operation failed in preflight
before package execution. The Ansible EE diagnostic identifies the task as
`Write the read-only preflight receipt on the EE controller`; raw task output
was redacted by the execution wrapper, so the underlying filesystem error is
not established. The Kubernetes Job used a read-only root filesystem and a
non-read-only `/var/run/kordex` emptyDir mount; effective write permissions
were not proven. The precise cause needs a focused reproduction before another
authorized campaign.

The package remained at `593.0.0-0` (candidate `594.0.1-0`); a read-only APT
simulation proposed one upgrade and no removals. No host package transaction or
reboot occurred. Kordex recorded `WorkloadRecoveryVerified`, the operation
reached terminal `Failed` with `UpgradePreflightFailed`, and the campaign
paused with `SafetyViolation`.
Worker-2 returned Ready and schedulable. It had no application pods before the
attempt; the two `demo-web` replicas remained on worker-1. This attempt is not
package-upgrade, drain, or zero-downtime evidence. Automatic APT timers were
restored active and enabled after the operation. The independent lab shutdown
timer was verified active on all four VMs for 2026-12-04 08:00 UTC and was not
changed.

An owner-only local record and sanitized Job diagnostic are preserved under
`qualification/evidence/real-host-package-20261203/`. This unsuccessful demo
does not change the formal matrix: 0/22 accepted, with all 22 rows NOT RUN;
the qualification controller remains blocked on signed lab inputs, trust,
corroboration, and independent evidence acceptance.

## Executable tooling

Use the existing `tests/integration/self_managed_upgrade_smoke.py`,
`record_host_upgrade_fault.py`, pinned `host_upgrade_failure_matrix.json`, and
`scripts/verify-host-upgrade-qualification.py`. The runner checks all missing
settings and kube context before API access. Execution needs an exact disposable
cluster/node/UID confirmation and a lab-only enabled executor. `--execute`
creates a new operation; observation must use `--observe-evidence` instead.

No cloud resource or customer production target may be used implicitly. Restore
the reviewed disposable baseline between independent cases and preserve the
same operation/checkpoint/journal during restart/recovery cases.

Ubuntu 24.04 is supplemental only. The M3 canonical Linux platform evidence must separately cover Debian 13 Trixie at the latest stable point release current when provisioned and RHEL 9.8 or later (prefer the latest verified RHEL 9 minor). Derivatives such as AlmaLinux and Rocky Linux do not satisfy RHEL evidence. Fedora and other distributions remain outside this qualification target.
SUSE/APK/Pacman/image and additional Kubernetes adapters remain Unsupported.
Driver registration, ID_LIKE, package-manager presence and a successful test on
another distribution never qualify a target.

Each evidence record must bind actual OS release/image, architecture, Kubernetes
distribution/version, driver/catalog and EE artifacts, plan digest, node UID,
machine/boot identities, actor and independent approval, phase/request events,
receipts, workloads, cordon owner and reservation. Archive evidence off-cluster
with SHA-256 manifests and independently retained immutable references.

## Current verification boundary

Unit/race tests cover discovery ambiguity, registry isolation and fail-closed
selection. Controller tests and local API-server envtest exercise checkpoints,
recovery, cancellation and kured ownership. PostgreSQL tests exercise approval,
tenant isolation, durable scheduling and reservations. These environments do
not execute real package transactions or host reboots. See the
[verification report](KORDEX-PRODUCTION-READINESS.md) for actual commands.

The final 10-cluster/500-node customer workflow, restart/partition matrix and
measured multi-tool comparison remain NOT RUN. A fenced RecoveryRequired result
proves preservation of uncertainty, not a successful rollback or recovery.
