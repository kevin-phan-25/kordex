# Kordex upgrade qualification

The authoritative [matrix, lab prerequisites and evidence rules](production-upgrade-requirements.md)
remain unchanged. All 22 canonical M3 acceptance rows remain NOT RUN. There is
no lab-qualified or production-qualified upgrade driver.

## Disposable lab package attempt — 2026-12-03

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
