# Kordex M3 Bounded Disposable-Lab Fault Harness

## Scope and Safety Boundary

`scripts/m3_bounded_fault_harness.py` implements the provider-neutral bounded fault orchestration contract for the exact seven `manual-injection` scenarios defined in `tests/integration/host_upgrade_failure_matrix.json` and `docs/m3-manual-failure-procedures.md`:

1. `ssh-loss-during-apply` (`Executing`)
2. `partial-package-application` (`Executing`)
3. `reboot-never-returns` (`Rebooting`, minimum 120s unavailable)
4. `ssh-loss-after-reboot-request` (`Rebooting`)
5. `wrong-machine-id` (`RecoveryRequired`)
6. `node-replaced-during-recovery` (`RecoveryRequired`)
7. `wrong-kernel-after-reboot` (`RecoveryRequired`)

This harness is **not** a generic production fault API and **never** authorizes or executes live infrastructure mutations on its own.

## Enforced Fail-Closed Guards

- **Signed single-scenario authorization (`schemas/m3-fault-authorization-v1.json`):** requires canonical JSON + 64-byte raw Ed25519 signature verified against the approver public key, distinct `operatorIdentity != approverIdentity`, max 24h lifetime, `disposableEnvironmentConfirmed=true`, `maxAffectedHosts=1`, and exact `inventoryId`/`inventorySha256` binding.
- **Target & environment bounds:** requires a validated `disposable=true` inventory, rejects any `control-plane` host, and requires a `worker` host marked `maintenance-target` with an eligible Ready `maintenance-peer` worker.
- **Precondition & abort gates:** fails closed before any fault if baseline health, peer worker readiness, out-of-band serial recovery verification, or exact matrix operation phase fails, or if an abort signal is present.
- **Guaranteed cleanup & auditable output:** executes `restore()` and `verify_restored()` inside `finally` even on mid-fault errors, writes a `0600` canonical JSON audit log, and validates observations directly against `scripts/verify-host-upgrade-qualification.py::verify_fault_observations` for attachment via `tests/integration/record_host_upgrade_fault.py`.
