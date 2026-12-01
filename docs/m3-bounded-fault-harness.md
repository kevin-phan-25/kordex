# Kordex M3 Bounded Disposable-Lab Fault Harness

## Purpose

`scripts/m3_bounded_fault_harness.py` governs execution of the seven canonical `manual-injection` failure scenarios pinned in `tests/integration/host_upgrade_failure_matrix.json` (`ba25ba7224b193e4de3d048fae1d4f027c3cca5626bb1734bf3a426d7807c9ad`).

## Security Controls (Remediating Events 306 & 308)

1. **Root-Anchored Approver Trust:** Caller-supplied public keys are never trusted. `approverIdentity` and `approverKeyFingerprint` are resolved strictly from a root-verified customer trust configuration (`role == "deployment-approver"`), bound via `trustConfigurationSha256`, with distinct `operatorIdentity` and `approverIdentity`.
2. **Exact Operation, Target, Provider, and Precondition Binding:** The signed `schemas/m3-fault-authorization-v1.json` document binds `authorizationId`, `authorizationNonce`, `operationId`, `operationPhase`, `preconditionsDigest` (canonical SHA-256 of the fresh live precondition snapshot), `inventoryId`, `inventorySha256`, `targetHostId`, `targetHostname`, `providerAdapter`, `maxDurationSeconds`, and `maxRestoreSeconds`.
3. **Atomic Single-Use Consumption:** Before any fault injection runs, `DurableReplayRegistryAuthorizationConsumer` atomically reserves and consumes `(authorizationId, authorizationNonce)` in `kordex-replay-registry`, rejecting duplicate, replayed, and cross-operation authorizations.
4. **Hard Injection & Restoration Deadlines + Interruption Audit:** Both injection and restoration execute under hard wall-clock deadlines with explicit cancellation events. Durable audit logs and state transitions (`injecting` -> `restoring` -> `restored` | `aborted` | `unresolved-restoration`) are written atomically (`O_NOFOLLOW`, `fsync`, `os.replace`) even when `BaseException` (`KeyboardInterrupt`/`SystemExit`) propagates.
5. **Independent Crash Recovery:** Rather than relying solely on a Python `finally` block (which `SIGKILL`, host crash, or network partition can bypass), `reconcile_unfinished_faults` scans durable state files in `injecting`, `restoring`, or `unresolved-restoration`, executes bounded restoration + verification, updates state atomically, and emits durable reconciliation audit records. New faults against a host with unresolved state fail closed.
6. **Destructive Live Execution Disabled by Default:** `FaultExecutor.live_destructive=True` is rejected unless explicitly enabled after separate environment & adapter review and authorization. Passing dry-run contract tests is not real-host qualification evidence.
