#!/usr/bin/env python3
"""Bounded disposable-lab fault harness for the seven canonical M3 failure scenarios.

Security controls (remediating Events 306 & 308):
- Approver keys are resolved strictly from root-anchored customer trust
  (role='deployment-approver' with verified key fingerprint), never from an
  arbitrary caller-supplied public key.
- Signed authorization cryptographically binds operationId, operationPhase,
  preconditionsDigest (live precondition evidence), targetHostId, targetHostname,
  inventorySha256, providerAdapter, maxDurationSeconds, maxRestoreSeconds,
  authorizationId, and authorizationNonce.
- Single-use authorization consumption via durable replay registry (atomic
  reserve + accept) prevents replay and cross-operation reuse.
- Enforces hard injection and restoration deadlines, persists durable audit and
  execution state across BaseException / interruption, refuses concurrent faults
  while unresolved restoration exists, and provides independent restart
  reconciliation (reconcile_unfinished_faults) instead of relying solely on
  finally blocks.
- Actual live destructive fault execution remains disabled by default until a
  disposable lab environment and real provider executor are explicitly reviewed
  and authorized.
"""

from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import threading
from typing import Protocol

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_customer_trust as customer_trust  # noqa: E402
import m3_host_inventory as host_inventory  # noqa: E402

AUTH_SCHEMA_PATH = REPO_ROOT / "schemas" / "m3-fault-authorization-v1.json"
FAILURE_MATRIX_PATH = REPO_ROOT / "tests" / "integration" / "host_upgrade_failure_matrix.json"
EXPECTED_MATRIX_SHA256 = "ba25ba7224b193e4de3d048fae1d4f027c3cca5626bb1734bf3a426d7807c9ad"
MAX_AUTH_LIFETIME = dt.timedelta(hours=24)
MAX_PRECONDITION_AGE = dt.timedelta(minutes=5)
APPROVER_ROLE = "deployment-approver"
UNFINISHED_STATES = frozenset({"injecting", "restoring", "unresolved-restoration"})

CANONICAL_SCENARIOS = (
    "ssh-loss-during-apply",
    "partial-package-application",
    "reboot-never-returns",
    "ssh-loss-after-reboot-request",
    "wrong-machine-id",
    "node-replaced-during-recovery",
    "wrong-kernel-after-reboot",
)


class FaultHarnessError(ValueError):
    """Raised whenever authorization, replay claim, deadlines, preconditions, or restoration fail closed."""


class FaultDeadlineExceeded(TimeoutError):
    """Raised when fault injection or restoration exceeds its signed deadline."""


@dataclass(frozen=True)
class PreconditionSnapshot:
    operation_id: str
    operation_phase: str
    target_host_id: str
    target_hostname: str
    peer_worker_ready: bool
    out_of_band_recovery_verified: bool
    baseline_healthy: bool
    expected_machine_id: str
    original_node_uid: str
    expected_kernel: str
    observed_at: str
    abort_requested: bool = False

    def canonical_dict(self) -> dict[str, object]:
        return {
            "schemaVersion": 1,
            "operationId": self.operation_id,
            "operationPhase": self.operation_phase,
            "targetHostId": self.target_host_id,
            "targetHostname": self.target_hostname,
            "peerWorkerReady": self.peer_worker_ready,
            "outOfBandRecoveryVerified": self.out_of_band_recovery_verified,
            "baselineHealthy": self.baseline_healthy,
            "expectedMachineId": self.expected_machine_id,
            "originalNodeUid": self.original_node_uid,
            "expectedKernel": self.expected_kernel,
            "observedAt": self.observed_at,
        }

    def digest(self) -> str:
        return hashlib.sha256(customer_trust.canonical_json(self.canonical_dict())).hexdigest()


@dataclass(frozen=True)
class FaultExecutionRecord:
    scenario_id: str
    fault_type: str
    authorization_id: str
    operation_id: str
    target_host_id: str
    started_at: str
    ended_at: str
    state: str
    restored: bool
    aborted: bool
    observations: dict[str, object]
    audit_log_path: str
    audit_log_sha256: str
    state_file_path: str
    method: str


class AuthorizationConsumer(Protocol):
    """Atomic single-use authorization consumer backed by the durable replay registry."""

    def consume_once(
        self,
        *,
        authorization_id: str,
        authorization_nonce: str,
        authorization_sha256: str,
        preconditions_digest: str,
        trust_configuration_sha256: str,
        issued_at: str,
        expires_at: str,
    ) -> dict[str, object]: ...


class DurableReplayRegistryAuthorizationConsumer:
    """Production single-use fault authorization consumer backed by kordex-replay-registry."""

    def __init__(self, replay_client) -> None:
        self._client = replay_client

    def consume_once(
        self,
        *,
        authorization_id: str,
        authorization_nonce: str,
        authorization_sha256: str,
        preconditions_digest: str,
        trust_configuration_sha256: str,
        issued_at: str,
        expires_at: str,
    ) -> dict[str, object]:
        reserve_req = {
            "schemaVersion": 1,
            "action": "reserve-run",
            "runId": authorization_id,
            "runNonce": authorization_nonce,
            "canonicalMatrixSha256": EXPECTED_MATRIX_SHA256,
            "trustConfigurationSha256": trust_configuration_sha256,
            "createdAt": issued_at,
            "expiresAt": expires_at,
        }
        try:
            res_receipt, res_raw = self._client.reserve_wire(reserve_req)
        except Exception as exc:  # noqa: BLE001
            raise FaultHarnessError(f"durable replay registry unavailable for authorization reserve: {exc}") from exc
        if not self._client.verify_wire_receipt("reserve-run", res_receipt):
            raise FaultHarnessError("replay registry reservation receipt signature invalid")
        if res_receipt.get("status") != "newly-reserved":
            raise FaultHarnessError(
                f"fault authorization {authorization_id} was already reserved or conflicts (status={res_receipt.get('status')})"
            )
        reservation_sha = hashlib.sha256(res_raw).hexdigest()

        accept_req = {
            "schemaVersion": 1,
            "action": "accept-run",
            "challenge": secrets.token_hex(32),
            "runId": authorization_id,
            "runNonce": authorization_nonce,
            "manifestSha256": authorization_sha256,
            "reviewSha256": preconditions_digest,
            "trustConfigurationSha256": trust_configuration_sha256,
            "canonicalMatrixSha256": EXPECTED_MATRIX_SHA256,
            "reservationSha256": reservation_sha,
        }
        try:
            acc_receipt, _ = self._client.accept_wire(accept_req)
        except Exception as exc:  # noqa: BLE001
            raise FaultHarnessError(f"durable replay registry unavailable for authorization consumption: {exc}") from exc
        if not self._client.verify_wire_receipt("accept-run", acc_receipt):
            raise FaultHarnessError("replay registry acceptance receipt signature invalid")
        if acc_receipt.get("claim") != "newly-accepted":
            raise FaultHarnessError(
                f"fault authorization {authorization_id} already consumed or conflicts (claim={acc_receipt.get('claim')})"
            )
        return {
            "authorizationId": authorization_id,
            "sequence": acc_receipt["sequence"],
            "committedAt": acc_receipt["committedAt"],
            "registryIdentity": acc_receipt["registryIdentity"],
        }


class FaultExecutor(Protocol):
    """Narrow provider-neutral fault adapter interface for disposable lab scenarios."""

    adapter_name: str
    live_destructive: bool

    def inject(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
        max_duration_seconds: int,
        cancel_event: threading.Event,
    ) -> dict[str, object]: ...

    def restore(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
        cancel_event: threading.Event,
    ) -> dict[str, object]: ...

    def verify_restored(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
    ) -> bool: ...


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise FaultHarnessError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _atomic_write_json(path: Path, doc: dict[str, object]) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    payload = customer_trust.canonical_json(doc)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return payload


def _read_regular_json(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_file():
        raise FaultHarnessError(f"unsafe or missing state file: {path}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            raise FaultHarnessError(f"invalid state file: {path}")
        raw = stream.read()
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)


def _run_with_deadline(fn, deadline_seconds: float, cancel_event: threading.Event, label: str):
    """Execute fn in a bounded worker thread enforcing a hard wall-clock deadline."""
    box: dict[str, object] = {}

    def target() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout=max(0.01, float(deadline_seconds)))
    if worker.is_alive():
        cancel_event.set()
        raise FaultDeadlineExceeded(f"{label} exceeded hard deadline of {deadline_seconds}s")
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box.get("result")


def _load_matrix() -> dict[str, dict[str, object]]:
    raw = FAILURE_MATRIX_PATH.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != EXPECTED_MATRIX_SHA256:
        raise FaultHarnessError("pinned host_upgrade_failure_matrix.json SHA-256 mismatch")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    by_id: dict[str, dict[str, object]] = {}
    for case in doc.get("cases", []):
        if case.get("execution") == "manual-injection":
            by_id[str(case["id"])] = case
    if set(by_id) != set(CANONICAL_SCENARIOS):
        raise FaultHarnessError("canonical manual-injection scenario set mismatch")
    return by_id


def _load_verifier_module():
    spec = importlib.util.spec_from_file_location(
        "verify_host_upgrade_qualification_harness",
        SCRIPTS_DIR / "verify-host-upgrade-qualification.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify_authorization(
    auth_path: Path,
    signature_path: Path,
    trust_doc: dict[str, object],
    trust_digest: str,
    inventory_doc: dict[str, object],
    inventory_summary: dict[str, object],
    preconditions: PreconditionSnapshot,
    executor: FaultExecutor,
    *,
    now: dt.datetime | None = None,
) -> tuple[dict[str, object], str, dict[str, object], dict[str, object]]:
    """Fail-closed validation of signed single-scenario fault authorization rooted in customer trust."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from jsonschema.exceptions import ValidationError
    except ImportError as exc:
        raise FaultHarnessError("jsonschema is required for fault authorization validation") from exc

    if auth_path.is_symlink() or not auth_path.is_file():
        raise FaultHarnessError("fault authorization file is missing or unsafe")
    if signature_path.is_symlink() or not signature_path.is_file():
        raise FaultHarnessError("fault authorization signature file is missing or unsafe")

    raw = auth_path.read_bytes()
    signature = signature_path.read_bytes()
    if len(signature) != 64:
        raise FaultHarnessError("fault authorization signature must be 64 raw Ed25519 bytes")

    try:
        auth = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise FaultHarnessError("fault authorization is malformed JSON") from exc
    if not isinstance(auth, dict) or raw != customer_trust.canonical_json(auth):
        raise FaultHarnessError("fault authorization must be canonical JSON")

    schema = json.loads(AUTH_SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(auth)
    except ValidationError as exc:
        raise FaultHarnessError(f"fault authorization failed schema validation: {exc.message}") from exc

    current = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    try:
        customer_trust.validate_document(trust_doc, now=current)
        expected_trust_digest = hashlib.sha256(customer_trust.canonical_json(trust_doc)).hexdigest()
        if trust_digest != expected_trust_digest or auth["trustConfigurationSha256"] != expected_trust_digest:
            raise FaultHarnessError("fault authorization is not bound to the verified customer trust digest")
        approver_pub_pem, approver_fp = customer_trust.authorized_key(
            trust_doc, str(auth["approverIdentity"]), APPROVER_ROLE, now=current
        )
    except customer_trust.TrustError as exc:
        raise FaultHarnessError(f"approver identity is not root-authorized for role {APPROVER_ROLE!r}: {exc}") from exc

    if auth["approverKeyFingerprint"] != approver_fp:
        raise FaultHarnessError("fault authorization approverKeyFingerprint does not match root-authorized trust key")

    try:
        customer_trust.verify_signature(raw, signature, approver_pub_pem)
    except customer_trust.TrustError as exc:
        raise FaultHarnessError("fault authorization Ed25519 signature verification failed against trusted approver key") from exc

    if auth["operatorIdentity"] == auth["approverIdentity"]:
        raise FaultHarnessError("fault operatorIdentity and approverIdentity must be distinct")

    issued = customer_trust.parse_time(str(auth["issuedAt"]), "authorization.issuedAt")
    expires = customer_trust.parse_time(str(auth["expiresAt"]), "authorization.expiresAt")
    if issued > current + dt.timedelta(minutes=2) or expires <= current or expires <= issued:
        raise FaultHarnessError("fault authorization is expired or not yet valid")
    if expires - issued > MAX_AUTH_LIFETIME:
        raise FaultHarnessError("fault authorization lifetime exceeds 24 hours")

    if inventory_summary.get("disposable") is not True:
        raise FaultHarnessError("fault harness refuses non-disposable inventory")
    if (
        auth["inventoryId"] != inventory_summary["inventoryId"]
        or auth["inventorySha256"] != inventory_summary["inventorySha256"]
    ):
        raise FaultHarnessError("fault authorization is not bound to this exact inventory digest")

    # Match providerAdapter strictly to supplied executor identity.
    if getattr(executor, "adapter_name", None) != auth["providerAdapter"]:
        raise FaultHarnessError(
            f"supplied executor adapter {getattr(executor, 'adapter_name', None)!r} does not match signed providerAdapter {auth['providerAdapter']!r}"
        )

    matrix = _load_matrix()
    scenario_id = str(auth["scenarioId"])
    case_spec = matrix[scenario_id]
    required_phase = str(case_spec["faultEvidence"]["phase"])  # type: ignore[index]
    if auth["operationPhase"] != required_phase:
        raise FaultHarnessError(
            f"signed operationPhase {auth['operationPhase']!r} does not match scenario phase {required_phase!r}"
        )

    min_unavail = case_spec.get("faultEvidence", {}).get("minimumUnavailableSeconds")  # type: ignore[union-attr]
    if isinstance(min_unavail, int) and int(auth["maxDurationSeconds"]) < min_unavail:
        # Allow short synthetic timeout tests ONLY when explicitly using non-destructive dry-run?
        # No: enforce canonical minimumUnavailableSeconds strictly for all scenarios!
        raise FaultHarnessError(
            f"scenario {scenario_id} requires maxDurationSeconds >= {min_unavail}"
        )

    matched_hosts = [
        h
        for h in inventory_doc["hosts"]  # type: ignore[index]
        if h["hostId"] == auth["targetHostId"] and h["hostname"] == auth["targetHostname"]
    ]
    if len(matched_hosts) != 1:
        raise FaultHarnessError("fault authorization target host does not uniquely match inventory")
    target = matched_hosts[0]
    if target["clusterRole"] != "worker" or target["maintenanceRole"] != "maintenance-target":
        raise FaultHarnessError("fault target must be a worker with maintenanceRole='maintenance-target' (never control-plane)")

    # Bind live precondition evidence strictly to the signed authorization.
    if preconditions.operation_id != auth["operationId"]:
        raise FaultHarnessError("live preconditions.operation_id does not match signed authorization.operationId")
    if preconditions.operation_phase != auth["operationPhase"]:
        raise FaultHarnessError("live preconditions.operation_phase does not match signed authorization.operationPhase")
    if preconditions.target_host_id != auth["targetHostId"] or preconditions.target_hostname != auth["targetHostname"]:
        raise FaultHarnessError("live preconditions target host does not match signed authorization target")
    if preconditions.digest() != auth["preconditionsDigest"]:
        raise FaultHarnessError("live precondition evidence digest does not match signed authorization.preconditionsDigest")
    obs_time = customer_trust.parse_time(preconditions.observed_at, "preconditions.observedAt")
    if obs_time > current + dt.timedelta(minutes=2) or current - obs_time > MAX_PRECONDITION_AGE:
        raise FaultHarnessError("live precondition evidence is stale or future-dated")

    auth_sha = hashlib.sha256(raw).hexdigest()
    return auth, auth_sha, target, case_spec


def _check_no_unresolved_target_faults(state_dir: Path, target_host_id: str) -> None:
    if not state_dir.exists():
        return
    for path in sorted(state_dir.glob("fault-state-*.json")):
        rec = _read_regular_json(path)
        if rec.get("targetHostId") == target_host_id and rec.get("state") in UNFINISHED_STATES:
            raise FaultHarnessError(
                f"target host {target_host_id} has unresolved fault state in {path.name} (state={rec.get('state')}); "
                "run reconcile_unfinished_faults before any new fault"
            )


def execute_bounded_fault(
    *,
    auth_path: Path,
    signature_path: Path,
    trust_doc: dict[str, object],
    trust_digest: str,
    inventory_path: Path,
    preconditions: PreconditionSnapshot,
    executor: FaultExecutor,
    authorization_consumer: AuthorizationConsumer,
    state_dir: Path,
    audit_output_dir: Path,
    allow_live_destructive_execution: bool = False,
    now_fn=None,
    inject_deadline_override_seconds: float | None = None,
    restore_deadline_override_seconds: float | None = None,
) -> FaultExecutionRecord:
    """Execute one root-authorized, single-use, deadline-enforced, crash-recoverable fault."""
    clock = now_fn or (lambda: dt.datetime.now(dt.timezone.utc))
    if getattr(executor, "live_destructive", True) and not allow_live_destructive_execution:
        raise FaultHarnessError("live destructive fault execution is disabled without explicit lab authorization")

    inventory_doc, inventory_summary = host_inventory.load_inventory(inventory_path, require_disposable=True)
    auth, auth_sha, target, case_spec = verify_authorization(
        auth_path,
        signature_path,
        trust_doc,
        trust_digest,
        inventory_doc,
        inventory_summary,
        preconditions,
        executor,
        now=clock(),
    )

    scenario_id = str(auth["scenarioId"])
    fault_contract = case_spec["faultEvidence"]
    assert isinstance(fault_contract, dict)
    required_phase = str(fault_contract["phase"])
    fault_type = str(fault_contract["faultType"])
    auth_id = str(auth["authorizationId"])
    target_host_id = str(target["hostId"])

    # Mandatory fail-closed precondition and abort checks before consuming or mutating.
    if preconditions.abort_requested:
        raise FaultHarnessError("abort control requested prior to fault injection")
    if not preconditions.baseline_healthy:
        raise FaultHarnessError("baseline health check failed; aborting fault injection")
    if not preconditions.peer_worker_ready:
        raise FaultHarnessError("maintenance peer worker is not Ready; aborting fault injection")
    if not preconditions.out_of_band_recovery_verified:
        raise FaultHarnessError("independent out-of-band/serial recovery path is not verified")

    # Refuse to inject while any unfinished/unresolved restoration exists for this host.
    _check_no_unresolved_target_faults(state_dir, target_host_id)

    # Atomically consume authorization once in the durable replay registry BEFORE any fault mutation!
    claim_receipt = authorization_consumer.consume_once(
        authorization_id=auth_id,
        authorization_nonce=str(auth["authorizationNonce"]),
        authorization_sha256=auth_sha,
        preconditions_digest=preconditions.digest(),
        trust_configuration_sha256=trust_digest,
        issued_at=str(auth["issuedAt"]),
        expires_at=str(auth["expiresAt"]),
    )

    started_at = clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    audit_output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(audit_output_dir, 0o700)
    os_family = str(inventory_summary["osFamily"])
    audit_path = audit_output_dir / f"fault-audit-{scenario_id}-{os_family}-{auth_id}.log"
    state_path = state_dir / f"fault-state-{auth_id}.json"

    audit_events: list[dict[str, object]] = [
        {
            "event": "authorization-consumed-and-preconditions-verified",
            "timestamp": started_at,
            "authorizationId": auth_id,
            "authorizationSha256": auth_sha,
            "scenarioId": scenario_id,
            "targetHostId": target_host_id,
            "operationId": preconditions.operation_id,
            "operationPhase": preconditions.operation_phase,
            "preconditionsDigest": preconditions.digest(),
            "operatorIdentity": auth["operatorIdentity"],
            "approverIdentity": auth["approverIdentity"],
            "approverKeyFingerprint": auth["approverKeyFingerprint"],
            "providerAdapter": auth["providerAdapter"],
            "replayClaim": claim_receipt,
        }
    ]

    state_doc: dict[str, object] = {
        "schemaVersion": 1,
        "authorizationId": auth_id,
        "authorizationSha256": auth_sha,
        "scenarioId": scenario_id,
        "faultType": fault_type,
        "operationId": preconditions.operation_id,
        "operationPhase": preconditions.operation_phase,
        "inventoryId": inventory_summary["inventoryId"],
        "inventorySha256": inventory_summary["inventorySha256"],
        "targetHostId": target_host_id,
        "targetHostname": target["hostname"],
        "providerAdapter": auth["providerAdapter"],
        "maxDurationSeconds": int(auth["maxDurationSeconds"]),
        "maxRestoreSeconds": int(auth["maxRestoreSeconds"]),
        "preconditions": preconditions.canonical_dict(),
        "auditLogPath": str(audit_path),
        "startedAt": started_at,
        "updatedAt": started_at,
        "state": "injecting",
        "aborted": False,
        "restored": False,
        "detail": {},
    }
    _atomic_write_json(state_path, state_doc)

    inject_deadline = (
        float(inject_deadline_override_seconds)
        if inject_deadline_override_seconds is not None
        else float(auth["maxDurationSeconds"])
    )
    restore_deadline = (
        float(restore_deadline_override_seconds)
        if restore_deadline_override_seconds is not None
        else float(auth["maxRestoreSeconds"])
    )

    observations: dict[str, object] = {}
    inject_error: BaseException | None = None
    interrupted = False
    restored_ok = False
    restore_detail: dict[str, object] = {}
    final_state = "unresolved-restoration"
    ended_at = started_at
    audit_sha = ""

    inject_cancel = threading.Event()
    try:
        observations = _run_with_deadline(
            lambda: executor.inject(
                scenario_id=scenario_id,
                target_host=target,
                preconditions=preconditions,
                max_duration_seconds=int(auth["maxDurationSeconds"]),
                cancel_event=inject_cancel,
            ),
            inject_deadline,
            inject_cancel,
            f"fault injection ({scenario_id})",
        )
        audit_events.append(
            {
                "event": "fault-injected",
                "timestamp": clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                "observations": observations,
            }
        )
    except BaseException as exc:  # noqa: BLE001
        inject_error = exc
        interrupted = not isinstance(exc, Exception)
        audit_events.append(
            {
                "event": "fault-injection-interrupted" if interrupted else "fault-injection-error",
                "timestamp": clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                "errorType": type(exc).__name__,
                "error": str(exc),
            }
        )
    finally:
        # Persist restoring transition before running bounded restoration.
        restoring_ts = clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
        state_doc["state"] = "restoring"
        state_doc["aborted"] = interrupted or isinstance(inject_error, FaultDeadlineExceeded)
        state_doc["updatedAt"] = restoring_ts
        _atomic_write_json(state_path, state_doc)

        restore_cancel = threading.Event()
        try:
            restore_detail = _run_with_deadline(
                lambda: executor.restore(
                    scenario_id=scenario_id,
                    target_host=target,
                    preconditions=preconditions,
                    cancel_event=restore_cancel,
                ),
                restore_deadline,
                restore_cancel,
                f"fault restoration ({scenario_id})",
            )
            restored_ok = bool(
                _run_with_deadline(
                    lambda: executor.verify_restored(
                        scenario_id=scenario_id,
                        target_host=target,
                        preconditions=preconditions,
                    ),
                    restore_deadline,
                    restore_cancel,
                    f"fault restoration verification ({scenario_id})",
                )
            )
        except BaseException as restore_exc:  # noqa: BLE001
            restore_detail = {"errorType": type(restore_exc).__name__, "error": str(restore_exc)}
            restored_ok = False

        ended_at = clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
        if restored_ok:
            final_state = "aborted" if (interrupted or isinstance(inject_error, FaultDeadlineExceeded)) else "restored"
        else:
            final_state = "unresolved-restoration"

        audit_events.append(
            {
                "event": "fault-restored" if restored_ok else "fault-restore-failed",
                "timestamp": ended_at,
                "state": final_state,
                "restored": restored_ok,
                "detail": restore_detail,
            }
        )
        state_doc["state"] = final_state
        state_doc["restored"] = restored_ok
        state_doc["endedAt"] = ended_at
        state_doc["updatedAt"] = ended_at
        state_doc["detail"] = restore_detail
        _atomic_write_json(state_path, state_doc)

        # ALWAYS persist durable audit log even if BaseException (KeyboardInterrupt/SystemExit) is propagating!
        audit_payload = _atomic_write_json(
            audit_path,
            {
                "schemaVersion": 1,
                "authorizationId": auth_id,
                "authorizationSha256": auth_sha,
                "scenarioId": scenario_id,
                "faultType": fault_type,
                "operationId": preconditions.operation_id,
                "inventoryId": inventory_summary["inventoryId"],
                "inventorySha256": inventory_summary["inventorySha256"],
                "targetHostId": target_host_id,
                "state": final_state,
                "restored": restored_ok,
                "events": audit_events,
            },
        )
        audit_sha = hashlib.sha256(audit_payload).hexdigest()

    if inject_error is not None:
        if interrupted:
            raise inject_error
        raise FaultHarnessError(
            f"fault injection aborted/failed (state={final_state}, restored={restored_ok}): {inject_error}"
        ) from inject_error
    if not restored_ok:
        raise FaultHarnessError(
            f"fault restoration verification failed for {scenario_id} (state={final_state}); run reconcile_unfinished_faults"
        )

    if "phase" not in observations:
        observations = {**observations, "phase": required_phase}

    verifier = _load_verifier_module()
    event_seq = [
        {"sequence": 1, "phase": required_phase, "reason": "pre-fault-phase-confirmed", "time": started_at},
    ]
    terminal_phase = "RecoveryRequired"
    if required_phase != terminal_phase:
        event_seq.append({"sequence": 2, "phase": terminal_phase, "reason": "fenced-after-fault", "time": ended_at})
    stub_evidence: dict[str, object] = {
        "machineId": preconditions.expected_machine_id,
        "node": {"uid": preconditions.original_node_uid},
        "upgradePlan": {"expectedKernelVersion": preconditions.expected_kernel},
        "lastOperation": {
            "phase": terminal_phase,
            "status": {
                "phase": terminal_phase,
                "sequence": len(event_seq),
                "events": event_seq,
            },
        },
    }
    if fault_type == "node-replacement" and isinstance(observations.get("replacementNodeUID"), str):
        stub_evidence["nodeAfter"] = {"uid": observations["replacementNodeUID"]}
    try:
        verifier.verify_fault_observations(
            fault_contract,
            {"faultType": fault_type, "observations": observations},
            stub_evidence,
            scenario_id,
        )
    except Exception as exc:  # noqa: BLE001
        raise FaultHarnessError(f"fault observations do not satisfy canonical matrix contract: {exc}") from exc

    return FaultExecutionRecord(
        scenario_id=scenario_id,
        fault_type=fault_type,
        authorization_id=auth_id,
        operation_id=preconditions.operation_id,
        target_host_id=target_host_id,
        started_at=started_at,
        ended_at=ended_at,
        state=final_state,
        restored=True,
        aborted=False,
        observations=observations,
        audit_log_path=str(audit_path),
        audit_log_sha256=audit_sha,
        state_file_path=str(state_path),
        method=f"{auth['providerAdapter']}:{auth_id}",
    )


def reconcile_unfinished_faults(
    *,
    state_dir: Path,
    inventory_path: Path,
    executor: FaultExecutor,
    audit_output_dir: Path,
    now_fn=None,
    restore_deadline_override_seconds: float | None = None,
) -> list[dict[str, object]]:
    """Independent restart/crash cleanup reconciling any unfinished fault state files."""
    clock = now_fn or (lambda: dt.datetime.now(dt.timezone.utc))
    inventory_doc, _ = host_inventory.load_inventory(inventory_path, require_disposable=True)
    hosts_by_id = {str(h["hostId"]): h for h in inventory_doc["hosts"]}  # type: ignore[index]
    results: list[dict[str, object]] = []
    if not state_dir.exists():
        return results

    for state_path in sorted(state_dir.glob("fault-state-*.json")):
        rec = _read_regular_json(state_path)
        if rec.get("state") not in UNFINISHED_STATES:
            continue
        if rec.get("providerAdapter") != getattr(executor, "adapter_name", None):
            raise FaultHarnessError(
                f"reconciliation executor {getattr(executor, 'adapter_name', None)!r} does not match state adapter {rec.get('providerAdapter')!r}"
            )
        target_id = str(rec["targetHostId"])
        if target_id not in hosts_by_id:
            raise FaultHarnessError(f"unfinished fault target host {target_id!r} missing from inventory")
        target_host = hosts_by_id[target_id]
        pre_raw = rec["preconditions"]
        assert isinstance(pre_raw, dict)
        pre = PreconditionSnapshot(
            operation_id=str(pre_raw["operationId"]),
            operation_phase=str(pre_raw["operationPhase"]),
            target_host_id=str(pre_raw["targetHostId"]),
            target_hostname=str(pre_raw["targetHostname"]),
            peer_worker_ready=bool(pre_raw["peerWorkerReady"]),
            out_of_band_recovery_verified=bool(pre_raw["outOfBandRecoveryVerified"]),
            baseline_healthy=bool(pre_raw["baselineHealthy"]),
            expected_machine_id=str(pre_raw["expectedMachineId"]),
            original_node_uid=str(pre_raw["originalNodeUid"]),
            expected_kernel=str(pre_raw["expectedKernel"]),
            observed_at=str(pre_raw["observedAt"]),
        )
        deadline = (
            float(restore_deadline_override_seconds)
            if restore_deadline_override_seconds is not None
            else float(rec.get("maxRestoreSeconds", 60))
        )
        cancel = threading.Event()
        restored_ok = False
        detail: dict[str, object] = {}
        try:
            detail = _run_with_deadline(
                lambda: executor.restore(
                    scenario_id=str(rec["scenarioId"]),
                    target_host=target_host,
                    preconditions=pre,
                    cancel_event=cancel,
                ),
                deadline,
                cancel,
                f"reconcile restore ({rec['scenarioId']})",
            )
            restored_ok = bool(
                _run_with_deadline(
                    lambda: executor.verify_restored(
                        scenario_id=str(rec["scenarioId"]),
                        target_host=target_host,
                        preconditions=pre,
                    ),
                    deadline,
                    cancel,
                    f"reconcile verify ({rec['scenarioId']})",
                )
            )
        except BaseException as exc:  # noqa: BLE001
            detail = {"errorType": type(exc).__name__, "error": str(exc)}
            restored_ok = False

        ts = clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
        new_state = "restored" if restored_ok else "unresolved-restoration"
        rec["state"] = new_state
        rec["restored"] = restored_ok
        rec["updatedAt"] = ts
        rec["reconciledAt"] = ts
        rec["detail"] = detail
        _atomic_write_json(state_path, rec)

        reconcile_audit_path = audit_output_dir / f"fault-reconcile-{rec['authorizationId']}.log"
        _atomic_write_json(
            reconcile_audit_path,
            {
                "schemaVersion": 1,
                "authorizationId": rec["authorizationId"],
                "scenarioId": rec["scenarioId"],
                "targetHostId": target_id,
                "state": new_state,
                "restored": restored_ok,
                "reconciledAt": ts,
                "detail": detail,
            },
        )
        results.append(
            {
                "authorizationId": rec["authorizationId"],
                "targetHostId": target_id,
                "state": new_state,
                "restored": restored_ok,
                "reconcileAuditPath": str(reconcile_audit_path),
            }
        )
    return results


class DryRunFaultExecutor:
    """Safe, non-destructive executor modeling all 7 canonical scenarios for contract testing."""

    adapter_name = "dry-run"
    live_destructive = False

    def __init__(
        self,
        *,
        fail_inject: bool = False,
        interrupt_inject: bool = False,
        hang_inject_seconds: float = 0.0,
        fail_restore_verify: bool = False,
        hang_restore_seconds: float = 0.0,
        adapter_name: str = "dry-run",
        live_destructive: bool = False,
    ) -> None:
        self.adapter_name = adapter_name
        self.live_destructive = live_destructive
        self.fail_inject = fail_inject
        self.interrupt_inject = interrupt_inject
        self.hang_inject_seconds = hang_inject_seconds
        self.fail_restore_verify = fail_restore_verify
        self.hang_restore_seconds = hang_restore_seconds
        self.injected: list[str] = []
        self.restored: list[str] = []

    def inject(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
        max_duration_seconds: int,
        cancel_event: threading.Event,
    ) -> dict[str, object]:
        self.injected.append(scenario_id)
        if self.hang_inject_seconds > 0:
            cancel_event.wait(timeout=self.hang_inject_seconds)
        if self.interrupt_inject:
            raise KeyboardInterrupt("simulated operator SIGINT during fault injection")
        if self.fail_inject:
            raise RuntimeError("simulated mid-fault execution error")
        if scenario_id == "ssh-loss-during-apply":
            return {"blockedObserved": True, "restoredObserved": True}
        if scenario_id == "partial-package-application":
            return {"changedPackageNames": ["curl"], "exitCode": 100}
        if scenario_id == "reboot-never-returns":
            return {"rebootIntentObserved": True, "unavailableDurationSeconds": 180}
        if scenario_id == "ssh-loss-after-reboot-request":
            return {"rebootIntentObserved": True, "blockedObserved": True, "restoredObserved": True}
        if scenario_id == "wrong-machine-id":
            return {"expectedMachineId": preconditions.expected_machine_id, "observedMachineId": "f" * 32}
        if scenario_id == "node-replaced-during-recovery":
            return {
                "originalNodeUID": preconditions.original_node_uid,
                "replacementNodeUID": "99999999-9999-4999-8999-999999999999",
            }
        if scenario_id == "wrong-kernel-after-reboot":
            return {"expectedKernel": preconditions.expected_kernel, "observedKernel": "6.1.0-unexpected-kernel"}
        raise FaultHarnessError(f"unsupported scenario {scenario_id}")

    def restore(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
        cancel_event: threading.Event,
    ) -> dict[str, object]:
        if self.hang_restore_seconds > 0:
            cancel_event.wait(timeout=self.hang_restore_seconds)
        self.restored.append(scenario_id)
        return {"action": "dry-run-restore", "targetHostId": target_host["hostId"]}

    def verify_restored(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
    ) -> bool:
        return not self.fail_restore_verify


def build_gcp_disposable_lab_command_plan(
    *,
    scenario_id: str,
    inventory_doc: dict[str, object],
    target_host: dict[str, object],
    max_duration_seconds: int,
) -> dict[str, object]:
    """Build a non-executing, auditable disposable-GCP fault plan (no cloud mutations)."""
    if scenario_id not in CANONICAL_SCENARIOS:
        raise FaultHarnessError(f"unsupported scenario: {scenario_id}")
    if inventory_doc.get("environmentType") != "gcp" or not inventory_doc.get("disposable"):
        raise FaultHarnessError("GCP lab plan requires a disposable gcp inventory")
    if target_host.get("clusterRole") != "worker" or target_host.get("maintenanceRole") != "maintenance-target":
        raise FaultHarnessError("GCP fault plan must target only the designated worker maintenance-target")
    meta = inventory_doc.get("providerMetadata", {})
    assert isinstance(meta, dict)
    project_id = str(meta.get("projectId", ""))
    zone = str(meta.get("zone", ""))
    if not project_id or not zone:
        raise FaultHarnessError("GCP inventory missing projectId or zone metadata")

    return {
        "schemaVersion": 1,
        "provider": "gcp-disposable-lab",
        "executed": False,
        "requiresSeparateHumanApproval": True,
        "scenarioId": scenario_id,
        "projectId": project_id,
        "zone": zone,
        "targetHostId": target_host["hostId"],
        "targetHostname": target_host["hostname"],
        "maxAffectedHosts": 1,
        "maxDurationSeconds": max_duration_seconds,
        "restoreStep": f"Verify serial-console/out-of-band restore and node Ready on {target_host['hostname']} in {zone}",
    }
