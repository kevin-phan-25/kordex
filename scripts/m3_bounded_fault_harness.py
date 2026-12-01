#!/usr/bin/env python3
"""Bounded disposable-lab fault harness for the seven canonical M3 failure scenarios.

Strictly separates harness implementation from authorization to execute qualification faults:
- Fails closed without a valid Ed25519-signed single-scenario authorization document.
- Enforces disposable=true inventory, exact single worker target (never control-plane),
  maxAffectedHosts=1, distinct operator/approver identities, timeout bounds, live
  precondition checks, abort controls, and guaranteed cleanup/restoration verification.
- Emits raw audit logs and case observations compatible with
  tests/integration/record_host_upgrade_fault.py and scripts/verify-host-upgrade-qualification.py.
"""

from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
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
    """Raised whenever authorization, preconditions, target bounds, or restoration fail closed."""


@dataclass(frozen=True)
class PreconditionSnapshot:
    operation_id: str
    operation_phase: str
    peer_worker_ready: bool
    out_of_band_recovery_verified: bool
    baseline_healthy: bool
    expected_machine_id: str
    original_node_uid: str
    expected_kernel: str
    abort_requested: bool = False


@dataclass(frozen=True)
class FaultExecutionRecord:
    scenario_id: str
    fault_type: str
    authorization_id: str
    target_host_id: str
    started_at: str
    ended_at: str
    restored: bool
    aborted: bool
    observations: dict[str, object]
    audit_log_path: str
    audit_log_sha256: str
    method: str


class FaultExecutor(Protocol):
    """Narrow provider-neutral fault adapter interface for disposable lab scenarios."""

    def inject(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
        max_duration_seconds: int,
    ) -> dict[str, object]: ...

    def restore(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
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
    approver_public_key_pem: bytes,
    inventory_doc: dict[str, object],
    inventory_summary: dict[str, object],
    *,
    now: dt.datetime | None = None,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    """Fail-closed validation of signed single-scenario fault authorization and target host."""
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

    try:
        customer_trust.verify_signature(raw, signature, approver_public_key_pem)
    except customer_trust.TrustError as exc:
        raise FaultHarnessError("fault authorization Ed25519 signature verification failed") from exc

    if auth["operatorIdentity"] == auth["approverIdentity"]:
        raise FaultHarnessError("fault operatorIdentity and approverIdentity must be distinct")

    current = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    issued = customer_trust.parse_time(auth["issuedAt"], "authorization.issuedAt")
    expires = customer_trust.parse_time(auth["expiresAt"], "authorization.expiresAt")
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

    matrix = _load_matrix()
    scenario_id = str(auth["scenarioId"])
    case_spec = matrix[scenario_id]
    min_unavail = case_spec.get("faultEvidence", {}).get("minimumUnavailableSeconds")  # type: ignore[union-attr]
    if isinstance(min_unavail, int) and int(auth["maxDurationSeconds"]) < min_unavail:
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

    return auth, target, case_spec


def execute_bounded_fault(
    *,
    auth_path: Path,
    signature_path: Path,
    approver_public_key_pem: bytes,
    inventory_path: Path,
    preconditions: PreconditionSnapshot,
    executor: FaultExecutor,
    audit_output_dir: Path,
    now_fn=None,
) -> FaultExecutionRecord:
    """Execute one authorized bounded disposable-lab fault with guaranteed restore & audit output."""
    clock = now_fn or (lambda: dt.datetime.now(dt.timezone.utc))
    inventory_doc, inventory_summary = host_inventory.load_inventory(inventory_path, require_disposable=True)
    auth, target, case_spec = verify_authorization(
        auth_path,
        signature_path,
        approver_public_key_pem,
        inventory_doc,
        inventory_summary,
        now=clock(),
    )

    scenario_id = str(auth["scenarioId"])
    fault_contract = case_spec["faultEvidence"]
    assert isinstance(fault_contract, dict)
    required_phase = str(fault_contract["phase"])
    fault_type = str(fault_contract["faultType"])

    # Mandatory fail-closed precondition and abort checks before any fault mutation.
    if preconditions.abort_requested:
        raise FaultHarnessError("abort control requested prior to fault injection")
    if not preconditions.baseline_healthy:
        raise FaultHarnessError("baseline health check failed; aborting fault injection")
    if not preconditions.peer_worker_ready:
        raise FaultHarnessError("maintenance peer worker is not Ready; aborting fault injection")
    if not preconditions.out_of_band_recovery_verified:
        raise FaultHarnessError("independent out-of-band/serial recovery path is not verified")
    if preconditions.operation_phase != required_phase:
        raise FaultHarnessError(
            f"operation phase {preconditions.operation_phase!r} does not match required scenario phase {required_phase!r}"
        )

    started_dt = clock().astimezone(dt.timezone.utc)
    started_at = started_dt.isoformat().replace("+00:00", "Z")
    audit_events: list[dict[str, object]] = [
        {
            "event": "preconditions-verified",
            "timestamp": started_at,
            "authorizationId": auth["authorizationId"],
            "scenarioId": scenario_id,
            "targetHostId": target["hostId"],
            "operationId": preconditions.operation_id,
            "operationPhase": preconditions.operation_phase,
            "operatorIdentity": auth["operatorIdentity"],
            "approverIdentity": auth["approverIdentity"],
            "providerAdapter": auth["providerAdapter"],
        }
    ]

    observations: dict[str, object] = {}
    inject_error: Exception | None = None
    restored_ok = False
    restore_detail: dict[str, object] = {}

    try:
        observations = executor.inject(
            scenario_id=scenario_id,
            target_host=target,
            preconditions=preconditions,
            max_duration_seconds=int(auth["maxDurationSeconds"]),
        )
        audit_events.append(
            {
                "event": "fault-injected",
                "timestamp": clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                "observations": observations,
            }
        )
    except Exception as exc:  # noqa: BLE001
        inject_error = exc
        audit_events.append(
            {
                "event": "fault-injection-error",
                "timestamp": clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                "error": str(exc),
            }
        )
    finally:
        # Always attempt bounded restoration and independently verify cleanup.
        try:
            restore_detail = executor.restore(
                scenario_id=scenario_id,
                target_host=target,
                preconditions=preconditions,
            )
            restored_ok = bool(
                executor.verify_restored(
                    scenario_id=scenario_id,
                    target_host=target,
                    preconditions=preconditions,
                )
            )
        except Exception as restore_exc:  # noqa: BLE001
            restore_detail = {"error": str(restore_exc)}
            restored_ok = False
        ended_at = clock().astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
        audit_events.append(
            {
                "event": "fault-restored" if restored_ok else "fault-restore-failed",
                "timestamp": ended_at,
                "restored": restored_ok,
                "detail": restore_detail,
            }
        )

    audit_output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(audit_output_dir, 0o700)
    os_family = str(inventory_summary["osFamily"])
    audit_path = audit_output_dir / f"fault-audit-{scenario_id}-{os_family}-{auth['authorizationId']}.log"
    audit_payload = customer_trust.canonical_json(
        {
            "schemaVersion": 1,
            "authorizationId": auth["authorizationId"],
            "scenarioId": scenario_id,
            "faultType": fault_type,
            "inventoryId": inventory_summary["inventoryId"],
            "inventorySha256": inventory_summary["inventorySha256"],
            "targetHostId": target["hostId"],
            "events": audit_events,
        }
    )
    fd = os.open(audit_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(audit_payload)
        stream.flush()
        os.fsync(stream.fileno())
    audit_sha = hashlib.sha256(audit_payload).hexdigest()

    if inject_error is not None:
        raise FaultHarnessError(f"fault injection aborted/failed (restored={restored_ok}): {inject_error}") from inject_error
    if not restored_ok:
        raise FaultHarnessError(f"fault restoration verification failed for {scenario_id}; manual lab recovery required")

    if "phase" not in observations:
        observations = {**observations, "phase": required_phase}

    # Validate emitted observations against the canonical qualification verifier rules.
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
        authorization_id=str(auth["authorizationId"]),
        target_host_id=str(target["hostId"]),
        started_at=started_at,
        ended_at=ended_at,
        restored=True,
        aborted=False,
        observations=observations,
        audit_log_path=str(audit_path),
        audit_log_sha256=audit_sha,
        method=f"{auth['providerAdapter']}:{auth['authorizationId']}",
    )


class DryRunFaultExecutor:
    """Safe, non-destructive executor modeling all 7 canonical scenarios for contract testing."""

    def __init__(self, *, fail_inject: bool = False, fail_restore_verify: bool = False) -> None:
        self.fail_inject = fail_inject
        self.fail_restore_verify = fail_restore_verify
        self.injected: list[str] = []
        self.restored: list[str] = []

    def inject(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
        max_duration_seconds: int,
    ) -> dict[str, object]:
        self.injected.append(scenario_id)
        if self.fail_inject:
            raise RuntimeError("simulated mid-fault execution error")
        if scenario_id == "ssh-loss-during-apply":
            return {"blockedObserved": True, "restoredObserved": True}
        if scenario_id == "partial-package-application":
            return {"changedPackageNames": ["curl"], "exitCode": 100}
        if scenario_id == "reboot-never-returns":
            return {"rebootIntentObserved": True, "unavailableDurationSeconds": max(120, min(max_duration_seconds, 180))}
        if scenario_id == "ssh-loss-after-reboot-request":
            return {"rebootIntentObserved": True, "blockedObserved": True, "restoredObserved": True}
        if scenario_id == "wrong-machine-id":
            return {
                "expectedMachineId": preconditions.expected_machine_id,
                "observedMachineId": "f" * 32 if preconditions.expected_machine_id != "f" * 32 else "e" * 32,
            }
        if scenario_id == "node-replaced-during-recovery":
            return {
                "originalNodeUID": preconditions.original_node_uid,
                "replacementNodeUID": "99999999-9999-4999-8999-999999999999",
            }
        if scenario_id == "wrong-kernel-after-reboot":
            return {
                "expectedKernel": preconditions.expected_kernel,
                "observedKernel": preconditions.expected_kernel + "-alt",
            }
        raise FaultHarnessError(f"unsupported scenario: {scenario_id}")

    def restore(
        self,
        *,
        scenario_id: str,
        target_host: dict[str, object],
        preconditions: PreconditionSnapshot,
    ) -> dict[str, object]:
        self.restored.append(scenario_id)
        return {"mode": "dry-run", "targetHostId": target_host["hostId"], "restored": True}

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
    """Generate a non-executing, narrowly scoped GCP disposable-lab review plan for one scenario.

    Does NOT execute any cloud command. Enforces disposable project/label/single-instance bounds.
    """
    if scenario_id not in CANONICAL_SCENARIOS:
        raise FaultHarnessError(f"unsupported scenario: {scenario_id}")
    meta = inventory_doc.get("providerMetadata")
    host_meta = target_host.get("providerMetadata")
    if (
        inventory_doc.get("environmentType") != "gcp"
        or inventory_doc.get("disposable") is not True
        or not isinstance(meta, dict)
        or meta.get("disposableLabel") != "kordex-disposable=qualification"
        or not isinstance(host_meta, dict)
        or not host_meta.get("gcpInstanceName")
    ):
        raise FaultHarnessError("GCP lab plan requires disposable GCP inventory with kordex-disposable=qualification")
    return {
        "schemaVersion": 1,
        "executed": False,
        "requiresSeparateHumanApproval": True,
        "scenarioId": scenario_id,
        "projectId": meta["projectId"],
        "zone": meta["zone"],
        "targetInstance": host_meta["gcpInstanceName"],
        "targetManagementIp": target_host["network"]["managementAddress"],  # type: ignore[index]
        "maxAffectedHosts": 1,
        "maxDurationSeconds": max_duration_seconds,
        "scopeGuard": f"single-instance:{host_meta['gcpInstanceName']}:no-control-plane:no-public-ip",
    }
