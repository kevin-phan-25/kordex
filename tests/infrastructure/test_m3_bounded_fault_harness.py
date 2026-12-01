"""Contract and fail-closed tests for the M3 bounded disposable-lab fault harness."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "inventory"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_bounded_fault_harness as harness  # noqa: E402
import m3_customer_trust as customer_trust  # noqa: E402
import m3_host_inventory as host_inventory  # noqa: E402


def _load_recorder():
    spec = importlib.util.spec_from_file_location(
        "record_host_upgrade_fault",
        REPO_ROOT / "tests" / "integration" / "record_host_upgrade_fault.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _gen_ed25519(directory: Path, name: str) -> tuple[Path, bytes]:
    priv = directory / f"{name}.key.pem"
    pub = directory / f"{name}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, stderr=subprocess.DEVNULL)
    return priv, pub.read_bytes()


def _sign(priv: Path, payload: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="kordex-fault-sign-") as td:
        in_p = Path(td) / "in"
        out_p = Path(td) / "sig"
        in_p.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(in_p), "-out", str(out_p)],
            check=True, stderr=subprocess.DEVNULL,
        )
        return out_p.read_bytes()


class TestM3BoundedFaultHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="kordex-fault-harness-")
        self.root = Path(self.tmp.name)
        self.approver_priv, self.approver_pub = _gen_ed25519(self.root, "approver")
        self.inventory_path = FIXTURES_DIR / "bare-metal-debian138.json"
        self.inv_doc, self.inv_summary = host_inventory.load_inventory(self.inventory_path, require_disposable=True)
        self.matrix = harness._load_matrix()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_auth(self, scenario_id: str, **overrides) -> tuple[Path, Path]:
        now = dt.datetime.now(dt.timezone.utc)
        doc = {
            "schemaVersion": 1,
            "authorizationId": f"auth-{scenario_id}-001",
            "scenarioId": scenario_id,
            "inventoryId": self.inv_summary["inventoryId"],
            "inventorySha256": self.inv_summary["inventorySha256"],
            "disposableEnvironmentConfirmed": True,
            "targetHostId": "bm-dc1-wk-01",
            "targetHostname": "bm-wk-01.dc1.internal",
            "targetClusterRole": "worker",
            "targetMaintenanceRole": "maintenance-target",
            "maxAffectedHosts": 1,
            "maxDurationSeconds": 180,
            "operatorIdentity": "kiqt-fault-operator-01",
            "approverIdentity": "kiqt-fault-approver-01",
            "issuedAt": (now - dt.timedelta(minutes=2)).isoformat().replace("+00:00", "Z"),
            "expiresAt": (now + dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            "abortContact": "oncall-lab@kordex.internal",
            "restoreMethod": "automated-out-of-band-restore-verified",
            "providerAdapter": "dry-run",
        }
        doc.update(overrides)
        raw = customer_trust.canonical_json(doc)
        auth_p = self.root / f"{scenario_id}-{uuid.uuid4().hex[:6]}.json"
        sig_p = self.root / f"{auth_p.name}.sig"
        auth_p.write_bytes(raw)
        sig_p.write_bytes(_sign(self.approver_priv, raw))
        return auth_p, sig_p

    def _preconditions(self, scenario_id: str, **overrides) -> harness.PreconditionSnapshot:
        phase = str(self.matrix[scenario_id]["faultEvidence"]["phase"])
        base = dict(
            operation_id=str(uuid.uuid4()),
            operation_phase=phase,
            peer_worker_ready=True,
            out_of_band_recovery_verified=True,
            baseline_healthy=True,
            expected_machine_id="11111111111111111111111111111102",
            original_node_uid="11111111-1111-4111-8111-111111111102",
            expected_kernel="6.12.57+deb13-amd64",
            abort_requested=False,
        )
        base.update(overrides)
        return harness.PreconditionSnapshot(**base)

    def test_all_seven_canonical_scenarios_execute_restore_and_attach_to_recorder(self) -> None:
        recorder = _load_recorder()
        audit_dir = self.root / "audits"
        evidence_dir = self.root / "evidence"
        evidence_dir.mkdir(mode=0o700)

        for scenario_id in harness.CANONICAL_SCENARIOS:
            with self.subTest(scenario=scenario_id):
                auth_p, sig_p = self._write_auth(scenario_id)
                executor = harness.DryRunFaultExecutor()
                pre = self._preconditions(scenario_id)
                t0 = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=5)
                record = harness.execute_bounded_fault(
                    auth_path=auth_p,
                    signature_path=sig_p,
                    approver_public_key_pem=self.approver_pub,
                    inventory_path=self.inventory_path,
                    preconditions=pre,
                    executor=executor,
                    audit_output_dir=audit_dir,
                )
                t1 = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5)
                self.assertTrue(record.restored)
                self.assertEqual(executor.injected, [scenario_id])
                self.assertEqual(executor.restored, [scenario_id])
                self.assertTrue(Path(record.audit_log_path).is_file())

                # Prove native compatibility with tests/integration/record_host_upgrade_fault.py!
                ev_path = evidence_dir / f"{scenario_id}-debian.json"
                phase = pre.operation_phase
                events = [{"sequence": 1, "phase": phase, "reason": "phase-reached", "time": record.started_at}]
                if phase != "RecoveryRequired":
                    events.append({"sequence": 2, "phase": "RecoveryRequired", "reason": "fenced", "time": record.ended_at})
                ev_doc = {
                    "mode": "execute",
                    "qualificationCase": scenario_id,
                    "osFamily": "debian",
                    "outcome": "RecoveryRequired",
                    "startedAt": t0.isoformat().replace("+00:00", "Z"),
                    "finishedAt": t1.isoformat().replace("+00:00", "Z"),
                    "machineId": pre.expected_machine_id,
                    "node": {"uid": pre.original_node_uid},
                    "upgradePlan": {"expectedKernelVersion": pre.expected_kernel},
                    "lastOperation": {
                        "phase": "RecoveryRequired",
                        "status": {"phase": "RecoveryRequired", "sequence": len(events), "events": events},
                    },
                }
                if scenario_id == "node-replaced-during-recovery":
                    ev_doc["nodeAfter"] = {"uid": record.observations["replacementNodeUID"]}
                ev_path.write_text(json.dumps(ev_doc), encoding="utf-8")
                attached = recorder.attach(
                    ev_path,
                    record.method,
                    record.started_at,
                    record.ended_at,
                    f"audit:{record.authorization_id}",
                    "kiqt-fault-operator-01",
                    Path(record.audit_log_path),
                    record.observations,
                )
                self.assertTrue(attached.is_file())
                updated = json.loads(ev_path.read_text(encoding="utf-8"))
                self.assertEqual(updated["injection"]["faultType"], record.fault_type)
                self.assertEqual(updated["injection"]["evidenceSHA256"], record.audit_log_sha256)

    def test_fails_closed_on_missing_or_invalid_auth_control_plane_and_preconditions(self) -> None:
        audit_dir = self.root / "fail-audits"
        executor = harness.DryRunFaultExecutor()

        # 1. Invalid signature rejected.
        auth_p, sig_p = self._write_auth("ssh-loss-during-apply")
        sig_p.write_bytes(b"\x00" * 64)
        with self.assertRaises(harness.FaultHarnessError):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, approver_public_key_pem=self.approver_pub,
                inventory_path=self.inventory_path, preconditions=self._preconditions("ssh-loss-during-apply"),
                executor=executor, audit_output_dir=audit_dir,
            )
        self.assertEqual(executor.injected, [])

        # 2. Same operator and approver identity rejected.
        auth_p, sig_p = self._write_auth("ssh-loss-during-apply", approverIdentity="kiqt-fault-operator-01")
        with self.assertRaises(harness.FaultHarnessError):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, approver_public_key_pem=self.approver_pub,
                inventory_path=self.inventory_path, preconditions=self._preconditions("ssh-loss-during-apply"),
                executor=executor, audit_output_dir=audit_dir,
            )

        # 3. Targeting control-plane rejected.
        auth_p, sig_p = self._write_auth(
            "ssh-loss-during-apply", targetHostId="bm-dc1-cp-01", targetHostname="bm-cp-01.dc1.internal"
        )
        with self.assertRaises(harness.FaultHarnessError):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, approver_public_key_pem=self.approver_pub,
                inventory_path=self.inventory_path, preconditions=self._preconditions("ssh-loss-during-apply"),
                executor=executor, audit_output_dir=audit_dir,
            )

        # 4. Wrong operation phase, unhealthy peer, missing OOB recovery, or abort control rejected.
        auth_p, sig_p = self._write_auth("ssh-loss-during-apply")
        for bad_kwargs in (
            {"operation_phase": "Rebooting"},
            {"peer_worker_ready": False},
            {"out_of_band_recovery_verified": False},
            {"abort_requested": True},
        ):
            with self.assertRaises(harness.FaultHarnessError):
                harness.execute_bounded_fault(
                    auth_path=auth_p, signature_path=sig_p, approver_public_key_pem=self.approver_pub,
                    inventory_path=self.inventory_path,
                    preconditions=self._preconditions("ssh-loss-during-apply", **bad_kwargs),
                    executor=executor, audit_output_dir=audit_dir,
                )
        self.assertEqual(executor.injected, [])

        # 5. Mid-fault error STILL runs guaranteed restore() and persists audit log!
        failing_exec = harness.DryRunFaultExecutor(fail_inject=True)
        with self.assertRaises(harness.FaultHarnessError):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, approver_public_key_pem=self.approver_pub,
                inventory_path=self.inventory_path, preconditions=self._preconditions("ssh-loss-during-apply"),
                executor=failing_exec, audit_output_dir=audit_dir,
            )
        self.assertEqual(failing_exec.restored, ["ssh-loss-during-apply"])

    def test_gcp_disposable_lab_plan_is_non_executing_and_bounded(self) -> None:
        gcp_doc, _ = host_inventory.load_inventory(FIXTURES_DIR / "gcp-disposable-lab-rhel98.json", require_disposable=True)
        target = gcp_doc["hosts"][1]
        plan = harness.build_gcp_disposable_lab_command_plan(
            scenario_id="reboot-never-returns",
            inventory_doc=gcp_doc,
            target_host=target,
            max_duration_seconds=180,
        )
        self.assertIs(plan["executed"], False)
        self.assertIs(plan["requiresSeparateHumanApproval"], True)
        self.assertEqual(plan["projectId"], "kordex-fleet-platform-515416")
        self.assertEqual(plan["zone"], "us-east1-b")
        self.assertEqual(plan["maxAffectedHosts"], 1)


if __name__ == "__main__":
    unittest.main()
