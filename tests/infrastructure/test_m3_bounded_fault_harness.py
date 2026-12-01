"""Contract, security, deadline, interruption, replay, and crash-recovery tests for the M3 fault harness."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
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


def _gen_ed25519(directory: Path, name: str) -> tuple[Path, bytes, str]:
    priv = directory / f"{name}.key.pem"
    pub = directory / f"{name}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, stderr=subprocess.DEVNULL)
    pub_bytes = pub.read_bytes()
    return priv, pub_bytes, customer_trust.fingerprint(pub_bytes)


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


class FileBackedSingleUseTestConsumer:
    """TEST-ONLY atomic single-use authorization consumer for unit tests (production uses kordex-replay-registry)."""

    def __init__(self, ledger_path: Path) -> None:
        self._path = ledger_path
        self._consumed: dict[str, dict[str, str]] = {}
        self._nonces: set[str] = set()
        self._seq = 0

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
        if authorization_id in self._consumed or authorization_nonce in self._nonces:
            raise harness.FaultHarnessError(f"duplicate or replayed fault authorization rejected: {authorization_id}")
        self._seq += 1
        self._consumed[authorization_id] = {
            "nonce": authorization_nonce,
            "authSha": authorization_sha256,
            "preDigest": preconditions_digest,
        }
        self._nonces.add(authorization_nonce)
        self._path.write_text(json.dumps(self._consumed, sort_keys=True) + "\n", encoding="utf-8")
        return {"authorizationId": authorization_id, "sequence": self._seq, "registryIdentity": "unit-test-consumer"}


class TestM3BoundedFaultHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="kordex-fault-harness-")
        self.root = Path(self.tmp.name)
        self.approver_priv, self.approver_pub, self.approver_fp = _gen_ed25519(self.root, "approver")
        self.collector_priv, self.collector_pub, self.collector_fp = _gen_ed25519(self.root, "collector")
        self.rogue_priv, self.rogue_pub, self.rogue_fp = _gen_ed25519(self.root, "rogue")
        self.inventory_path = FIXTURES_DIR / "bare-metal-debian138.json"
        self.inv_doc, self.inv_summary = host_inventory.load_inventory(self.inventory_path, require_disposable=True)
        self.matrix = harness._load_matrix()
        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        issued = (self.now - dt.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        expires = (self.now + dt.timedelta(days=10)).isoformat().replace("+00:00", "Z")
        self.trust_doc = {
            "schemaVersion": 1,
            "customerId": "kordex-internal-qualification",
            "sequence": 1,
            "issuedAt": issued,
            "expiresAt": expires,
            "keys": [
                {
                    "identity": "kiqt-fault-approver-01",
                    "role": "deployment-approver",
                    "fingerprint": self.approver_fp,
                    "publicKeyPem": self.approver_pub.decode("ascii"),
                    "validFrom": issued,
                    "validUntil": expires,
                    "revokedAt": None,
                },
                {
                    "identity": "kiqt-collector-01",
                    "role": "collector",
                    "fingerprint": self.collector_fp,
                    "publicKeyPem": self.collector_pub.decode("ascii"),
                    "validFrom": issued,
                    "validUntil": expires,
                    "revokedAt": None,
                },
            ],
        }
        self.trust_digest = hashlib.sha256(customer_trust.canonical_json(self.trust_doc)).hexdigest()
        self.consumer = FileBackedSingleUseTestConsumer(self.root / "consumed.json")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _preconditions(self, scenario_id: str, **overrides) -> harness.PreconditionSnapshot:
        phase = str(self.matrix[scenario_id]["faultEvidence"]["phase"])
        base = dict(
            operation_id=f"op-{uuid.uuid4()}",
            operation_phase=phase,
            target_host_id="bm-dc1-wk-01",
            target_hostname="bm-wk-01.dc1.internal",
            peer_worker_ready=True,
            out_of_band_recovery_verified=True,
            baseline_healthy=True,
            expected_machine_id="11111111111111111111111111111102",
            original_node_uid="11111111-1111-4111-8111-111111111102",
            expected_kernel="6.12.57+deb13-amd64",
            observed_at=(self.now - dt.timedelta(seconds=10)).isoformat().replace("+00:00", "Z"),
            abort_requested=False,
        )
        base.update(overrides)
        return harness.PreconditionSnapshot(**base)

    def _write_auth(
        self,
        scenario_id: str,
        preconditions: harness.PreconditionSnapshot,
        *,
        signer_priv: Path | None = None,
        **overrides,
    ) -> tuple[Path, Path]:
        doc = {
            "schemaVersion": 1,
            "authorizationId": f"auth-{scenario_id}-{uuid.uuid4().hex[:8]}",
            "authorizationNonce": secrets.token_hex(32),
            "trustConfigurationSha256": self.trust_digest,
            "approverKeyFingerprint": self.approver_fp,
            "scenarioId": scenario_id,
            "operationId": preconditions.operation_id,
            "operationPhase": preconditions.operation_phase,
            "preconditionsDigest": preconditions.digest(),
            "inventoryId": self.inv_summary["inventoryId"],
            "inventorySha256": self.inv_summary["inventorySha256"],
            "disposableEnvironmentConfirmed": True,
            "targetHostId": preconditions.target_host_id,
            "targetHostname": preconditions.target_hostname,
            "targetClusterRole": "worker",
            "targetMaintenanceRole": "maintenance-target",
            "maxAffectedHosts": 1,
            "maxDurationSeconds": 180,
            "maxRestoreSeconds": 60,
            "operatorIdentity": "kiqt-fault-operator-01",
            "approverIdentity": "kiqt-fault-approver-01",
            "issuedAt": (self.now - dt.timedelta(minutes=2)).isoformat().replace("+00:00", "Z"),
            "expiresAt": (self.now + dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            "abortContact": "oncall-lab@kordex.internal",
            "restoreMethod": "automated-out-of-band-restore-verified",
            "providerAdapter": "dry-run",
        }
        doc.update(overrides)
        raw = customer_trust.canonical_json(doc)
        auth_p = self.root / f"{scenario_id}-{uuid.uuid4().hex[:6]}.json"
        sig_p = self.root / f"{auth_p.name}.sig"
        auth_p.write_bytes(raw)
        sig_p.write_bytes(_sign(signer_priv or self.approver_priv, raw))
        return auth_p, sig_p

    def test_all_seven_canonical_scenarios_execute_restore_and_attach_to_recorder(self) -> None:
        recorder = _load_recorder()
        audit_dir = self.root / "audits"
        state_dir = self.root / "states"
        evidence_dir = self.root / "evidence"
        evidence_dir.mkdir(mode=0o700)

        for scenario_id in harness.CANONICAL_SCENARIOS:
            with self.subTest(scenario=scenario_id):
                pre = self._preconditions(scenario_id)
                auth_p, sig_p = self._write_auth(scenario_id, pre)
                executor = harness.DryRunFaultExecutor()
                t0 = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=5)
                record = harness.execute_bounded_fault(
                    auth_path=auth_p,
                    signature_path=sig_p,
                    trust_doc=self.trust_doc,
                    trust_digest=self.trust_digest,
                    inventory_path=self.inventory_path,
                    preconditions=pre,
                    executor=executor,
                    authorization_consumer=self.consumer,
                    state_dir=state_dir,
                    audit_output_dir=audit_dir,
                )
                t1 = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5)
                self.assertTrue(record.restored)
                self.assertEqual(record.state, "restored")
                self.assertEqual(executor.injected, [scenario_id])
                self.assertEqual(executor.restored, [scenario_id])
                self.assertTrue(Path(record.audit_log_path).is_file())
                self.assertTrue(Path(record.state_file_path).is_file())

                # Native compatibility with tests/integration/record_host_upgrade_fault.py!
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

    def test_rejects_untrusted_approver_wrong_executor_wrong_target_replay_and_cross_operation(self) -> None:
        audit_dir = self.root / "neg-audits"
        state_dir = self.root / "neg-states"
        scenario = "ssh-loss-during-apply"
        pre = self._preconditions(scenario)

        # 1. Untrusted rogue approver key not in customer trust -> rejected!
        auth_p, sig_p = self._write_auth(
            scenario, pre, signer_priv=self.rogue_priv, approverKeyFingerprint=self.rogue_fp
        )
        ex = harness.DryRunFaultExecutor()
        with self.assertRaisesRegex(harness.FaultHarnessError, "approverKeyFingerprint|signature|not root-authorized"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre, executor=ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 2. Key in customer trust with wrong role (collector instead of deployment-approver) -> rejected!
        auth_p, sig_p = self._write_auth(
            scenario, pre, signer_priv=self.collector_priv,
            approverIdentity="kiqt-collector-01", approverKeyFingerprint=self.collector_fp,
        )
        with self.assertRaisesRegex(harness.FaultHarnessError, "deployment-approver"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre, executor=ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 3. Incorrect executor adapter mismatch -> rejected!
        auth_p, sig_p = self._write_auth(scenario, pre, providerAdapter="proxmox-disposable-lab")
        with self.assertRaisesRegex(harness.FaultHarnessError, "does not match signed providerAdapter"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre, executor=ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 4. Live destructive executor disabled by default -> rejected!
        live_ex = harness.DryRunFaultExecutor(adapter_name="gcp-disposable-lab", live_destructive=True)
        auth_p, sig_p = self._write_auth(scenario, pre, providerAdapter="gcp-disposable-lab")
        with self.assertRaisesRegex(harness.FaultHarnessError, "live destructive fault execution is disabled"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre, executor=live_ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 5. Control-plane target rejected!
        cp_pre = self._preconditions(scenario, target_host_id="bm-dc1-cp-01", target_hostname="bm-cp-01.dc1.internal")
        auth_p, sig_p = self._write_auth(scenario, cp_pre)
        with self.assertRaisesRegex(harness.FaultHarnessError, "never control-plane"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=cp_pre, executor=ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 6. Cross-operation reuse (different live operation_id) rejected!
        auth_p, sig_p = self._write_auth(scenario, pre)
        other_op_pre = self._preconditions(scenario, operation_id="op-different-999")
        with self.assertRaisesRegex(harness.FaultHarnessError, "operation_id"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=other_op_pre, executor=ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 7. Exact duplicate authorization replay rejected atomically!
        self.assertEqual(ex.injected, [])
        rec = harness.execute_bounded_fault(
            auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
            inventory_path=self.inventory_path, preconditions=pre, executor=ex,
            authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
        )
        self.assertTrue(rec.restored)
        with self.assertRaisesRegex(harness.FaultHarnessError, "duplicate or replayed"):
            harness.execute_bounded_fault(
                auth_path=auth_p, signature_path=sig_p, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre, executor=ex,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

    def test_interruption_deadlines_failed_restoration_and_restart_reconciliation(self) -> None:
        audit_dir = self.root / "rec-audits"
        state_dir = self.root / "rec-states"
        scenario = "ssh-loss-during-apply"

        # 1. BaseException (KeyboardInterrupt) during injection MUST restore AND persist durable audit before propagating!
        pre1 = self._preconditions(scenario)
        auth1, sig1 = self._write_auth(scenario, pre1)
        int_exec = harness.DryRunFaultExecutor(interrupt_inject=True)
        with self.assertRaises(KeyboardInterrupt):
            harness.execute_bounded_fault(
                auth_path=auth1, signature_path=sig1, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre1, executor=int_exec,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )
        self.assertEqual(int_exec.restored, [scenario])
        auth1_id = json.loads(auth1.read_text(encoding="utf-8"))["authorizationId"]
        int_audit = audit_dir / f"fault-audit-{scenario}-debian-{auth1_id}.log"
        self.assertTrue(int_audit.is_file(), "durable audit log must persist even on KeyboardInterrupt")
        self.assertEqual(json.loads(int_audit.read_text(encoding="utf-8"))["state"], "aborted")

        # 2. Enforced injection deadline timeout -> aborts, restores, persists audit!
        pre2 = self._preconditions(scenario)
        auth2, sig2 = self._write_auth(scenario, pre2)
        slow_exec = harness.DryRunFaultExecutor(hang_inject_seconds=3.0)
        with self.assertRaisesRegex(harness.FaultHarnessError, "exceeded hard deadline"):
            harness.execute_bounded_fault(
                auth_path=auth2, signature_path=sig2, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre2, executor=slow_exec,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
                inject_deadline_override_seconds=0.1,
            )
        self.assertEqual(slow_exec.restored, [scenario])

        # 3. Failed restoration / restore timeout leaves unresolved-restoration state and blocks new faults!
        pre3 = self._preconditions(scenario)
        auth3, sig3 = self._write_auth(scenario, pre3)
        bad_restore_exec = harness.DryRunFaultExecutor(hang_restore_seconds=3.0)
        with self.assertRaisesRegex(harness.FaultHarnessError, "unresolved-restoration"):
            harness.execute_bounded_fault(
                auth_path=auth3, signature_path=sig3, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre3, executor=bad_restore_exec,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
                restore_deadline_override_seconds=0.1,
            )
        auth3_id = json.loads(auth3.read_text(encoding="utf-8"))["authorizationId"]
        state3 = json.loads((state_dir / f"fault-state-{auth3_id}.json").read_text(encoding="utf-8"))
        self.assertEqual(state3["state"], "unresolved-restoration")

        # Subsequent fault attempt on same target host MUST be refused while unresolved state exists!
        pre4 = self._preconditions(scenario)
        auth4, sig4 = self._write_auth(scenario, pre4)
        clean_exec = harness.DryRunFaultExecutor()
        with self.assertRaisesRegex(harness.FaultHarnessError, "unresolved fault state"):
            harness.execute_bounded_fault(
                auth_path=auth4, signature_path=sig4, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
                inventory_path=self.inventory_path, preconditions=pre4, executor=clean_exec,
                authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
            )

        # 4. Restart crash reconciliation recovers unresolved-restoration & orphaned "injecting" state!
        reconciled = harness.reconcile_unfinished_faults(
            state_dir=state_dir,
            inventory_path=self.inventory_path,
            executor=clean_exec,
            audit_output_dir=audit_dir,
        )
        self.assertEqual(len(reconciled), 1)
        self.assertEqual(reconciled[0]["authorizationId"], auth3_id)
        self.assertEqual(reconciled[0]["state"], "restored")
        self.assertTrue(reconciled[0]["restored"])
        self.assertTrue(Path(str(reconciled[0]["reconcileAuditPath"])).is_file())

        # Now that target host is reconciled, auth4 can proceed!
        rec4 = harness.execute_bounded_fault(
            auth_path=auth4, signature_path=sig4, trust_doc=self.trust_doc, trust_digest=self.trust_digest,
            inventory_path=self.inventory_path, preconditions=pre4, executor=clean_exec,
            authorization_consumer=self.consumer, state_dir=state_dir, audit_output_dir=audit_dir,
        )
        self.assertTrue(rec4.restored)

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
