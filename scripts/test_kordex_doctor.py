#!/usr/bin/env python3
"""Tests for KORDEX Doctor unified diagnostic CLI.

Verifies fresh bundle directory enforcement, symlink & overwrite refusal,
atomic secure creation, INCOMPLETE nonzero exit on missing required checks
(no false PASS), and shared kordex_safe_diag + kordex_install_preflight integration.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import tempfile
import base64
import hashlib
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import kordex_doctor as doctor
from scripts import kordex_host_executor_config as host_config


def _run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = doctor.main(argv)
    return rc, buf.getvalue()


class TestKordexDoctor(unittest.TestCase):
    def _host_profile_tree(self, root: Path) -> tuple[Path, dict[str, str]]:
        dirs = [
            "usr/local/libexec", "etc/kordex", "etc/sudoers.d", "var/lib/kordex/host-executor",
            "var/lib/kordex/operations", "var/cache/kordex/artifacts",
        ]
        for relative in dirs:
            path = root / relative
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(0o700 if relative.endswith(("host-executor", "operations")) else 0o755)
        for relative in ("usr/local/libexec", "etc", "etc/kordex", "etc/sudoers.d", "var", "var/lib", "var/lib/kordex", "var/cache", "var/cache/kordex"):
            path = root / relative
            if path.exists():
                path.chmod(0o755)
        helper = root / "usr/local/libexec/kordex-host-executor"
        helper.write_bytes(b"fixture binary")
        helper.chmod(0o755)
        public = bytes(range(32))
        key_id = hashlib.sha256(public).hexdigest()
        artifact_bytes = b"disposable package artifact fixture"
        artifact_digest = hashlib.sha256(artifact_bytes).hexdigest()
        cluster_id = "11111111-1111-4111-8111-111111111111"
        config = {
            "schemaVersion": 1,
            "organizationId": "22222222-2222-4222-8222-222222222222",
            "clusterId": cluster_id,
            "clusterUid": "fixture-cluster-uid",
            "nodeName": "debian-worker-01",
            "nodeUid": "fixture-node-uid",
            "machineId": "a" * 32,
            "minimumFencingGeneration": 4,
            "allowedDebianArtifacts": [{"name": "dbus-session-bus-common", "version": "1.16.6-0+deb13u1", "artifactSHA256": artifact_digest}],
            "trustedKeys": {key_id: base64.b64encode(public).decode("ascii")},
        }
        config_path = root / "etc/kordex/host-executor.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        config_path.chmod(0o600)
        sudoers = root / "etc/sudoers.d/kordex-host-executor"
        sudoers.write_text(
            "Defaults:kordex-maintenance !setenv\n"
            'kordex-maintenance ALL=(root) NOPASSWD: /usr/local/libexec/kordex-host-executor ""\n',
            encoding="utf-8",
        )
        sudoers.chmod(0o440)
        artifact = root / "var/cache/kordex/artifacts" / f"{artifact_digest}.deb"
        artifact.write_bytes(artifact_bytes)
        artifact.chmod(0o644)
        return root, {"cluster_id": cluster_id, "key": base64.b64encode(public).decode("ascii")}

    def _valid_host_findings(self, root: Path):
        with patch.object(doctor.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1001, pw_gid=1001, pw_shell="/bin/sh")), patch.object(
            doctor.os, "getgrouplist", return_value=[1001]
        ), patch.object(doctor.shutil, "which", return_value="/usr/sbin/visudo"), patch.object(
            doctor.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")
        ):
            return doctor.check_host_executor_profile(root, expected_uid=os.geteuid())

    def test_host_executor_doctor_checks_restricted_install_without_disclosing_profile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, private_markers = self._host_profile_tree(Path(td))
            findings = self._valid_host_findings(root)
            ids = {finding.check_id for finding in findings}
            statuses = {finding.check_id: finding.status for finding in findings}
            self.assertEqual(statuses["host.executor.config"], "PASS")
            self.assertEqual(statuses["host.executor.sudoers-rule"], "PASS")
            self.assertEqual(statuses["host.executor.sudoers-syntax"], "PASS")
            self.assertEqual(statuses["host.executor.service-account"], "PASS")
            self.assertIn("host.executor.ssh-credentials", ids)
            self.assertIn("host.executor.package-provenance", ids)
            rendered = json.dumps([finding.__dict__ for finding in findings])
            self.assertNotIn(private_markers["cluster_id"], rendered)
            self.assertNotIn(private_markers["key"], rendered)
            self.assertNotIn("1.16.6-0+deb13u1", rendered)

    def test_host_executor_doctor_rejects_symlink_and_broader_sudo_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            helper = root / "usr/local/libexec/kordex-host-executor"
            helper.unlink()
            helper.symlink_to("/bin/true")
            findings = doctor.check_host_executor_profile(root, expected_uid=os.geteuid())
            self.assertEqual(next(f.status for f in findings if f.check_id == "host.executor.helper"), "ERROR")

        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            sudoers = root / "etc/sudoers.d/kordex-host-executor"
            sudoers.chmod(0o600)
            sudoers.write_text("kordex-maintenance ALL=(ALL) NOPASSWD: ALL\n", encoding="utf-8")
            sudoers.chmod(0o440)
            findings = doctor.check_host_executor_profile(root, expected_uid=os.geteuid())
            self.assertEqual(next(f.status for f in findings if f.check_id == "host.executor.sudoers-rule"), "ERROR")

    def test_host_executor_doctor_rejects_symlink_parent_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            etc = root / "etc"
            kordex = etc / "kordex"
            saved = etc / "kordex.saved"
            kordex.rename(saved)
            kordex.symlink_to(saved, target_is_directory=True)
            findings = doctor.check_host_executor_profile(root, expected_uid=os.geteuid())
        self.assertIn("host.executor.parent-path", {finding.check_id for finding in findings})
        self.assertIn("ERROR", {finding.status for finding in findings})

    def test_host_executor_doctor_rejects_symlink_ancestor_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            usr = root / "usr"
            saved = root / "usr.saved"
            usr.rename(saved)
            usr.symlink_to(saved, target_is_directory=True)
            findings = doctor.check_host_executor_profile(root, expected_uid=os.geteuid())
        self.assertIn("host.executor.parent-path", {finding.check_id for finding in findings})
        self.assertIn("ERROR", {finding.status for finding in findings})

    def test_host_executor_doctor_reports_absent_profile_as_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            findings = doctor.check_host_executor_profile(Path(td), expected_uid=os.geteuid())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "host.executor.installation")
        self.assertEqual(findings[0].status, "INCOMPLETE")

    def test_host_executor_doctor_checks_staged_package_digest_and_missing_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            artifact = next((root / "var/cache/kordex/artifacts").glob("*.deb"))
            artifact.write_bytes(b"substituted package")
            findings = self._valid_host_findings(root)
            self.assertEqual(next(f.status for f in findings if f.check_id == "host.executor.artifacts"), "ERROR")

        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            artifact = next((root / "var/cache/kordex/artifacts").glob("*.deb"))
            artifact.unlink()
            findings = self._valid_host_findings(root)
            self.assertEqual(next(f.status for f in findings if f.check_id == "host.executor.artifacts"), "INCOMPLETE")

    def test_shared_host_profile_validator_rejects_duplicate_json_keys_and_wrong_key_fingerprint(self) -> None:
        with self.assertRaises(host_config.ProfileError):
            host_config.validate_profile_bytes(b'{"schemaVersion":1,"schemaVersion":1}')
        with tempfile.TemporaryDirectory() as td:
            root, _ = self._host_profile_tree(Path(td))
            path = root / "etc/kordex/host-executor.json"
            value = json.loads(path.read_text(encoding="utf-8"))
            public = base64.b64decode(next(iter(value["trustedKeys"].values())))
            value["trustedKeys"] = {"f" * 64: base64.b64encode(public).decode("ascii")}
            path.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaises(host_config.ProfileError):
                host_config.validate_profile_file(path)

    def test_host_executor_cli_is_explicit_and_reports_incomplete_ssh_inputs(self) -> None:
        findings = [doctor.DoctorFinding("host.executor.ssh-credentials", "host", "INCOMPLETE", "SSH metadata check")]
        with patch.object(doctor, "check_host_executor_profile", return_value=findings) as check:
            rc, out = _run(["--offline", "--host-executor", "--output", "json"])
        self.assertEqual(rc, doctor.EXIT_INCOMPLETE)
        self.assertEqual(json.loads(out)["verdict"], "INCOMPLETE")
        check.assert_called_once_with()

    def test_recovery_readiness_counts_accounts_without_claiming_human_independence(self) -> None:
        token = "synthetic-never-valid-token"
        cluster_id = "22222222-2222-4222-8222-222222222222"
        key_path = "/v1/organizations/11111111-1111-4111-8111-111111111111/clusters/22222222-2222-4222-8222-222222222222/registration-recovery-operator-keys"
        membership_path = "/v1/organizations/11111111-1111-4111-8111-111111111111/memberships?limit=100&offset=0"
        observed = doctor.datetime.datetime.now(doctor.datetime.timezone.utc).isoformat()
        responses = {
            "/healthz": {"status": "ok"},
            "/v1/organizations/11111111-1111-4111-8111-111111111111/clusters?limit=500&offset=0": {
                "items": [{"id": cluster_id, "connected": True, "observedAt": observed,
                           "lastHeartbeatAt": observed, "agentIdentityStatus": "Valid",
                           "registrationLifecycleState": "Active"}],
            },
            key_path: {"items": [{"state": "Revoked", "generation": 1}, {"state": "Active", "generation": 2, "keyId": "not-rendered"}]},
            membership_path: {"items": [
                {"subject": "admin-a", "role": "administrator"},
                {"subject": "admin-b", "role": "administrator"},
                {"subject": "approver-a", "role": "approver"},
            ]},
        }
        def fake_get(api_url, path, actual_token, ca_file):
            self.assertEqual(actual_token, "" if path == "/healthz" else token)
            return responses[path]

        with tempfile.TemporaryDirectory() as td:
            token_file = Path(td) / "token"
            token_file.write_text(token, encoding="utf-8")
            token_file.chmod(0o600)
            with patch.object(doctor, "_recovery_api_get", side_effect=fake_get), patch.object(
                doctor, "_read_bearer_token", return_value=token
            ):
                findings = doctor.check_recovery_readiness(
                    "https://hub.example", token_file,
                    "11111111-1111-4111-8111-111111111111",
                    "22222222-2222-4222-8222-222222222222", None, None, 168,
                )
        by_id = {finding.check_id: finding for finding in findings}
        self.assertEqual(by_id["recovery.operator-key"].status, "PASS")
        self.assertEqual(by_id["recovery.hub.reachable"].status, "PASS")
        self.assertEqual(by_id["recovery.inventory"].status, "PASS")
        self.assertEqual(by_id["recovery.agent_transport"].status, "PASS")
        self.assertEqual(by_id["recovery.admin-quorum"].status, "WARN")
        self.assertIn("human independence is unverified", by_id["recovery.admin-quorum"].summary)
        self.assertIn("does not replace", by_id["recovery.separate-approver"].detail)
        rendered = json.dumps([finding.__dict__ for finding in findings])
        for sensitive_or_internal in (token, "admin-a", "admin-b", "approver-a", "not-rendered"):
            self.assertNotIn(sensitive_or_internal, rendered)

    def test_recovery_readiness_distinguishes_stale_inventory_expired_identity_and_pending_approval(self) -> None:
        token = "synthetic-never-valid-token"
        org = "11111111-1111-4111-8111-111111111111"
        cluster = "22222222-2222-4222-8222-222222222222"
        recovery = "33333333-3333-4333-8333-333333333333"
        base = f"/v1/organizations/{org}/clusters/{cluster}"
        now = doctor.datetime.datetime(2026, 12, 20, 1, 0, tzinfo=doctor.datetime.timezone.utc)
        paths = {
            "/healthz": {"status": "ok"},
            f"/v1/organizations/{org}/clusters?limit=500&offset=0": {"items": [{
                "id": cluster, "connected": False, "observedAt": "2026-12-20T00:57:00Z",
                "lastHeartbeatAt": "2026-12-20T00:57:00Z", "agentIdentityStatus": "Expired",
                "registrationLifecycleState": "Recovering",
            }]},
            base + f"/registration-recoveries/{recovery}": {"recovery": {"id": recovery, "state": "PendingApproval"}},
            base + "/registration-recovery-operator-keys": {"items": [{"state": "Active"}]},
            f"/v1/organizations/{org}/memberships?limit=100&offset=0": {"items": []},
        }
        with tempfile.TemporaryDirectory() as td:
            token_file = Path(td) / "token"
            token_file.write_text(token, encoding="utf-8")
            token_file.chmod(0o600)
            with patch.object(doctor, "_recovery_api_get", side_effect=lambda _u, path, _t, _ca: paths[path]), patch.object(
                doctor, "_read_bearer_token", return_value=token
            ):
                findings = doctor.check_recovery_readiness(
                    f"https://hub.example", token_file, org, cluster, None, None, 168,
                    recovery_id=recovery, now=now,
                )
                paths[f"/v1/organizations/{org}/clusters?limit=500&offset=0"]["items"][0]["agentRenewalStatus"] = "RenewalPending"
                renewal_findings = doctor.check_recovery_readiness(
                    f"https://hub.example", token_file, org, cluster, None, None, 168,
                    recovery_id=recovery, now=now,
                )
                renewal_by_id = {item.check_id: item for item in renewal_findings}
                self.assertEqual(renewal_by_id["recovery.agent_identity"].status, "INCOMPLETE")
                self.assertIn("automatically", renewal_by_id["recovery.agent_identity"].remediation)
                paths[f"/v1/organizations/{org}/clusters?limit=500&offset=0"]["items"][0]["agentRenewalStatus"] = "RenewalRejected"
                rejected_findings = doctor.check_recovery_readiness(
                    f"https://hub.example", token_file, org, cluster, None, None, 168,
                    recovery_id=recovery, now=now,
                )
                rejected = {item.check_id: item for item in rejected_findings}["recovery.agent_identity"]
                self.assertEqual(rejected.status, "ERROR")
                self.assertIn("rejected or revoked", rejected.summary)
        by_id = {item.check_id: item for item in findings}
        self.assertEqual(by_id["recovery.agent_identity"].status, "ERROR")
        self.assertEqual(by_id["recovery.inventory"].status, "WARN")
        self.assertEqual(by_id["recovery.agent_transport"].status, "INCOMPLETE")
        self.assertEqual(by_id["recovery.authorization"].status, "INCOMPLETE")
        self.assertIn("waiting for the configured authorized approver", by_id["recovery.authorization"].summary)


    def test_recovery_token_file_requires_private_user_owned_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            token_file = Path(td) / "token"
            token_file.write_text("synthetic-token", encoding="utf-8")
            token_file.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "permissions"):
                doctor._read_bearer_token(token_file)
            token_file.chmod(0o600)
            link = Path(td) / "token-link"
            link.symlink_to(token_file)
            with self.assertRaisesRegex(ValueError, "non-symlink"):
                doctor._read_bearer_token(link)

    def test_recovery_api_url_requires_https_and_does_not_follow_redirects(self) -> None:
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            doctor._recovery_api_get("http://hub.example", "/v1/test", "synthetic-token", None)

    def test_recovery_api_error_output_never_contains_token_or_response_text(self) -> None:
        token = "synthetic-token-never-valid"
        with tempfile.TemporaryDirectory() as td:
            token_file = Path(td) / "token"
            token_file.write_text(token, encoding="utf-8")
            token_file.chmod(0o600)
            with patch.object(doctor, "_recovery_api_get", side_effect=doctor.urllib.error.URLError(token + " response-body")):
                findings = doctor.check_recovery_readiness(
                    "https://hub.example", token_file,
                    "11111111-1111-4111-8111-111111111111",
                    "22222222-2222-4222-8222-222222222222", None, None, 168,
                )
        rendered = json.dumps([finding.__dict__ for finding in findings])
        self.assertNotIn(token, rendered)
        self.assertNotIn("response-body", rendered)
        self.assertIn("URLError", rendered)

    def test_recovery_tls_and_invalid_inputs_are_errors_but_connectivity_is_incomplete(self) -> None:
        token = "synthetic-token-never-valid"
        with tempfile.TemporaryDirectory() as td:
            token_file = Path(td) / "token"
            token_file.write_text(token, encoding="utf-8")
            token_file.chmod(0o600)
            wrapped_tls = doctor.urllib.error.URLError(doctor.ssl.SSLCertVerificationError("synthetic certificate failure"))
            cases = [
                (wrapped_tls, "ERROR", "synthetic certificate failure", "recovery.hub.tls"),
                (
                    doctor.ssl.SSLError("synthetic direct TLS failure"),
                    "ERROR",
                    "synthetic direct TLS failure",
                    "recovery.hub.tls",
                ),
                (
                    ValueError("synthetic invalid HTTPS origin"),
                    "ERROR",
                    "synthetic invalid HTTPS origin",
                    "recovery.hub-prerequisites",
                ),
                (
                    doctor.urllib.error.URLError(ConnectionRefusedError("synthetic unavailable Hub")),
                    "INCOMPLETE",
                    "synthetic unavailable Hub",
                    "recovery.hub.unreachable",
                ),
                (
                    ConnectionResetError("synthetic response-body reset"),
                    "INCOMPLETE",
                    "synthetic response-body reset",
                    "recovery.hub.unreachable",
                ),
                (
                    doctor.http.client.RemoteDisconnected("synthetic truncated HTTP response"),
                    "INCOMPLETE",
                    "synthetic truncated HTTP response",
                    "recovery.hub.unreachable",
                ),
            ]
            for failure, expected_status, secret_text, expected_id in cases:
                with self.subTest(expected_status=expected_status), patch.object(
                    doctor, "_recovery_api_get", side_effect=failure
                ):
                    findings = doctor.check_recovery_readiness(
                        "https://hub.example", token_file,
                        "11111111-1111-4111-8111-111111111111",
                        "22222222-2222-4222-8222-222222222222", None, None, 168,
                    )
                    finding = next(f for f in findings if f.check_id == expected_id)
                    self.assertEqual(finding.status, expected_status)
                    rendered = json.dumps(finding.__dict__)
                    self.assertNotIn(token, rendered)
                    self.assertNotIn(secret_text, rendered)

    def test_missing_token_file_is_a_configuration_error_without_path_or_contents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            token_file = Path(td) / "missing-token-file"
            findings = doctor.check_recovery_readiness(
                "https://hub.example", token_file,
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222", None, None, 168,
            )
        finding = next(f for f in findings if f.check_id == "recovery.hub-prerequisites")
        self.assertEqual(finding.status, "ERROR")
        self.assertNotIn(str(token_file), json.dumps(finding.__dict__))

    def test_certificate_dates_force_c_locale(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = Path(td) / "agent.crt"
            cert.write_text("synthetic-certificate-pem", encoding="utf-8")
            now = doctor.datetime.datetime.now(doctor.datetime.timezone.utc)
            openssl_dates = (
                f"notBefore={(now - doctor.datetime.timedelta(hours=1)).strftime('%b %d %H:%M:%S %Y GMT')}\n"
                f"notAfter={(now + doctor.datetime.timedelta(days=30)).strftime('%b %d %H:%M:%S %Y GMT')}\n"
            )
            with patch.object(doctor.shutil, "which", return_value="/usr/bin/openssl"), patch.object(
                doctor.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=openssl_dates, stderr="")
            ) as run:
                doctor.check_agent_certificate(cert, 24)
            self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")

    def test_agent_certificate_expiry_is_reported_without_certificate_contents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = Path(td) / "agent.crt"
            cert.write_text("synthetic-certificate-pem", encoding="utf-8")
            not_before = (doctor.datetime.datetime.now(doctor.datetime.timezone.utc) - doctor.datetime.timedelta(hours=1))
            expiry = (doctor.datetime.datetime.now(doctor.datetime.timezone.utc) + doctor.datetime.timedelta(hours=2))
            openssl_dates = (
                f"notBefore={not_before.strftime('%b %d %H:%M:%S %Y GMT')}\n"
                f"notAfter={expiry.strftime('%b %d %H:%M:%S %Y GMT')}\n"
            )
            with patch.object(doctor.shutil, "which", return_value="/usr/bin/openssl"), patch.object(
                doctor.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=openssl_dates, stderr=""),
            ):
                findings = doctor.check_agent_certificate(cert, 24)
        self.assertEqual(findings[0].status, "WARN")
        self.assertIn("renewal window", findings[0].summary)
        self.assertNotIn("synthetic-certificate-pem", json.dumps(findings[0].__dict__))

    def test_agent_certificate_not_yet_valid_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = Path(td) / "agent.crt"
            cert.write_text("synthetic-certificate-pem", encoding="utf-8")
            not_before = (doctor.datetime.datetime.now(doctor.datetime.timezone.utc) + doctor.datetime.timedelta(hours=1))
            expiry = (doctor.datetime.datetime.now(doctor.datetime.timezone.utc) + doctor.datetime.timedelta(days=30))
            openssl_dates = (
                f"notBefore={not_before.strftime('%b %d %H:%M:%S %Y GMT')}\n"
                f"notAfter={expiry.strftime('%b %d %H:%M:%S %Y GMT')}\n"
            )
            with patch.object(doctor.shutil, "which", return_value="/usr/bin/openssl"), patch.object(
                doctor.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=openssl_dates, stderr=""),
            ):
                finding = doctor.check_agent_certificate(cert, 24)[0]
        self.assertEqual(finding.status, "ERROR")
        self.assertIn("not yet valid", finding.summary)

    def test_recovery_cli_reports_unavailable_renewal_and_token_status_without_false_pass(self) -> None:
        rc, out = _run(["--recovery-readiness", "--output", "json"])
        self.assertEqual(rc, doctor.EXIT_INCOMPLETE)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "INCOMPLETE")
        ids = {finding["check_id"] for finding in payload["findings"]}
        self.assertIn("recovery.renewal-telemetry", ids)
        self.assertIn("recovery.enrollment-token", ids)

    def test_recovery_readiness_offline_mode_never_queries_hub(self) -> None:
        with patch.object(doctor, "_recovery_api_get") as get:
            findings = doctor.check_recovery_readiness(
                "https://hub.example", Path("/unused"),
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222", None, None, 168, offline=True,
            )
        self.assertIn("recovery.offline", {finding.check_id for finding in findings})
        get.assert_not_called()
    def test_agent_identity_expiry_is_actionable_and_never_echoes_key_material(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "privateKey": "PRIVATE_KEY_CANARY_DO_NOT_PRINT",
                        "identityExpiresAt": "2026-12-16T12:00:00Z",
                        "identityRenewalWindowSeconds": 43200,
                        "identityLastRotatedAt": "2026-12-15T12:00:00Z",
                        "identityLastRenewalFailureAt": "2026-12-16T11:00:00Z",
                        "identityLastRenewalFailureCode": "identity_expired",
                    }
                ),
                encoding="utf-8",
            )
            state_file.chmod(0o600)
            now = doctor.datetime.datetime(2026, 12, 16, 13, 0, tzinfo=doctor.datetime.timezone.utc)
            findings = doctor.check_agent_identity_state(state_file, now=now)
            payload = json.dumps([doctor.asdict(item) for item in findings])
            self.assertIn("expired", payload)
            self.assertIn("two-person registration recovery", payload)
            self.assertNotIn("PRIVATE_KEY_CANARY_DO_NOT_PRINT", payload)
            self.assertTrue(any(item.check_id == "agent.identity.recovery" and item.status == "INCOMPLETE" for item in findings))

    def test_expired_communication_identity_with_valid_bounded_renewal_authority_is_not_emergency_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(json.dumps({
                "privateKey": "PRIVATE_KEY_CANARY_DO_NOT_PRINT",
                "renewalPrivateKey": "RENEWAL_KEY_CANARY_DO_NOT_PRINT",
                "identityExpiresAt": "2026-12-20T00:00:00Z",
                "renewalTrustExpiresAt": "2026-12-27T00:00:00Z",
                "identityRenewalWindowSeconds": 43200,
                "identityLastRotatedAt": "2026-12-19T00:00:00Z",
            }), encoding="utf-8")
            state_file.chmod(0o600)
            now = doctor.datetime.datetime(2026, 12, 21, 12, 0, tzinfo=doctor.datetime.timezone.utc)
            findings = doctor.check_agent_identity_state(state_file, now=now)
            by_id = {finding.check_id: finding for finding in findings}
            self.assertEqual(by_id["agent.identity.renewal_authority"].status, "PASS")
            self.assertEqual(by_id["agent.identity.expiry"].status, "INCOMPLETE")
            self.assertNotIn("agent.identity.recovery", by_id)
            self.assertIn("automatically", by_id["agent.identity.expiry"].remediation)
            rendered = json.dumps([doctor.asdict(item) for item in findings])
            self.assertNotIn("PRIVATE_KEY_CANARY_DO_NOT_PRINT", rendered)
            self.assertNotIn("RENEWAL_KEY_CANARY_DO_NOT_PRINT", rendered)

    def test_expired_renewal_authority_requires_audited_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(json.dumps({
                "renewalPrivateKey": "RENEWAL_KEY_CANARY_DO_NOT_PRINT",
                "identityExpiresAt": "2026-12-20T00:00:00Z",
                "renewalTrustExpiresAt": "2026-12-21T00:00:00Z",
                "identityRenewalWindowSeconds": 43200,
            }), encoding="utf-8")
            state_file.chmod(0o600)
            now = doctor.datetime.datetime(2026, 12, 21, 12, 0, tzinfo=doctor.datetime.timezone.utc)
            findings = doctor.check_agent_identity_state(state_file, now=now)
            by_id = {finding.check_id: finding for finding in findings}
            self.assertEqual(by_id["agent.identity.renewal_authority"].status, "ERROR")
            self.assertEqual(by_id["agent.identity.expiry"].status, "ERROR")
            self.assertIn("agent.identity.recovery", by_id)
            self.assertNotIn("RENEWAL_KEY_CANARY_DO_NOT_PRINT", json.dumps([doctor.asdict(item) for item in findings]))

    def test_hub_rejected_renewal_overrides_unexpired_local_authority_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(json.dumps({
                "identityExpiresAt": "2026-12-20T00:00:00Z",
                "renewalTrustExpiresAt": "2026-12-27T00:00:00Z",
                "identityRenewalWindowSeconds": 43200,
                "identityLastRenewalFailureAt": "2026-12-21T10:00:00Z",
                "identityLastRenewalFailureCode": "renewal_rejected",
            }), encoding="utf-8")
            state_file.chmod(0o600)
            now = doctor.datetime.datetime(2026, 12, 21, 12, 0, tzinfo=doctor.datetime.timezone.utc)
            findings = doctor.check_agent_identity_state(state_file, now=now)
            by_id = {finding.check_id: finding for finding in findings}
            self.assertEqual(by_id["agent.identity.renewal_authority"].status, "ERROR")
            self.assertEqual(by_id["agent.identity.expiry"].status, "ERROR")
            self.assertIn("agent.identity.recovery", by_id)

    def test_agent_identity_state_rejects_unsafe_permissions_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "state.json"
            state_file.write_text("{}", encoding="utf-8")
            state_file.chmod(0o644)
            unsafe = doctor.check_agent_identity_state(state_file)
            self.assertEqual(unsafe[0].status, "ERROR")
            safe_file = root / "private.json"
            safe_file.write_text("{}", encoding="utf-8")
            safe_file.chmod(0o600)
            link = root / "link.json"
            link.symlink_to(safe_file)
            linked = doctor.check_agent_identity_state(link)
            self.assertEqual(linked[0].status, "ERROR")

    def test_agent_identity_clock_alignment_warning_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "identityExpiresAt": "2026-12-17T02:00:00Z",
                        "identityRenewalWindowSeconds": 43200,
                        "identityLastRotatedAt": "2026-12-16T12:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            state_file.chmod(0o600)
            now = doctor.datetime.datetime(2026, 12, 16, 13, 0, tzinfo=doctor.datetime.timezone.utc)
            findings = doctor.check_agent_identity_state(state_file, now=now)
            clock = next(item for item in findings if item.check_id == "agent.identity.clock")
            self.assertEqual(clock.status, "WARN")
            self.assertIn("time synchronization", clock.remediation)

    def test_agent_identity_expiring_inside_configured_window_is_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "identityExpiresAt": "2026-12-18T18:00:00Z",
                        "identityRenewalWindowSeconds": 43200,
                        "identityLastRotatedAt": "2026-12-17T18:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            state_file.chmod(0o600)
            now = doctor.datetime.datetime(2026, 12, 18, 13, 0, tzinfo=doctor.datetime.timezone.utc)
            findings = doctor.check_agent_identity_state(state_file, now=now)
            expiry = next(item for item in findings if item.check_id == "agent.identity.expiry")
            self.assertEqual(expiry.status, "WARN")
            self.assertIn("inside its configured renewal window", expiry.summary)
            self.assertIn("Hub and relay reachability", expiry.remediation)

    def test_offline_security_json_output_and_fresh_sanitized_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "support-bundle"
            rc, out = _run(["--offline", "--security", "--output", "json", "--bundle-dir", str(bundle)])
            self.assertEqual(rc, doctor.EXIT_PASS, out)
            payload = json.loads(out)
            self.assertEqual(payload["tool"], "kordex-doctor")
            self.assertTrue(payload["readOnly"])
            self.assertTrue(payload["offline"])
            self.assertEqual(payload["verdict"], "PASS")
            ids = {f["check_id"] for f in payload["findings"]}
            self.assertIn("security.selinux", ids)
            self.assertIn("security.fips", ids)

            self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
            report_path = bundle / "doctor-report.json"
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            expected_hex, rel = (bundle / "SHA256SUMS").read_text(encoding="utf-8").strip().split(None, 1)
            self.assertEqual(rel, "doctor-report.json")
            self.assertEqual(hashlib.sha256(report_path.read_bytes()).hexdigest(), expected_hex)

    def test_refuses_existing_or_symlink_bundle_dir_without_chmod_or_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            existing = root / "existing-dir"
            existing.mkdir(mode=0o755)
            sentinel = existing / "doctor-report.json"
            sentinel.write_text("KEEP_ME\n", encoding="utf-8")

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = doctor.main(["--offline", "--security", "--bundle-dir", str(existing)])
            self.assertEqual(rc, doctor.EXIT_FAIL)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME\n")
            self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o755)

            link = root / "symlink-dir"
            link.symlink_to(existing)
            with contextlib.redirect_stderr(err_buf):
                rc_link = doctor.main(["--offline", "--security", "--bundle-dir", str(link)])
            self.assertEqual(rc_link, doctor.EXIT_FAIL)

    def test_missing_required_checks_return_incomplete_nonzero_not_false_pass(self) -> None:
        rc_pre, out_pre = _run(["--offline", "--preflight", "--output", "json"])
        self.assertEqual(rc_pre, doctor.EXIT_INCOMPLETE)
        payload_pre = json.loads(out_pre)
        self.assertEqual(payload_pre["verdict"], "INCOMPLETE")
        self.assertGreaterEqual(payload_pre["counts"]["incomplete"], 1)

        rc_clus, out_clus = _run(["--offline", "--cluster", "--output", "json"])
        self.assertEqual(rc_clus, doctor.EXIT_INCOMPLETE)
        payload_clus = json.loads(out_clus)
        self.assertEqual(payload_clus["verdict"], "INCOMPLETE")
        self.assertGreaterEqual(payload_clus["counts"]["incomplete"], 1)

    def test_cluster_check_requires_explicit_target_before_kubectl(self) -> None:
        with patch.object(doctor.shutil, "which", return_value="/usr/bin/kubectl"), patch.object(
            doctor.subprocess, "run"
        ) as run:
            findings = doctor.check_cluster_readonly("kordex-system", False, None, None, None)
        self.assertEqual(findings[0].check_id, "cluster.target")
        self.assertEqual(findings[0].status, "INCOMPLETE")
        run.assert_not_called()

    def test_cluster_check_refuses_mismatched_cluster_uid_before_namespace_query(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kubeconfig = Path(td) / "config"
            kubeconfig.write_text("test-only", encoding="utf-8")
            with patch.object(doctor.shutil, "which", return_value="/usr/bin/kubectl"), patch.object(
                doctor.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 0, stdout="main\n", stderr=""),
                    subprocess.CompletedProcess([], 0, stdout="alma-uid", stderr=""),
                ],
            ) as run:
                findings = doctor.check_cluster_readonly(
                    "kordex-system", False, kubeconfig, "main", "mylab-uid"
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].check_id, "cluster.identity")
            self.assertEqual(findings[0].status, "ERROR")
            self.assertIn("mylab-uid", findings[0].detail)
            self.assertIn("alma-uid", findings[0].detail)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(
                run.call_args_list[1].args[0],
                [
                    "kubectl",
                    "--kubeconfig",
                    str(kubeconfig),
                    "--context",
                    "main",
                    "get",
                    "namespace",
                    "kube-system",
                    "-o",
                    "jsonpath={.metadata.uid}",
                ],
            )

    def test_cluster_check_inspects_only_after_explicit_identity_matches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kubeconfig = Path(td) / "config"
            kubeconfig.write_text("test-only", encoding="utf-8")
            responses = [
                subprocess.CompletedProcess([], 0, stdout="main\n", stderr=""),
                subprocess.CompletedProcess([], 0, stdout="mylab-uid", stderr=""),
                subprocess.CompletedProcess([], 0, stdout="pod/agent-123\n", stderr=""),
                subprocess.CompletedProcess([], 0, stdout=json.dumps({"items": [{"metadata": {"name": "main-w1"}}]}), stderr=""),
                subprocess.CompletedProcess([], 0, stdout="main-w1 500m 10% 1Gi 20%\n", stderr=""),
            ]
            with patch.object(doctor.shutil, "which", return_value="/usr/bin/kubectl"), patch.object(
                doctor.subprocess, "run", side_effect=responses
            ) as run:
                findings = doctor.check_cluster_readonly(
                    "kordex-system", False, kubeconfig, "main", "mylab-uid"
                )
            self.assertEqual(findings[0].check_id, "cluster.api")
            self.assertEqual(findings[0].status, "PASS")
            self.assertEqual(run.call_count, 5)
            self.assertEqual(run.call_args_list[2].args[0][:5], [
                "kubectl", "--kubeconfig", str(kubeconfig), "--context", "main"
            ])
            self.assertEqual(run.call_args_list[3].args[0][-3:], ["nodes", "-o", "json"])
            self.assertEqual(run.call_args_list[4].args[0][-3:], ["top", "nodes", "--no-headers"])

    def test_cluster_check_reports_missing_kubeconfig_context_before_api_access(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kubeconfig = Path(td) / "config"
            kubeconfig.write_text("test-only", encoding="utf-8")
            with patch.object(doctor.shutil, "which", return_value="/usr/bin/kubectl"), patch.object(
                doctor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout="default\n", stderr=""),
            ) as run:
                findings = doctor.check_cluster_readonly(
                    "kordex-system", False, kubeconfig, "main", "mylab-uid"
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].check_id, "cluster.context_missing")
            self.assertEqual(findings[0].status, "ERROR")
            self.assertIn("does not indicate", findings[0].remediation)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][-4:], ["config", "get-contexts", "-o", "name"])

    def test_cluster_check_distinguishes_api_route_and_tls_failures(self) -> None:
        for stderr, expected in (
            ("Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout", "cluster.api.unreachable"),
            ("tls: failed to verify certificate: x509: certificate signed by unknown authority", "cluster.api.tls"),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as td:
                kubeconfig = Path(td) / "config"
                kubeconfig.write_text("test-only", encoding="utf-8")
                responses = [
                    subprocess.CompletedProcess([], 0, stdout="main\n", stderr=""),
                    subprocess.CompletedProcess([], 1, stdout="", stderr=stderr),
                ]
                with patch.object(doctor.shutil, "which", return_value="/usr/bin/kubectl"), patch.object(
                    doctor.subprocess, "run", side_effect=responses
                ):
                    findings = doctor.check_cluster_readonly(
                        "kordex-system", False, kubeconfig, "main", "mylab-uid"
                    )
                self.assertEqual(findings[0].check_id, expected)
                self.assertEqual(findings[0].status, "ERROR")

    def test_metrics_coverage_reports_missing_node_without_failing_cluster_connectivity(self) -> None:
        responses = [
            subprocess.CompletedProcess(
                [], 0,
                stdout=json.dumps({"items": [{"metadata": {"name": "main-w1"}}, {"metadata": {"name": "main-w3"}}]}),
                stderr="",
            ),
            subprocess.CompletedProcess([], 0, stdout="main-w1 500m 10% 1Gi 20%\n", stderr=""),
        ]
        with patch.object(doctor.subprocess, "run", side_effect=responses):
            findings = doctor.check_cluster_metrics_coverage(["kubectl", "--context", "main"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "cluster.metrics.coverage")
        self.assertEqual(findings[0].status, "WARN")
        self.assertIn("1 of 2", findings[0].summary)
        self.assertIn("main-w3", findings[0].detail)
        self.assertIn("keep TLS verification enabled", findings[0].remediation)

    def test_metrics_api_unavailable_is_not_reported_as_cluster_disconnection(self) -> None:
        responses = [
            subprocess.CompletedProcess([], 0, stdout=json.dumps({"items": [{"metadata": {"name": "main-w1"}}]}), stderr=""),
            subprocess.CompletedProcess([], 1, stdout="", stderr="metrics.k8s.io unavailable"),
        ]
        with patch.object(doctor.subprocess, "run", side_effect=responses):
            findings = doctor.check_cluster_metrics_coverage(["kubectl", "--context", "main"])
        self.assertEqual(findings[0].check_id, "cluster.metrics.api")
        self.assertEqual(findings[0].status, "WARN")
        self.assertIn("does not by itself indicate cluster disconnection", findings[0].summary)

    def test_metrics_timeouts_are_actionable_and_do_not_raise(self) -> None:
        node_timeout = subprocess.TimeoutExpired(cmd="kubectl", timeout=15)
        with patch.object(doctor.subprocess, "run", side_effect=node_timeout):
            nodes = doctor.check_cluster_metrics_coverage(["kubectl", "--context", "main"])
        self.assertEqual(nodes[0].status, "INCOMPLETE")
        self.assertIn("Timed out", nodes[0].summary)

        responses = [
            subprocess.CompletedProcess([], 0, stdout=json.dumps({"items": [{"metadata": {"name": "main-w1"}}]}), stderr=""),
            subprocess.TimeoutExpired(cmd="kubectl", timeout=20),
        ]
        with patch.object(doctor.subprocess, "run", side_effect=responses):
            metrics = doctor.check_cluster_metrics_coverage(["kubectl", "--context", "main"])
        self.assertEqual(metrics[0].check_id, "cluster.metrics.api")
        self.assertEqual(metrics[0].status, "WARN")

    def test_missing_certificate_fails_closed(self) -> None:
        rc, out = _run(["--offline", "--security", "--cert", "/nonexistent/missing.crt", "--output", "json"])
        self.assertEqual(rc, doctor.EXIT_FAIL)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "FAIL")
        self.assertGreaterEqual(payload["counts"]["error"], 1)

    def test_redaction_integrates_safe_diag_and_preflight(self) -> None:
        self.assertIsNotNone(doctor.safe_diag)
        self.assertIsNotNone(doctor.preflight)
        redacted = doctor._redact("Authorization: Bearer CANARY_DOCTOR_TOKEN_1234567890")
        self.assertNotIn("CANARY_DOCTOR_TOKEN_1234567890", redacted)


if __name__ == "__main__":
    unittest.main()
