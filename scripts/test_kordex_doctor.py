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
import stat
import tempfile
import unittest
from pathlib import Path

from scripts import kordex_doctor as doctor


def _run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = doctor.main(argv)
    return rc, buf.getvalue()


class TestKordexDoctor(unittest.TestCase):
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
