#!/usr/bin/env python3
"""Unit tests for scripts/kordex_readiness.py."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from scripts import kordex_readiness as cli


class TestKordexReadinessCLI(unittest.TestCase):
    def test_offline_render_text_and_exit_codes(self) -> None:
        sample = {
            "schemaVersion": 1,
            "clusterId": "11111111-1111-4111-8111-111111111111",
            "clusterName": "prod-eu",
            "evaluatedAt": "2026-12-17T10:00:00Z",
            "overallStatus": "Blocked",
            "applicationSignals": [
                {"adapter": "rook-ceph", "state": "Observed", "health": "Unknown", "evidenceFreshness": "Fresh", "summary": "Rook/Ceph detected"},
                {"adapter": "longhorn", "state": "NotDetected", "health": "NotApplicable", "evidenceFreshness": "Fresh", "summary": "Not installed"},
            ],
            "operations": [
                {
                    "operation": "DrainAndVerify",
                    "status": "Blocked",
                    "executionSupport": "Supported",
                    "eligibleNodes": 0,
                    "conditionalNodes": 0,
                    "blockedNodes": 1,
                    "unknownNodes": 0,
                    "unsupportedNodes": 0,
                    "clusterFindings": [],
                    "nodes": [
                        {
                            "nodeName": "worker-1",
                            "status": "Blocked",
                            "findings": [
                                {
                                    "reasonCode": "PDBBlocked",
                                    "severity": "Critical",
                                    "impact": "Blocked",
                                    "explanation": "PDB allows 0 disruptions",
                                    "remediation": "Restore replica health",
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.json"
            p.write_text(json.dumps(sample), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["--input-json", str(p), "--output", "text"])
            self.assertEqual(rc, 1)
            out = buf.getvalue()
            self.assertIn("Overall Status: Blocked", out)
            self.assertIn("PDBBlocked", out)
            self.assertIn("rook-ceph", out)
            self.assertNotIn("longhorn", out)

    def test_exit_codes_for_all_statuses(self) -> None:
        self.assertEqual(cli.exit_code_for_status("Eligible"), 0)
        self.assertEqual(cli.exit_code_for_status("Conditional"), 3)
        self.assertEqual(cli.exit_code_for_status("Unknown"), 3)
        self.assertEqual(cli.exit_code_for_status("Blocked"), 1)
        self.assertEqual(cli.exit_code_for_status("Unsupported"), 1)


if __name__ == "__main__":
    unittest.main()
