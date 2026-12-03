import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
STATUS_PATH = ROOT / "docs/public/product-status.json"


def qualification_status():
    spec = importlib.util.spec_from_file_location(
        "m3_qualification_for_public_status", ROOT / "scripts/m3_qualification.py"
    )
    if spec is None or spec.loader is None:
        raise AssertionError("could not load the authoritative M3 qualification controller")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.status_report()


class PublicProductStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.status = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
        cls.qualification = qualification_status()

    def test_public_status_matches_authoritative_qualification_rows(self):
        qualification = self.status["qualification"]
        rows = self.qualification["canonicalRows"]
        self.assertEqual(qualification["requiredRealHostRows"], len(rows))
        self.assertEqual(qualification["canonicalMatrixSha256"], self.qualification["canonicalMatrixSha256"])
        accepted = sum(row["finalRowState"] == "INDEPENDENTLY ACCEPTED" for row in rows)
        self.assertEqual(qualification["acceptedRealHostRows"], accepted)
        self.assertEqual(qualification["status"], "NOT_COMPLETE")
        self.assertFalse(self.qualification["qualificationAccepted"])
        self.assertEqual(self.qualification["overallStatus"], "M3 NOT COMPLETE")

    def test_public_status_separates_implementation_demo_and_qualification(self):
        self.assertEqual(self.status["schemaVersion"], 1)
        self.assertEqual(self.status["product"]["coreRepository"], "https://github.com/kevin-phan-25/kordex")
        self.assertEqual(
            self.status["product"]["standalonePublicWebsiteRepository"],
            "https://github.com/kevin-phan-25/kordex-dashboard",
        )
        self.assertTrue(self.status["implementedCapabilities"])
        self.assertTrue(self.status["demonstratedCapabilities"])
        self.assertTrue(self.status["qualificationPendingCapabilities"])
        self.assertIn("plannedCapabilities", self.status)
        self.assertTrue(self.status["unsupportedCapabilities"])
        for item in self.status["demonstratedCapabilities"]:
            self.assertEqual(item["qualification"], "NOT_REAL_HOST_QUALIFICATION")
        for key in (
            "implementedCapabilities",
            "demonstratedCapabilities",
            "qualificationPendingCapabilities",
            "unsupportedCapabilities",
        ):
            for item in self.status[key]:
                evidence = item.get("evidence")
                if evidence:
                    self.assertTrue((ROOT / evidence).is_file(), evidence)
        for evidence in self.status["publicEvidenceReferences"]:
            self.assertTrue((ROOT / evidence).is_file(), evidence)

    def test_execution_gates_match_authoritative_default_off_statement(self):
        requirements = (ROOT / "docs/production-upgrade-requirements.md").read_text(encoding="utf-8")
        self.assertIn("Both execution gates default off.", requirements)
        for gate in self.status["executionGates"].values():
            self.assertEqual(gate["default"], "DISABLED")
            self.assertFalse(gate["productionQualified"])


if __name__ == "__main__":
    unittest.main()
