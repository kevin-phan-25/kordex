from __future__ import annotations

import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github/workflows/ci.yaml"
JOURNEY_PATH = ROOT / "tests/integration/quickstart_customer_journey.py"


class QuickstartPreflightWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        cls.workflow = yaml.safe_load(cls.workflow_text)
        cls.job = cls.workflow["jobs"]["quickstart-customer-journey"]
        cls.journey_text = JOURNEY_PATH.read_text(encoding="utf-8")

    def test_diagnostic_branch_builds_and_runs_db_health_preflight(self) -> None:
        diagnostic_branch_selector = self.job["env"]["KORDEX_QS_DIAGNOSTIC_BRANCH_RUN"]
        self.assertIn("integration/quickstart-restart-matrix", diagnostic_branch_selector)
        self.assertIn("github.event_name == 'push'", diagnostic_branch_selector)
        self.assertIn("github.head_ref == 'integration/quickstart-restart-matrix'", diagnostic_branch_selector)
        diagnostic_build = next(
            step for step in self.job["steps"]
            if step.get("name") == "Build isolated Keycloak database-health diagnostic derivative"
        )
        self.assertIn("KORDEX_QS_DIAGNOSTIC_BRANCH_RUN", diagnostic_build["if"])
        journey = next(
            step for step in self.job["steps"]
            if step.get("run") == "python3 tests/integration/quickstart_customer_journey.py"
        )
        self.assertNotIn("if", journey)
        self.assertNotIn("continue-on-error", journey)
        self.assertNotIn("if", self.job)
        self.assertFalse(any("continue-on-error" in step for step in self.job["steps"]))
        self.assertIn("KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE", journey["env"])
        self.assertIn("KORDEX_QS_KEYCLOAK_VARIANT", journey["env"])
        self.assertIn("env.KORDEX_QS_DIAGNOSTIC_BRANCH_RUN", journey["env"]["KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE"])

    def test_manual_preflight_only_has_a_distinct_non_customer_check_name(self) -> None:
        self.assertIn("Keycloak management DB-health preflight (diagnostic only)", self.job["name"])
        self.assertIn("Exact-source Quickstart customer journey", self.job["name"])
        self.assertIn("inputs.management_preflight_only == true", self.job["name"])
        artifact = next(step for step in self.job["steps"] if step.get("name") == "Retain sanitized exact-source customer journey evidence")
        self.assertEqual(artifact.get("if"), "always()")
        self.assertIn("keycloak-management-preflight.json", artifact["with"]["path"])

    def test_preflight_failure_precedes_dashboard_and_restart_steps(self) -> None:
        outcome_guard = "management_preflight_result_allows_full_journey(preflight_evidence.get(\"result\"))"
        self.assertIn(outcome_guard, self.journey_text)
        self.assertLess(self.journey_text.index('preflight_path.write_text('), self.journey_text.index(outcome_guard))
        self.assertLess(self.journey_text.index('"SHA256SUMS").write_text(', self.journey_text.index('preflight_path.write_text(')),
                        self.journey_text.index(outcome_guard))
        self.assertLess(self.journey_text.index(outcome_guard), self.journey_text.index("dashboard = browser.dashboard_login("))
        self.assertLess(self.journey_text.index(outcome_guard), self.journey_text.index("relay_restart_requested_at = datetime.now"))
        self.assertIn("failure_class = runtime_identity_failure or classify_management_preflight_failure(", self.journey_text)
        self.assertIn('"keycloak-management-preflight.json"', self.journey_text)
        self.assertIn('"gate_passed_before_full_customer_journey"', self.journey_text)


if __name__ == "__main__":
    unittest.main()
