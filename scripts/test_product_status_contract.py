from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.validate_public_product_status import (
    StatusError,
    ROOT,
    _is_ancestor,
    _path_exists_at_revision,
    _validate_m3_matrix_blob,
    load_status_json,
    product_status_blob_at_revision,
    validate_status,
)


class PublicProductStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.status = json.loads((ROOT / "docs/public/product-status.json").read_text(encoding="utf-8"))

    def validate(self, data: dict) -> None:
        validate_status(data, ROOT, check_git=False)

    def test_current_snapshot_has_valid_evidence_bindings(self) -> None:
        self.validate(self.status)

    def test_rejects_legacy_schema_without_independent_availability_dimensions(self) -> None:
        value = copy.deepcopy(self.status)
        value["schemaVersion"] = 1
        with self.assertRaisesRegex(StatusError, "schemaVersion 2"):
            self.validate(value)

    def test_rejects_matrix_digest_mismatch(self) -> None:
        value = copy.deepcopy(self.status)
        value["qualification"]["canonicalMatrixSha256"] = "0" * 64
        with self.assertRaisesRegex(StatusError, "matrix digest"):
            self.validate(value)

    def test_rejects_disabled_operation_claimed_available(self) -> None:
        value = copy.deepcopy(self.status)
        capability = next(c for c in value["capabilities"] if c["id"] == "host-package-kernel-and-reboot-upgrades")
        capability["api"] = "AVAILABLE"
        with self.assertRaisesRegex(StatusError, "disabled gate"):
            self.validate(value)

    def test_rejects_disabled_cli_operation_claimed_available(self) -> None:
        value = copy.deepcopy(self.status)
        capability = next(c for c in value["capabilities"] if c["id"] == "host-package-kernel-and-reboot-upgrades")
        capability["cli"] = "AVAILABLE"
        with self.assertRaisesRegex(StatusError, "disabled gate"):
            self.validate(value)

    def test_rejects_unknown_dashboard_availability(self) -> None:
        value = copy.deepcopy(self.status)
        value["capabilities"][0]["dashboard"] = "QUALIFIED"
        with self.assertRaisesRegex(StatusError, "dashboard has an unknown status"):
            self.validate(value)

    def test_rejects_future_evidence(self) -> None:
        value = copy.deepcopy(self.status)
        value["capabilities"][0]["evidence"][0]["asOf"] = "2027-01-01"
        with self.assertRaisesRegex(StatusError, "newer than the snapshot"):
            self.validate(value)

    def test_rejects_evidence_path_traversal(self) -> None:
        value = copy.deepcopy(self.status)
        value["capabilities"][0]["evidence"][0]["path"] = "../../outside"
        with self.assertRaisesRegex(StatusError, "escapes the repository"):
            self.validate(value)

    def test_rejects_historical_qualification_without_older_source_binding(self) -> None:
        value = copy.deepcopy(self.status)
        capability = next(c for c in value["capabilities"] if c["qualification"] == "HISTORICAL_SCOPED_EVIDENCE")
        for evidence in capability["evidence"]:
            evidence["sourceRevision"] = value["evidenceRevision"]
        with self.assertRaisesRegex(StatusError, "distinct evidence revision"):
            self.validate(value)

    def test_rejects_m3_completion_before_every_required_row_passes(self) -> None:
        value = copy.deepcopy(self.status)
        value["qualification"]["status"] = "COMPLETE"
        with self.assertRaisesRegex(StatusError, "all required host rows"):
            self.validate(value)

    def test_m3_matrix_path_and_required_row_count_are_fixed(self) -> None:
        wrong_path = copy.deepcopy(self.status)
        wrong_path["qualification"]["authoritativeMatrix"] = "README.md"
        with self.assertRaisesRegex(StatusError, "not the canonical M3 matrix"):
            validate_status(wrong_path, ROOT, check_git=True)

        fabricated_count = copy.deepcopy(self.status)
        fabricated_count["qualification"]["status"] = "COMPLETE"
        fabricated_count["qualification"]["acceptedRealHostRows"] = 1
        fabricated_count["qualification"]["requiredRealHostRows"] = 1
        with self.assertRaisesRegex(StatusError, "row counts are invalid"):
            validate_status(fabricated_count, ROOT, check_git=True)

    def test_m3_matrix_digest_comes_from_the_pinned_evidence_revision(self) -> None:
        value = copy.deepcopy(self.status)
        value["qualification"]["canonicalMatrixSha256"] = "0" * 64
        with self.assertRaisesRegex(StatusError, "matrix digest does not match"):
            validate_status(value, ROOT, check_git=True)

    def test_updated_snapshot_cannot_redefine_m3_matrix_content(self) -> None:
        alternate_matrix = b'{"schemaVersion":1,"cases":[]}'
        matching_alternate_digest = hashlib.sha256(alternate_matrix).hexdigest()
        with self.assertRaisesRegex(StatusError, "differs from the qualification controller"):
            _validate_m3_matrix_blob(alternate_matrix, matching_alternate_digest)

    def test_candidate_cannot_package_status_from_a_newer_revision(self) -> None:
        with self.assertRaisesRegex(StatusError, "not an ancestor of the candidate source revision"):
            validate_status(
                self.status,
                ROOT,
                check_git=True,
                candidate_revision="e608d924f3b1ad26030f41cc65dbb9a33f060f2d",
            )

    def test_legacy_status_is_limited_to_exact_rc16_source(self) -> None:
        _, legacy = product_status_blob_at_revision(
            ROOT, "e608d924f3b1ad26030f41cc65dbb9a33f060f2d",
        )
        self.assertEqual(legacy["schemaVersion"], 1)
        earlier = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "e608d924f3b1ad26030f41cc65dbb9a33f060f2d^"],
            text=True,
        ).strip()
        with self.assertRaisesRegex(StatusError, "only for the immutable RC16 source"):
            product_status_blob_at_revision(ROOT, earlier)

    def test_rejects_unknown_overall_qualification_status(self) -> None:
        value = copy.deepcopy(self.status)
        value["qualification"]["status"] = "QUALIFIED"
        with self.assertRaisesRegex(StatusError, "overall qualification status is unknown"):
            self.validate(value)

    def test_rejects_release_authorization_boolean_mismatch(self) -> None:
        value = copy.deepcopy(self.status)
        value["releaseAuthorization"]["publicDistributionAllowed"] = True
        with self.assertRaisesRegex(StatusError, "agree with release authorization"):
            self.validate(value)

    def test_rejects_release_authorization_claim_without_trusted_owner_verifier(self) -> None:
        value = copy.deepcopy(self.status)
        value["releaseAuthorization"]["status"] = "AUTHORIZED"
        value["releaseAuthorization"]["publicDistributionAllowed"] = True
        value["releaseAuthorization"]["ownerApproval"] = {
            "decisionReference": "synthetic",
            "scope": "all",
            "approvedAt": "2026-12-25",
            "decisionSha256": "0" * 64,
        }
        with self.assertRaisesRegex(StatusError, "unverified snapshot claim"):
            self.validate(value)

    def test_rejects_snapshot_approval_claim_without_trusted_owner_verifier(self) -> None:
        value = copy.deepcopy(self.status)
        value["snapshotApproval"] = "APPROVED"
        value["snapshotApprovalEvidence"] = {
            "decisionReference": "synthetic",
            "scope": "snapshot",
            "approvedAt": "2026-12-25",
            "decisionSha256": "0" * 64,
        }
        with self.assertRaisesRegex(StatusError, "trusted owner-decision verifier"):
            self.validate(value)

    def test_rejects_owner_snapshot_evidence_while_review_is_pending(self) -> None:
        value = copy.deepcopy(self.status)
        value["snapshotApprovalEvidence"] = {"decisionReference": "synthetic"}
        with self.assertRaisesRegex(StatusError, "cannot be attached while review is pending"):
            self.validate(value)

    def test_rejects_duplicate_capability_ids(self) -> None:
        value = copy.deepcopy(self.status)
        value["capabilities"].append(copy.deepcopy(value["capabilities"][0]))
        with self.assertRaisesRegex(StatusError, "unique"):
            self.validate(value)

    def test_rejects_duplicate_json_keys(self) -> None:
        with self.assertRaisesRegex(StatusError, "duplicate JSON object key"):
            load_status_json('{"schemaVersion": 2, "nested": {"status": "PENDING", "status": "APPROVED"}}')

    def test_rejects_evidence_digest_mismatch_against_pinned_revision(self) -> None:
        value = copy.deepcopy(self.status)
        value["capabilities"][0]["evidence"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(StatusError, "evidence digest does not match"):
            validate_status(value, ROOT, check_git=True)

    def test_git_evidence_binding_rejects_unrelated_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            env = os.environ | {
                "GIT_AUTHOR_NAME": "status-test",
                "GIT_AUTHOR_EMAIL": "status-test@example.invalid",
                "GIT_COMMITTER_NAME": "status-test",
                "GIT_COMMITTER_EMAIL": "status-test@example.invalid",
            }
            (root / "evidence").write_text("first\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "evidence"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "first"], check=True, env=env)
            first = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            subprocess.run(
                ["git", "-C", str(root), "checkout", "--orphan", "unrelated"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            (root / "evidence").write_text("unrelated\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--all"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "unrelated"], check=True, env=env)
            unrelated = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()

            self.assertTrue(_is_ancestor(root, first, first))
            self.assertFalse(_is_ancestor(root, first, unrelated))

    def test_git_evidence_binding_requires_file_in_pinned_tree(self) -> None:
        revision = self.status["evidenceRevision"]
        self.assertTrue(_path_exists_at_revision(ROOT, revision, "README.md"))
        self.assertFalse(_path_exists_at_revision(ROOT, revision, "private/untracked-evidence.txt"))


if __name__ == "__main__":
    unittest.main()
