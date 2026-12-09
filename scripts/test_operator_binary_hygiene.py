from __future__ import annotations

import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


class OperatorBinaryHygieneTests(unittest.TestCase):
    def test_generated_operator_binary_is_not_tracked_and_is_ignored(self) -> None:
        tracked = subprocess.run(
            ["git", "ls-files", "--error-unmatch", "operator/kordex-operator"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(tracked.returncode, 0, "generated operator executable must not be tracked")
        ignored = subprocess.run(
            ["git", "check-ignore", "-q", "operator/kordex-operator"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(ignored.returncode, 0, "generated operator executable must be ignored")


if __name__ == "__main__":
    unittest.main()
