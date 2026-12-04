from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.verify_container_base_lock import BaseImageError, validate_dockerfile, verify_repository


class ContainerBaseLockTests(unittest.TestCase):
    def test_local_postgres_deployments_default_to_immutable_digest(self) -> None:
        root = Path(__file__).resolve().parent.parent
        pinned = "docker.io/library/postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
        paths = (
            root / "deployments/local/compose.yaml",
            root / "deployments/local/compose.trust-services.yaml",
            root / "deployments/local/compose.replay-registry.yaml",
            root / "scripts/local-oidc-init.sh",
        )
        for path in paths:
            with self.subTest(path=path.relative_to(root)):
                self.assertIn(pinned, path.read_text(encoding="utf-8"))
                self.assertNotIn("postgres:17-alpine}", path.read_text(encoding="utf-8"))

    def test_runtime_dockerfiles_use_digest_pinned_indexes(self) -> None:
        root = Path(__file__).resolve().parent.parent
        result = verify_repository(root)
        self.assertEqual(set(result), {
            "control-plane/Dockerfile", "control-plane/Dockerfile.trust-state",
            "control-plane/Dockerfile.replay-registry", "agent/Dockerfile",
            "operator/Dockerfile", "dashboard/Dockerfile", "integrations/Containerfile.agent-relay"
        })
        self.assertTrue(all(count > 0 for count in result.values()))

    def test_rejects_mutable_tags_and_direct_from_references(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            with self.assertRaisesRegex(BaseImageError, "pinned by sha256"):
                validate_dockerfile(path, "ARG KORDEX_RUNTIME_BASE=debian:bookworm-slim\nFROM ${KORDEX_RUNTIME_BASE}\n")
            with self.assertRaisesRegex(BaseImageError, "FROM must reference"):
                validate_dockerfile(path, "FROM debian:bookworm-slim\n")

    def test_rejects_missing_and_unused_base_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            with self.assertRaisesRegex(BaseImageError, "undeclared base ARG"):
                validate_dockerfile(path, "FROM ${KORDEX_RUNTIME_BASE}\n")
            digest = "a" * 64
            with self.assertRaisesRegex(BaseImageError, "is not used"):
                validate_dockerfile(
                    path,
                    f"ARG KORDEX_RUNTIME_BASE=debian:stable@sha256:{digest}\n"
                    f"ARG KORDEX_UNUSED_BASE=alpine:stable@sha256:{digest}\n"
                    "FROM ${KORDEX_RUNTIME_BASE}\n",
                )


if __name__ == "__main__":
    unittest.main()
