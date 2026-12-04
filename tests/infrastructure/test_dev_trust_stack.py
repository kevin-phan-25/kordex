from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("dev_trust_stack", REPO_ROOT / "scripts/dev-trust-stack.py")
assert SPEC is not None and SPEC.loader is not None
dev_stack = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dev_stack)


class DevelopmentTrustStackTests(unittest.TestCase):
    @staticmethod
    def manifest_for(root: Path) -> dict:
        project = "0123456789abcdef"
        return {
            "schemaVersion": dev_stack.SCHEMA,
            "profile": "development-only",
            "projectId": project,
            "image": dev_stack.IMAGE,
            "runtime": "/usr/bin/podman",
            "containers": {role: f"kordex-dev-trust-{project}-{role}" for role in dev_stack.DB_ROLES},
            "volumes": {role: f"kordex-dev-trust-{project}-{role}-data" for role in dev_stack.DB_ROLES},
            "envFiles": {role: str(root / "credentials" / f"{role}.env") for role in dev_stack.DB_ROLES},
            "identities": str(root / "development-identities"),
        }

    def test_manifest_must_be_development_only_and_pinned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-dev-stack-test-") as td:
            root = Path(td)
            data = self.manifest_for(root)
            path = root / "stack.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(dev_stack._read_manifest(root)["projectId"], data["projectId"])
            data["profile"] = "production"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(dev_stack.DevStackError):
                dev_stack._read_manifest(root)
            data["profile"] = "development-only"
            data["image"] = "postgres:latest"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(dev_stack.DevStackError):
                dev_stack._read_manifest(root)

    def test_reset_requires_exact_stack_id_before_touching_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-dev-stack-test-") as td:
            root = Path(td)
            data = self.manifest_for(root)
            path = root / "stack.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaisesRegex(dev_stack.DevStackError, "destructive reset requires"):
                dev_stack.action_reset(root, "wrong")
            self.assertTrue((root / "stack.json").exists())

    def test_confirmed_reset_removes_only_exactly_labeled_resources(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-dev-reset-test-") as td:
            root = Path(td) / "state"
            root.mkdir(mode=0o700)
            manifest = self.manifest_for(root)
            manifest.update({"databaseNames": {}, "lastCheck": None})
            creds = root / "credentials"
            creds.mkdir(mode=0o700)
            env_values = {}
            for role in dev_stack.DB_ROLES:
                env = creds / f"{role}.env"
                values = {
                    "POSTGRES_USER": "kordex",
                    "POSTGRES_PASSWORD": f"test-{role}-credential",
                    "POSTGRES_DB": f"kordex_{role}_service",
                }
                env.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
                env.chmod(0o600)
                env_values[role] = values
            (root / "stack.json").write_text(json.dumps(manifest), encoding="utf-8")
            (root / "stack.json").chmod(0o600)

            objects = {}
            for role in dev_stack.DB_ROLES:
                project = manifest["projectId"]
                objects[manifest["containers"][role]] = {
                    "Config": {
                        "Image": dev_stack.IMAGE,
                        "Labels": {
                            dev_stack.STACK_LABEL: dev_stack.STACK_VALUE,
                            dev_stack.PROJECT_LABEL: project,
                            dev_stack.ROLE_LABEL: role,
                        },
                        "Env": [f"{key}={value}" for key, value in env_values[role].items()],
                    },
                    "HostConfig": {"PortBindings": {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "0"}]}},
                    "Mounts": [{
                        "Type": "volume", "Name": manifest["volumes"][role],
                        "Destination": "/var/lib/postgresql/data",
                    }],
                    "State": {"Running": False},
                }

            commands = []

            def fake_run(args: list[str], *, check: bool = True, input_text: str | None = None):
                commands.append(args)
                if args[1:3] == ["volume", "inspect"]:
                    volume = args[3]
                    return subprocess.CompletedProcess(args, 0, json.dumps([{"Labels": {
                        dev_stack.STACK_LABEL: dev_stack.STACK_VALUE,
                        dev_stack.PROJECT_LABEL: manifest["projectId"],
                    }}]), "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(dev_stack, "_runtime", return_value="/usr/bin/podman"), \
                    mock.patch.object(dev_stack, "_inspect", side_effect=lambda runtime, name: objects.get(name)), \
                    mock.patch.object(dev_stack, "_run", side_effect=fake_run):
                self.assertEqual(dev_stack.action_reset(root, manifest["projectId"]), 0)

            removed_containers = {args[-1] for args in commands if args[1:3] == ["rm", "--force"]}
            removed_volumes = {args[-1] for args in commands if args[1:3] == ["volume", "rm"]}
            self.assertEqual(removed_containers, set(manifest["containers"].values()))
            self.assertEqual(removed_volumes, set(manifest["volumes"].values()))
            self.assertFalse(root.exists())

    def test_disposable_database_name_is_strictly_scoped(self) -> None:
        with self.assertRaisesRegex(dev_stack.DevStackError, "unexpected disposable database"):
            dev_stack._create_database("podman", {"containers": {"primary": "unused"}}, "primary", "production")
        with self.assertRaisesRegex(dev_stack.DevStackError, "outside this disposable check"):
            dev_stack._drop_database("podman", {"containers": {"primary": "unused"}}, "primary", "production")

    def test_unowned_container_is_rejected(self) -> None:
        manifest = {"projectId": "0123456789abcdef", "containers": {"primary": "someone-elses-pg"}}
        obj = {"Config": {"Labels": {
            dev_stack.STACK_LABEL: dev_stack.STACK_VALUE,
            dev_stack.PROJECT_LABEL: "aaaaaaaaaaaaaaaa",
            dev_stack.ROLE_LABEL: "primary",
        }}}
        with self.assertRaisesRegex(dev_stack.DevStackError, "not owned"):
            dev_stack._validate_owned("podman", manifest, "primary", obj)

    def test_state_directory_cannot_be_redirected_into_repository(self) -> None:
        with mock.patch.dict(os.environ, {"KORDEX_DEV_STATE_DIR": str(REPO_ROOT / ".dev-state-test")}):
            with self.assertRaisesRegex(dev_stack.DevStackError, "outside the repository"):
                dev_stack.state_root()

    def test_diagnostics_redact_credentials_and_private_keys(self) -> None:
        raw = '{"token":"fixture-token-value"}\n-----BEGIN PRIVATE KEY-----\nfixture-key\n-----END PRIVATE KEY-----'
        safe = dev_stack._sanitize_output(raw)
        self.assertNotIn("fixture-token-value", safe)
        self.assertNotIn("fixture-key", safe)
        self.assertIn("[REDACTED PRIVATE KEY]", safe)


if __name__ == "__main__":
    unittest.main()
