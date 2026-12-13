"""Regression tests for scripts/kordex_safe_diag.py and scripts/lib/safe-diag.sh
using synthetic secret canaries."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from scripts.kordex_safe_diag import (
    REDACTED,
    inspect_k8s_object,
    main as cli_main,
    safe_run,
    sanitize_structure,
    sanitize_text,
    secure_temp_dir,
    secure_write_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class KordexSafeDiagTests(unittest.TestCase):
    def test_k8s_secret_allowlist_strips_data_stringdata_and_last_applied(self) -> None:
        canary_pw = "CANARY_DB_PASS_9f8e7d6c5b"
        canary_key = "-----BEGIN PRIVATE KEY-----\nCANARY_KEY_BODY_1234567890\n-----END PRIVATE KEY-----"
        canary_annotation = "SYNTHETIC_SECRET_VALUE_4f91a88d"
        canary_label = "SYNTHETIC_LABEL_SECRET_0e7a9f22"
        b64_pw = base64.b64encode(canary_pw.encode()).decode()
        b64_key = base64.b64encode(canary_key.encode()).decode()
        secret_obj = {
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {
                "name": "kordex-hub-credentials",
                "namespace": "kordex-management",
                "uid": "11111111-2222-3333-4444-555555555555",
                "resourceVersion": "42",
                "creationTimestamp": "2026-12-12T00:00:00Z",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": json.dumps(
                        {"data": {"dbPassword": b64_pw}}
                    ),
                    "app.kordex.io/note": canary_annotation,
                },
                "labels": {"team": canary_label},
            },
            "data": {"dbPassword": b64_pw, "tls.key": b64_key},
            "stringData": {"enrollmentToken": "CANARY_ENROLL_TOK_abc123xyz"},
        }

        out = inspect_k8s_object(secret_obj)
        serialized = json.dumps(out)
        self.assertEqual(out["kind"], "Secret")
        self.assertEqual(out["dataKeys"], ["dbPassword", "enrollmentToken", "tls.key"])
        self.assertEqual(out["dataByteLengths"]["dbPassword"], len(canary_pw))
        self.assertNotIn("data", out)
        self.assertNotIn("stringData", out)
        for forbidden in (
            canary_pw,
            b64_pw,
            canary_key,
            b64_key,
            "CANARY_ENROLL_TOK_abc123xyz",
            canary_annotation,
            canary_label,
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertNotIn("annotations", out["metadata"])
        self.assertNotIn("annotationKeys", out["metadata"])
        self.assertNotIn("labels", out["metadata"])
        self.assertNotIn("labelKeys", out["metadata"])

    def test_k8s_pod_redacts_inline_env_and_preserves_refs_and_unknown_kind_fails_closed(self) -> None:
        pod_obj = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "kordex-api-0", "namespace": "kordex-management"},
            "spec": {
                "nodeName": "node1",
                "serviceAccountName": "kordex-api",
                "containers": [
                    {
                        "name": "api",
                        "image": "registry.internal/kordex/control-plane@sha256:abcd",
                        "env": [
                            {"name": "KORDEX_ENROLLMENT_TOKEN", "value": "CANARY_INLINE_ENV_SECRET_7788"},
                            {
                                "name": "KORDEX_DB_URL",
                                "valueFrom": {"secretKeyRef": {"name": "kordex-hub-credentials", "key": "databaseURL"}},
                            },
                        ],
                    }
                ],
            },
            "status": {
                "phase": "Running",
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "False",
                        "reason": "ProbeFailed",
                        "message": "SYNTHETIC_CONDITION_SECRET_4b7191",
                    }
                ],
                "containerStatuses": [
                    {
                        "name": "api",
                        "ready": False,
                        "restartCount": 1,
                        "state": {"waiting": {"reason": "ImagePullBackOff", "message": "SYNTHETIC_STATE_SECRET_2d084e"}},
                    }
                ],
            },
        }
        out = inspect_k8s_object(pod_obj)
        serialized = json.dumps(out)
        self.assertNotIn("CANARY_INLINE_ENV_SECRET_7788", serialized)
        self.assertNotIn("SYNTHETIC_CONDITION_SECRET_4b7191", serialized)
        self.assertNotIn("SYNTHETIC_STATE_SECRET_2d084e", serialized)
        self.assertEqual(out["spec"]["containers"][0]["env"][0]["value"], REDACTED)
        self.assertEqual(out["status"]["containerStatuses"][0]["state"]["waiting"]["reason"], "ImagePullBackOff")
        self.assertEqual(
            out["spec"]["containers"][0]["env"][1]["valueFrom"]["secretKeyRef"]["name"],
            "kordex-hub-credentials",
        )

        # Unknown CRD fails closed to metadata only.
        crd_obj = {
            "apiVersion": "custom.example/v1",
            "kind": "VaultCredential",
            "metadata": {"name": "cred-1", "namespace": "default"},
            "spec": {"rawToken": "CANARY_CRD_SECRET_9900"},
        }
        crd_out = inspect_k8s_object(crd_obj)
        self.assertNotIn("CANARY_CRD_SECRET_9900", json.dumps(crd_out))
        self.assertNotIn("spec", crd_out)

    def test_configmap_and_event_inspection_omit_arbitrary_values(self) -> None:
        canary_config = "SYNTHETIC_CONFIG_SECRET_28df1b"
        configmap = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "app-config", "namespace": "default", "annotations": {"note": canary_config}},
            "data": {"ordinary-looking-key": canary_config},
        }
        config_out = inspect_k8s_object(configmap)
        self.assertNotIn(canary_config, json.dumps(config_out))
        self.assertEqual(config_out["dataKeys"], ["ordinary-looking-key"])
        self.assertEqual(config_out["dataByteLengths"]["ordinary-looking-key"], len(canary_config))

        canary_event = "SYNTHETIC_EVENT_SECRET_a091c0"
        event = {
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "app-event", "namespace": "default"},
            "reason": "Failed",
            "message": canary_event,
        }
        event_out = inspect_k8s_object(event)
        self.assertNotIn(canary_event, json.dumps(event_out))
        self.assertEqual(event_out["reason"], "Failed")

    def test_sanitize_text_scrubs_all_canary_classes(self) -> None:
        canaries = {
            "pem": "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEICANARYKEYDATA1234567890\n-----END EC PRIVATE KEY-----",
            "bearer": "CANARY_BEARER_TOKEN_abc123xyz789",
            "jwt": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYW5hcnktdXNlciJ9.CANARY_JWT_SIG_9876543210",
            "enroll": "CANARY_ENROLLMENT_SECRET_445566",
            "reg_auth": base64.b64encode(b"robot$kordex:CANARY_REG_PASS_8899").decode(),
            "cookie": "kordex_session=CANARY_COOKIE_VAL_332211; HttpOnly; Secure",
            "dsn_pw": "CANARY_PG_PASS_112233",
            "cf_sec": "CANARY_CF_ACCESS_SECRET_667788",
            "b64_dsn": base64.b64encode(b"postgresql://kordex:CANARY_B64_DSN_PW@db:5432/kordex").decode(),
        }
        sample = "\n".join(
            [
                f"key={canaries['pem']}",
                f"Authorization: Bearer {canaries['bearer']}",
                f"token={canaries['jwt']}",
                f"KORDEX_ENROLLMENT_TOKEN={canaries['enroll']}",
                f'{{"auths":{{"reg.local":{{"auth":"{canaries["reg_auth"]}"}}}}}}',
                f"Set-Cookie: {canaries['cookie']}",
                f"DATABASE_URL=postgresql://kordex:{canaries['dsn_pw']}@127.0.0.1:5432/kordex",
                f"CF-Access-Client-Secret: {canaries['cf_sec']}",
                f"encoded_blob={canaries['b64_dsn']}",
            ]
        )

        cleaned = sanitize_text(sample)
        for label, val in canaries.items():
            self.assertNotIn(val, cleaned, f"canary '{label}' leaked in sanitized output")

        # Structure key-aware redaction.
        struct_out = sanitize_structure(
            {"clientSecret": "CANARY_STRUCT_SEC_11", "nested": {"okField": "safe-value", "password": "CANARY_PW_22"}}
        )
        self.assertEqual(struct_out["clientSecret"], REDACTED)
        self.assertEqual(struct_out["nested"]["password"], REDACTED)
        self.assertEqual(struct_out["nested"]["okField"], "safe-value")

    def test_secure_temp_dir_and_atomic_write_refuse_symlinks(self) -> None:
        with secure_temp_dir("kordex-test-") as tmp:
            self.assertEqual(stat.S_IMODE(os.lstat(tmp).st_mode), 0o700)
            target = tmp / "secret.txt"
            secure_write_file(target, "CANARY_FILE_SECRET", mode=0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o600)

            # Refuses existing file (O_EXCL) and refuses symlinks (O_NOFOLLOW).
            with self.assertRaises(FileExistsError):
                secure_write_file(target, "overwrite", mode=0o600)

            link = tmp / "link.txt"
            os.symlink(target, link)
            with self.assertRaises(OSError):
                secure_write_file(link, "via-symlink", mode=0o600)
        self.assertFalse(tmp.exists())

    def test_safe_run_stdin_injection_and_sanitized_errors(self) -> None:
        secret = "CANARY_STDIN_SECRET_xyz987"
        res = safe_run(
            [
                sys.executable,
                "-c",
                "import sys; s = sys.stdin.read(); sys.stderr.write('failed with ' + s + '\\n'); sys.exit(1)",
            ],
            stdin_secret=secret,
            timeout_seconds=10,
        )
        self.assertEqual(res.exit_code, 1)
        self.assertNotIn(secret, res.stderr)
        self.assertNotIn(secret, json.dumps(res.to_dict()))
        self.assertIn(REDACTED, res.stderr)

    def test_shell_helper_disables_xtrace_and_enforces_secret_modes(self) -> None:
        canary = "CANARY_XTRACE_SECRET_556677"
        with secure_temp_dir("kordex-xtrace-") as tmp:
            secret_file = secure_write_file(tmp / "tok.secret", canary, mode=0o600)
            script = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/scripts/lib/safe-diag.sh"
set -x
secret_fn() {{
  local sf="$1"
  local tok
  tok="$(cat "$sf")"
  test "$tok" = "$(cat "$sf")"
}}
kordex_with_trace_disabled secret_fn "{secret_file}"
# Confirm xtrace is restored after helper returns.
[[ $- == *x* ]] || exit 41
f="$(kordex_mktemp_secret_file kordex-canary)"
d="$(kordex_mktemp_secret_dir kordex-canary-dir)"
trap 'rm -rf "$f" "$d"' EXIT
stat -c '%a' "$f"
stat -c '%a' "$d"
"""
            proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            self.assertNotIn(canary, proc.stderr)
            self.assertNotIn(canary, proc.stdout)
            lines = [line.strip() for line in proc.stdout.strip().splitlines() if line.strip()]
            self.assertEqual(lines, ["600", "700"])

    def test_cli_sanitize_and_k8s_inspect_from_file(self) -> None:
        with secure_temp_dir("kordex-cli-") as tmp:
            sec_file = tmp / "secret.json"
            sec_file.write_text(
                json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": "demo", "namespace": "default"},
                        "data": {"token": base64.b64encode(b"CANARY_CLI_SECRET_1122").decode()},
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [str(REPO_ROOT / "scripts/kordex-safe-diag"), "k8s-inspect", "--input", str(sec_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("CANARY_CLI_SECRET_1122", proc.stdout)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["dataKeys"], ["token"])
            # Smoke-check CLI main directly for coverage.
            self.assertEqual(cli_main(["k8s-inspect", "--input", str(sec_file)]), 0)


if __name__ == "__main__":
    unittest.main()
