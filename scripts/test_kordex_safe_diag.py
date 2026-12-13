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

    def test_node_condition_uses_extra_secret_canaries(self) -> None:
        canary = "NODE_CONDITION_SECRET_CANARY_12345"
        node = {
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {"name": "worker-1"},
            "status": {"conditions": [{"type": canary, "status": "True", "reason": canary}]},
        }
        summary = inspect_k8s_object(node, extra_secrets=[canary])
        self.assertNotIn(canary, json.dumps(summary))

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

    def test_prefixed_headers_generic_tokens_short_basic_auth_and_truncated_pem(self) -> None:
        basic = base64.b64encode(b"svc:shortpw").decode()
        urlsafe = base64.urlsafe_b64encode(b"PASSWORD=CANARY_URLSAFE_VALUE").decode().rstrip("=")
        sample = "\n".join([
            "> Cookie: session=CANARY_COOKIE_PREFIX_123; HttpOnly",
            "2026-12-12 INFO < Set-Cookie: refresh=CANARY_SETCOOKIE_PREFIX_456; Secure",
            '> {"X-Kordex-Enrollment-Token": "CANARY_HEADER_PREFIX_789"}',
            "TOKEN=CANARY_GENERIC_TOKEN_123",
            "SIGNING_KEY=CANARY_SIGNING_KEY_456",
            "basic=" + basic,
            "encoded=" + urlsafe,
            "-----BEGIN RSA PRIVATE KEY-----\nCANARY_TRUNCATED_PRIVATE_KEY_ABC123",
        ])
        cleaned = sanitize_text(sample)
        for secret in ("CANARY_COOKIE_PREFIX_123", "CANARY_SETCOOKIE_PREFIX_456",
                       "CANARY_HEADER_PREFIX_789", "CANARY_GENERIC_TOKEN_123",
                       "CANARY_SIGNING_KEY_456", basic, "CANARY_URLSAFE_VALUE",
                       "CANARY_TRUNCATED_PRIVATE_KEY_ABC123"):
            self.assertNotIn(secret, cleaned)

    def test_safe_run_redacts_separate_args_and_sensitive_environment(self) -> None:
        canary = "CANARY_ARG_PASSWORD_112233"
        env_secret = "CANARY_ENV_TOKEN_445566"
        res = safe_run(
            [sys.executable, "-c", "import os; print(os.environ['API_TOKEN'])", "--password", canary],
            env_overrides={"API_TOKEN": env_secret, "SHELLOPTS": "xtrace", "BASH_ENV": "/tmp/ignored"},
        )
        self.assertEqual(res.exit_code, 0)
        self.assertNotIn(canary, json.dumps(res.to_dict()))
        self.assertNotIn(env_secret, json.dumps(res.to_dict()))
        self.assertEqual(res.argv_redacted[-1], REDACTED)
        trace = safe_run(["bash", "-c", "printf safe"], env_overrides={"SHELLOPTS": "xtrace"})
        self.assertEqual(trace.stdout, "safe")
        self.assertEqual(trace.stderr, "")
        missing = safe_run(["/nonexistent/kordex-diag-command"])
        self.assertEqual(missing.exit_code, 127)
        self.assertNotIn("Traceback", missing.stderr)

    def test_kubectl_resource_path_parses_raw_secret_json_before_output(self) -> None:
        secret_value = base64.b64encode(b"CANARY_KUBECTL_SECRET_123").decode()
        with secure_temp_dir("kordex-kubectl-") as tmp:
            fake = tmp / "kubectl"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json,sys\n"
                "assert sys.argv[1:] == ['get','-o','json','--','secrets']\n"
                f"print(json.dumps({{'apiVersion':'v1','kind':'Secret','metadata':{{'name':'test','namespace':'default'}},'data':{{'token':{secret_value!r}}}}}))\n",
                encoding="utf-8",
            )
            fake.chmod(0o700)
            proc = subprocess.run(
                [str(REPO_ROOT / "scripts/kordex-safe-diag"), "k8s-inspect",
                 "--kubectl", str(fake), "--resource", "secrets"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["dataByteLengths"]["token"], len(b"CANARY_KUBECTL_SECRET_123"))
            self.assertNotIn(secret_value, proc.stdout)
            self.assertNotIn("CANARY_KUBECTL_SECRET_123", proc.stdout)
            invalid = subprocess.run(
                [str(REPO_ROOT / "scripts/kordex-safe-diag"), "k8s-inspect",
                 "--kubectl", str(fake), "--resource=--raw=anything"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(invalid.returncode, 2)
            self.assertIn("invalid Kubernetes resource selector", invalid.stdout)

    def test_untrusted_allowlisted_scalars_and_malformed_workloads_fail_closed(self) -> None:
        marker = "CANARY_TOKEN=UNTRUSTED_SCALAR_123"
        pod = {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": {"credential": marker}, "namespace": [marker]},
            "spec": {"nodeName": {"token": marker}, "serviceAccountName": marker,
                     "containers": [{"name": marker, "image": {"secret": marker},
                                     "ports": [{"name": marker, "containerPort": True}]}]},
            "status": {"phase": [marker], "conditions": [{"type": marker, "reason": {"secret": marker}}]},
        }
        deployment = {"apiVersion": "apps/v1", "kind": "Deployment", "spec": {"template": [marker]},
                      "status": {"replicas": True, "conditions": [{"reason": marker}]}}
        service = {"apiVersion": "v1", "kind": "Service", "spec": {"ports": [{"port": marker, "secret": marker}]}}
        for obj in (pod, deployment, service):
            summary = inspect_k8s_object(obj)
            self.assertNotIn(marker, json.dumps(summary))
        self.assertEqual(inspect_k8s_object(deployment)["spec"]["containers"], [])
        self.assertEqual(set(inspect_k8s_object(service)["spec"]["ports"][0]),
                         {"name", "protocol", "port", "targetPort", "nodePort"})

    def test_typed_lists_are_allowlisted_and_recursion_is_bounded(self) -> None:
        secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "demo"},
                  "data": {"token": base64.b64encode(b"CANARY_LIST_SECRET_123").decode()}}
        typed = inspect_k8s_object({"apiVersion": "v1", "kind": "SecretList", "items": [secret]})
        self.assertEqual(typed["kind"], "SecretList")
        self.assertEqual(typed["itemCount"], 1)
        self.assertNotIn("CANARY_LIST_SECRET_123", json.dumps(typed))
        nested = {"kind": "List", "items": []}
        for _ in range(12):
            nested = {"kind": "List", "items": [nested]}
        result = inspect_k8s_object(nested)
        self.assertIn("allowlistNote", json.dumps(result))

    def test_secure_temp_prefix_is_bounded_and_secure_file_is_atomic(self) -> None:
        with secure_temp_dir("kordex-atomic-") as tmp:
            for prefix in ("../escape", "a/b", ".."):
                with self.assertRaises(ValueError):
                    with secure_temp_dir(prefix):
                        pass
            with self.assertRaises(ValueError):
                secure_write_file(tmp / "group-readable", "x", mode=0o640)
            target_dir = tmp / "target-dir"
            target_dir.mkdir()
            linked_dir = tmp / "linked-dir"
            os.symlink(target_dir, linked_dir)
            with self.assertRaises(ValueError):
                secure_write_file(linked_dir / "secret.txt", "x")
            target = tmp / "atomic.txt"
            secure_write_file(target, "complete", mode=0o600)
            self.assertEqual(target.read_text(), "complete")
            self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o600)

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

    def test_shell_helper_preserves_errexit_tmpdir_and_umask_on_failure(self) -> None:
        with secure_temp_dir("kordex-shell-guard-") as tmp:
            script = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/scripts/lib/safe-diag.sh"
export TMPDIR="{tmp}"
before="$(umask)"
f="$(kordex_mktemp_secret_file safe-file)"
[[ "$f" == "{tmp}"/* ]]
[[ "$(stat -c '%a' "$f")" == 600 ]]
rm -f -- "$f"
if kordex_mktemp_secret_file ../escape >/dev/null 2>&1; then exit 21; fi
if TMPDIR=/missing/kordex kordex_mktemp_secret_dir safe-dir >/dev/null 2>&1; then exit 22; fi
after="$(umask)"
[[ "$before" == "$after" ]]
"""
            proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)

            failing = """
set -Eeuo pipefail
source "$1"
secret_fn() { false; echo SHOULD_NOT_RUN; }
kordex_with_trace_disabled secret_fn
"""
            failed = subprocess.run(
                ["bash", "-c", failing, "bash", str(REPO_ROOT / "scripts/lib/safe-diag.sh")],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn("SHOULD_NOT_RUN", failed.stdout)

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
