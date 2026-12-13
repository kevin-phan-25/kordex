#!/usr/bin/env python3
"""KORDEX P0 secure diagnostic helpers preventing accidental credential disclosure.

Provides:
- Explicit metadata-only allowlist inspection for Kubernetes resources (never
  emits Secret .data/.stringData, pod env[].value, or last-applied-configuration).
- Multi-layer text and structured redaction for PEM private keys, Bearer/JWT
  tokens, enrollment tokens, registry auths, session cookies, database DSNs,
  generic secret key=value assignments, and base64-encoded credential blobs.
- Symlink-safe, restrictive-mode (0700/0600) temporary file and directory helpers.
- Safe subprocess execution with sanitized error reporting and stdin/file-based
  credential injection (never via argv).

Residual limitation: application-level redaction cannot prevent arbitrary shell
commands executed outside these helpers (for example `kubectl get secret -o yaml`
or unrestricted `set -x` tracing) from disclosing credentials.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence

REDACTED = "[REDACTED]"

# --- Compiled credential / secret redaction patterns ---

PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
BEARER_AUTH_RE = re.compile(
    r"(?i)(\b(?:authorization\s*[:=]\s*)?bearer\s+)([A-Za-z0-9._~+/=-]{8,})"
)
BASIC_AUTH_RE = re.compile(
    r"(?i)(\b(?:authorization\s*[:=]\s*)?basic\s+)([A-Za-z0-9+/=]{8,})"
)
JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
COOKIE_HEADER_RE = re.compile(
    r"(?im)^((?:set-)?cookie\s*:\s*)(.+)$"
)
DSN_PASSWORD_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mongodb(?:\+srv)?|https?)://[^:\s/@\"']{1,128}:)([^@\s\"']{1,512})(@)"
)
DOCKER_AUTH_JSON_RE = re.compile(
    r'(?i)("(?:auth|password|identitytoken|registrytoken)"\s*:\s*")([^"]{4,})(")'
)
SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^((?:cf-access-client-secret|x-api-key|x-auth-token|x-kordex-enrollment-token|proxy-authorization)\s*:\s*)(.+)$"
)
SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""(?i)(\b(?:[A-Z0-9_]*?(?:PASSWORD|PASSWD|SECRET|PRIVATE_KEY|ENROLLMENT_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|ID_TOKEN|AUTH_TOKEN|API_KEY|SESSION_SECRET|COOKIE_SECRET|DATABASE_URL|PGPASSWORD|CLIENT_SECRET)|client_secret|enrollment_token|access_token|refresh_token|id_token|databaseURL|migrationDatabaseURL|auditSigningKey|registryPassword)\b\s*[:=]\s*)(?:"([^"\n]{4,})"|'([^'\n]{4,})'|([^\s,;'"`<>]{4,}))"""
)
# Base64-like tokens (>= 40 chars) evaluated by decoding and checking for known secret markers.
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")

DECODED_SECRET_MARKERS = (
    "PRIVATE KEY",
    '"auths"',
    '"auth":',
    "postgres://",
    "postgresql://",
    "Bearer ",
    "client_secret",
    "password",
    "enrollment",
    "session=",
)

SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?i)(password|passwd|secret|token|private[_-]?key|signing[_-]?key|cookie|dockerconfigjson|auths?|credential|databaseurl|dsn|client[_-]?secret)"
)

def _redact_base64_secret(match: re.Match[str]) -> str:
    candidate = match.group(0)
    # Pad if needed for standard base64 decoding.
    padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return candidate
    try:
        decoded = raw.decode("utf-8", errors="ignore")
    except Exception:
        return candidate
    if any(marker in decoded for marker in DECODED_SECRET_MARKERS):
        return f"{REDACTED}:base64"
    # Also redact classic basic-auth user:password base64 strings (printable ASCII with single colon).
    if 6 <= len(decoded) <= 256 and ":" in decoded and all(32 <= ord(ch) < 127 for ch in decoded):
        user, _, pw = decoded.partition(":")
        if user and len(pw) >= 6 and " " not in user and " " not in pw and not user.startswith("http"):
            return f"{REDACTED}:base64-basic-auth"
    return candidate


def sanitize_text(text: str, *, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub credentials, private keys, tokens, cookies, DSNs, and base64 secrets from text."""
    if not text:
        return text
    out = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, REDACTED)
            b64_secret = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            out = out.replace(b64_secret, f"{REDACTED}:base64")
    out = PEM_PRIVATE_KEY_RE.sub(f"{REDACTED}:pem-private-key", out)
    out = DSN_PASSWORD_RE.sub(rf"\1{REDACTED}\3", out)
    out = BEARER_AUTH_RE.sub(rf"\1{REDACTED}", out)
    out = BASIC_AUTH_RE.sub(rf"\1{REDACTED}", out)
    out = JWT_RE.sub(f"{REDACTED}:jwt", out)
    out = COOKIE_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = SENSITIVE_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = DOCKER_AUTH_JSON_RE.sub(rf"\1{REDACTED}\3", out)

    def _assign_repl(m: re.Match[str]) -> str:
        prefix = m.group(1)
        if m.group(2) is not None:
            return f'{prefix}"{REDACTED}"'
        if m.group(3) is not None:
            return f"{prefix}'{REDACTED}'"
        return f"{prefix}{REDACTED}"

    out = SENSITIVE_ASSIGNMENT_RE.sub(_assign_repl, out)
    out = BASE64_CANDIDATE_RE.sub(_redact_base64_secret, out)
    return out


def sanitize_structure(value: Any, *, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively sanitize a JSON-compatible Python structure."""
    if isinstance(value, str):
        return sanitize_text(value, extra_secrets=extra_secrets)
    if isinstance(value, list):
        return [sanitize_structure(v, extra_secrets=extra_secrets) for v in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if SENSITIVE_KEY_NAME_RE.search(key_str) and not isinstance(v, (bool, type(None))):
                cleaned[key_str] = REDACTED
            else:
                cleaned[key_str] = sanitize_structure(v, extra_secrets=extra_secrets)
        return cleaned
    return value


# --- Explicit Allowlist Kubernetes Resource Inspection ---


def _safe_metadata(meta: dict[str, Any], *, include_key_names: bool = True) -> dict[str, Any]:
    """Return fixed metadata fields; arbitrary label/annotation values are never emitted."""
    out: dict[str, Any] = {
        "name": meta.get("name", ""),
        "namespace": meta.get("namespace", ""),
        "uid": meta.get("uid", ""),
        "resourceVersion": meta.get("resourceVersion", ""),
        "creationTimestamp": meta.get("creationTimestamp", ""),
    }
    if include_key_names:
        labels = meta.get("labels") or {}
        annotations = meta.get("annotations") or {}
        if isinstance(labels, dict) and labels:
            out["labelKeys"] = sorted(str(k) for k in labels)
        if isinstance(annotations, dict) and annotations:
            out["annotationKeys"] = sorted(str(k) for k in annotations)
    return out


def _safe_container_spec(c: dict[str, Any], *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    env_summary: list[dict[str, Any]] = []
    for e in c.get("env") or []:
        if not isinstance(e, dict):
            continue
        item: dict[str, Any] = {"name": str(e.get("name", ""))}
        if "valueFrom" in e and isinstance(e["valueFrom"], dict):
            vf = e["valueFrom"]
            if "secretKeyRef" in vf and isinstance(vf["secretKeyRef"], dict):
                item["valueFrom"] = {
                    "secretKeyRef": {
                        "name": vf["secretKeyRef"].get("name", ""),
                        "key": vf["secretKeyRef"].get("key", ""),
                    }
                }
            elif "configMapKeyRef" in vf and isinstance(vf["configMapKeyRef"], dict):
                item["valueFrom"] = {
                    "configMapKeyRef": {
                        "name": vf["configMapKeyRef"].get("name", ""),
                        "key": vf["configMapKeyRef"].get("key", ""),
                    }
                }
            elif "fieldRef" in vf and isinstance(vf["fieldRef"], dict):
                item["valueFrom"] = {"fieldRef": {"fieldPath": vf["fieldRef"].get("fieldPath", "")}}
        elif "value" in e:
            # Never emit raw container env values; only record that an inline value is set.
            item["value"] = REDACTED
        env_summary.append(item)
    return {
        "name": c.get("name", ""),
        "image": sanitize_text(str(c.get("image", "")), extra_secrets=extra_secrets),
        "imagePullPolicy": c.get("imagePullPolicy", ""),
        "ports": [
            {"name": p.get("name", ""), "containerPort": p.get("containerPort")}
            for p in (c.get("ports") or [])
            if isinstance(p, dict)
        ],
        "env": env_summary,
    }


def _safe_container_status(cs: dict[str, Any], *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    return {
        "name": cs.get("name", ""),
        "ready": bool(cs.get("ready", False)),
        "started": cs.get("started"),
        "restartCount": cs.get("restartCount", 0),
        "image": sanitize_text(str(cs.get("image", "")), extra_secrets=extra_secrets),
        "imageID": sanitize_text(str(cs.get("imageID", "")), extra_secrets=extra_secrets),
        "state": _safe_container_state(cs.get("state") or {}),
        "lastState": _safe_container_state(cs.get("lastState") or {}),
    }


def _safe_container_state(state: dict[str, Any]) -> dict[str, Any]:
    """Keep stable state fields but omit free-form runtime messages."""
    if not isinstance(state, dict):
        return {}
    out: dict[str, Any] = {}
    waiting = state.get("waiting")
    if isinstance(waiting, dict):
        out["waiting"] = {"reason": waiting.get("reason", "")}
    running = state.get("running")
    if isinstance(running, dict):
        out["running"] = {"startedAt": running.get("startedAt", "")}
    terminated = state.get("terminated")
    if isinstance(terminated, dict):
        out["terminated"] = {
            "reason": terminated.get("reason", ""),
            "exitCode": terminated.get("exitCode"),
            "signal": terminated.get("signal"),
            "startedAt": terminated.get("startedAt", ""),
            "finishedAt": terminated.get("finishedAt", ""),
        }
    return out


def _safe_conditions(conditions: Any) -> list[dict[str, Any]]:
    if not isinstance(conditions, list):
        return []
    out: list[dict[str, Any]] = []
    for cond in conditions:
        if not isinstance(cond, dict):
            continue
        out.append(
            {
                "type": cond.get("type", ""),
                "status": cond.get("status", ""),
                "reason": cond.get("reason", ""),
                "lastTransitionTime": cond.get("lastTransitionTime", ""),
            }
        )
    return out


def inspect_k8s_object(obj: dict[str, Any], *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    """Extract an allowlisted, credential-free diagnostic summary of a Kubernetes object."""
    if not isinstance(obj, dict):
        raise ValueError("Kubernetes object must be a JSON object")

    kind = str(obj.get("kind", ""))
    api_version = str(obj.get("apiVersion", ""))

    if kind == "List" and isinstance(obj.get("items"), list):
        return {
            "apiVersion": api_version,
            "kind": "List",
            "itemCount": len(obj["items"]),
            "items": [inspect_k8s_object(item, extra_secrets=extra_secrets) for item in obj["items"] if isinstance(item, dict)],
        }

    meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    summary: dict[str, Any] = {
        "apiVersion": api_version,
        "kind": kind,
        # Secret metadata can itself contain accidental credential values in
        # labels or annotations. Emit only the fixed metadata allowlist there.
        "metadata": _safe_metadata(meta, include_key_names=kind != "Secret"),
    }

    if kind == "Secret":
        # STRICT ALLOWLIST: never emit .data or .stringData values.
        data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
        string_data = obj.get("stringData") if isinstance(obj.get("stringData"), dict) else {}
        keys = sorted({*data.keys(), *string_data.keys()})
        key_sizes: dict[str, int] = {}
        for k in keys:
            if k in data and isinstance(data[k], str):
                try:
                    key_sizes[k] = len(base64.b64decode(data[k], validate=False))
                except Exception:
                    key_sizes[k] = len(data[k])
            elif k in string_data and isinstance(string_data[k], str):
                key_sizes[k] = len(string_data[k].encode("utf-8"))
            else:
                key_sizes[k] = 0
        summary["type"] = obj.get("type", "Opaque")
        summary["immutable"] = bool(obj.get("immutable", False))
        summary["dataKeys"] = keys
        summary["dataByteLengths"] = key_sizes
        summary["redactionNote"] = "Secret values are intentionally omitted by allowlist policy."
        return summary

    if kind == "Pod":
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
        summary["spec"] = {
            "nodeName": spec.get("nodeName", ""),
            "serviceAccountName": spec.get("serviceAccountName", ""),
            "containers": [
                _safe_container_spec(c, extra_secrets=extra_secrets)
                for c in (spec.get("containers") or [])
                if isinstance(c, dict)
            ],
            "initContainers": [
                _safe_container_spec(c, extra_secrets=extra_secrets)
                for c in (spec.get("initContainers") or [])
                if isinstance(c, dict)
            ],
        }
        summary["status"] = {
            "phase": status.get("phase", ""),
            "podIP": status.get("podIP", ""),
            "conditions": _safe_conditions(status.get("conditions")),
            "containerStatuses": [
                _safe_container_status(cs, extra_secrets=extra_secrets)
                for cs in (status.get("containerStatuses") or [])
                if isinstance(cs, dict)
            ],
            "initContainerStatuses": [
                _safe_container_status(cs, extra_secrets=extra_secrets)
                for cs in (status.get("initContainerStatuses") or [])
                if isinstance(cs, dict)
            ],
        }
        return summary

    if kind in {"Deployment", "StatefulSet", "DaemonSet"}:
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
        pod_spec = (spec.get("template") or {}).get("spec") or {}
        summary["spec"] = {
            "replicas": spec.get("replicas"),
            "serviceAccountName": pod_spec.get("serviceAccountName", ""),
            "containers": [
                _safe_container_spec(c, extra_secrets=extra_secrets)
                for c in (pod_spec.get("containers") or [])
                if isinstance(c, dict)
            ],
        }
        summary["status"] = {
            "replicas": status.get("replicas", 0),
            "readyReplicas": status.get("readyReplicas", 0),
            "availableReplicas": status.get("availableReplicas", 0),
            "updatedReplicas": status.get("updatedReplicas", 0),
            "conditions": _safe_conditions(status.get("conditions")),
        }
        return summary

    if kind == "Lease":
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        summary["spec"] = {
            "holderIdentity": sanitize_text(str(spec.get("holderIdentity", "")), extra_secrets=extra_secrets),
            "leaseDurationSeconds": spec.get("leaseDurationSeconds"),
            "acquireTime": spec.get("acquireTime"),
            "renewTime": spec.get("renewTime"),
            "leaseTransitions": spec.get("leaseTransitions"),
        }
        return summary

    if kind == "ConfigMap":
        data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
        summary["dataKeys"] = sorted(str(k) for k in data)
        summary["dataByteLengths"] = {
            str(k): len(v.encode("utf-8")) if isinstance(v, str) else 0
            for k, v in sorted(data.items(), key=lambda item: str(item[0]))
        }
        summary["binaryDataKeys"] = sorted((obj.get("binaryData") or {}).keys()) if isinstance(obj.get("binaryData"), dict) else []
        return summary

    if kind == "Event":
        involved = obj.get("involvedObject") if isinstance(obj.get("involvedObject"), dict) else {}
        summary["type"] = obj.get("type", "")
        summary["reason"] = obj.get("reason", "")
        summary["count"] = obj.get("count", 1)
        summary["lastTimestamp"] = obj.get("lastTimestamp") or obj.get("eventTime") or ""
        summary["involvedObject"] = {
            "kind": involved.get("kind", ""),
            "name": involved.get("name", ""),
            "namespace": involved.get("namespace", ""),
        }
        return summary

    if kind == "Node":
        status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
        node_info = status.get("nodeInfo") if isinstance(status.get("nodeInfo"), dict) else {}
        summary["status"] = {
            "conditions": _safe_conditions(status.get("conditions")),
            "nodeInfo": {
                "kubeletVersion": node_info.get("kubeletVersion", ""),
                "osImage": node_info.get("osImage", ""),
                "kernelVersion": node_info.get("kernelVersion", ""),
                "containerRuntimeVersion": node_info.get("containerRuntimeVersion", ""),
            },
        }
        return summary

    if kind == "Service":
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        summary["spec"] = {
            "type": spec.get("type", ""),
            "clusterIP": spec.get("clusterIP", ""),
            "ports": sanitize_structure(spec.get("ports") or [], extra_secrets=extra_secrets),
        }
        return summary

    # Fail-closed default for unknown kinds/CRDs: metadata only.
    summary["allowlistNote"] = f"Kind '{kind}' not in extended allowlist; returning metadata only."
    return summary


# --- Protected Temporary Files & Credential Injection ---


@contextlib.contextmanager
def secure_temp_dir(prefix: str = "kordex-safe-") -> Iterator[Path]:
    """Create a mode-0700 temporary directory and remove it on exit."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def secure_write_file(path: Path, content: bytes | str, mode: int = 0o600) -> Path:
    """Atomically create a restrictive-mode regular file without following symlinks."""
    if isinstance(content, str):
        data = content.encode("utf-8")
    else:
        data = content
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(str(path), flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) != mode):
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise RuntimeError(f"failed to enforce mode {oct(mode)} on {path}")
    return path


@dataclass
class SafeCommandResult:
    argv_redacted: list[str]
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "argv": self.argv_redacted,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            **self.extra,
        }


def safe_run(
    argv: Sequence[str],
    *,
    stdin_secret: str | None = None,
    timeout_seconds: int = 60,
    extra_secrets: Sequence[str] = (),
    cwd: str | Path | None = None,
    env_overrides: dict[str, str] | None = None,
) -> SafeCommandResult:
    """Execute a subprocess without shell interpolation and return sanitized output.

    Pass credentials via `stdin_secret` (piped over stdin, never in argv) and
    automatically scrub `stdin_secret` plus `extra_secrets` from stdout/stderr/argv.
    """
    if not argv:
        raise ValueError("argv must not be empty")
    scrub_values = list(extra_secrets)
    if stdin_secret:
        scrub_values.append(stdin_secret)

    env = os.environ.copy()
    # Prevent inherited bash xtrace redirection from leaking invoked tool traces.
    env.pop("BASH_XTRACEFD", None)
    if env_overrides:
        env.update(env_overrides)

    redacted_argv = [sanitize_text(str(a), extra_secrets=scrub_values) for a in argv]
    try:
        proc = subprocess.run(
            list(argv),
            input=stdin_secret,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            cwd=str(cwd) if cwd else None,
            env=env,
            check=False,
        )
        return SafeCommandResult(
            argv_redacted=redacted_argv,
            exit_code=proc.returncode,
            stdout=sanitize_text(proc.stdout, extra_secrets=scrub_values),
            stderr=sanitize_text(proc.stderr, extra_secrets=scrub_values),
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raw_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return SafeCommandResult(
            argv_redacted=redacted_argv,
            exit_code=124,
            stdout=sanitize_text(raw_out, extra_secrets=scrub_values),
            stderr=sanitize_text(raw_err or f"command timed out after {timeout_seconds}s", extra_secrets=scrub_values),
            timed_out=True,
        )


# --- CLI Entrypoint ---


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kordex-safe-diag",
        description="KORDEX P0 credential-safe diagnostic helper (metadata allowlists & redaction).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_san = sub.add_parser("sanitize", help="Redact credentials/secrets from stdin or a file.")
    p_san.add_argument("--input", help="Optional input file path (defaults to stdin).")
    p_san.add_argument("--json", action="store_true", help="Parse input as JSON and apply key-aware redaction.")

    p_k8s = sub.add_parser("k8s-inspect", help="Allowlist-inspect Kubernetes JSON from stdin or kubectl.")
    p_k8s.add_argument("--input", help="Read Kubernetes JSON from file instead of stdin/kubectl.")
    p_k8s.add_argument("--kubectl", default="kubectl", help="kubectl binary path (when --resource is used).")
    p_k8s.add_argument("--kubeconfig", default="", help="Optional kubeconfig path.")
    p_k8s.add_argument("--context", default="", help="Optional kubeconfig context.")
    p_k8s.add_argument("-n", "--namespace", default="", help="Kubernetes namespace.")
    p_k8s.add_argument("--all-namespaces", action="store_true", help="Inspect across all namespaces.")
    p_k8s.add_argument("--resource", default="", help="Resource type/name (e.g. 'secrets', 'pods', 'secret/foo').")

    p_run = sub.add_parser("run", help="Run a diagnostic command and emit sanitized JSON output.")
    p_run.add_argument("--timeout", type=int, default=60, help="Command timeout in seconds.")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (prefix with --).")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "sanitize":
        raw = Path(args.input).read_text(encoding="utf-8", errors="replace") if args.input else sys.stdin.read()
        if args.json:
            obj = json.loads(raw)
            print(json.dumps(sanitize_structure(obj), indent=2, sort_keys=True))
        else:
            sys.stdout.write(sanitize_text(raw))
        return 0

    if args.command == "k8s-inspect":
        if args.resource:
            cmd = [args.kubectl]
            if args.kubeconfig:
                cmd.extend(["--kubeconfig", args.kubeconfig])
            if args.context:
                cmd.extend(["--context", args.context])
            cmd.extend(["get", args.resource, "-o", "json"])
            if args.all_namespaces:
                cmd.append("-A")
            elif args.namespace:
                cmd.extend(["-n", args.namespace])
            res = safe_run(cmd, timeout_seconds=60)
            if res.exit_code != 0:
                print(json.dumps({"ok": False, "error": res.stderr or f"kubectl exited {res.exit_code}"}, indent=2))
                return res.exit_code
            raw = res.stdout
        elif args.input:
            raw = Path(args.input).read_text(encoding="utf-8", errors="replace")
        else:
            raw = sys.stdin.read()
        obj = json.loads(raw)
        print(json.dumps(inspect_k8s_object(obj), indent=2, sort_keys=True))
        return 0

    if args.command == "run":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            parser.error("run requires a command after --")
        res = safe_run(cmd, timeout_seconds=args.timeout)
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        return res.exit_code

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
