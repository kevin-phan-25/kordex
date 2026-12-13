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
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence

REDACTED = "[REDACTED]"

# --- Compiled credential / secret redaction patterns ---

PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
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
    r"(?im)(^|[ \t><{\"'])(set-cookie|cookie)(\"?\s*:\s*)([^\r\n]*)"
)
DSN_PASSWORD_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mongodb(?:\+srv)?|https?)://[^:\s/@\"']{1,128}:)([^@\s\"']{1,512})(@)"
)
DOCKER_AUTH_JSON_RE = re.compile(
    r'(?i)("(?:auth|password|identitytoken|registrytoken)"\s*:\s*")([^"]{4,})(")'
)
SENSITIVE_HEADER_RE = re.compile(
    r"(?im)(^|[ \t><{\"'])(cf-access-client-secret|x-api-key|x-auth-token|x-kordex-enrollment-token|proxy-authorization)(\"?\s*:\s*)([^\r\n]*)"
)
SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""(?i)(\b(?:[A-Z0-9_]*?(?:PASSWORD|PASSWD|SECRET|TOKEN|PRIVATE_KEY|SIGNING_KEY|API_KEY|DATABASE_URL|PGPASSWORD|CLIENT_SECRET|COOKIE|AUTHORIZATION)|client_secret|enrollment_token|access_token|refresh_token|id_token|databaseURL|migrationDatabaseURL|auditSigningKey|registryPassword)\b\s*[:=]\s*)(?:"([^"\n]{1,})"|'([^'\n]{1,})'|([^\s,;'"`<>]{1,}))"""
)
# Base64 candidates include URL-safe alphabet and short Basic-auth payloads.
# Candidates are decoded in memory and emitted only when they resemble credentials.
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/_-])")

DECODED_SECRET_MARKERS = (
    "private key",
    '"auths"',
    '"auth":',
    "postgres://",
    "postgresql://",
    "bearer ",
    "client_secret",
    "password",
    "passwd",
    "enrollment",
    "session=",
    "authorization",
    "signing_key",
    "api_key",
)

SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?i)(password|passwd|secret|token|private[_-]?key|signing[_-]?key|cookie|dockerconfigjson|auths?|credential|databaseurl|dsn|client[_-]?secret)"
)

def _redact_base64_secret(match: re.Match[str]) -> str:
    candidate = match.group(0)
    # Pad if needed for standard base64 decoding.
    padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
    try:
        decoder = base64.urlsafe_b64decode if ("-" in candidate or "_" in candidate) else base64.b64decode
        raw = decoder(padded)
    except Exception:
        return candidate
    try:
        decoded = raw.decode("utf-8", errors="ignore")
    except Exception:
        return candidate
    if any(marker in decoded.casefold() for marker in DECODED_SECRET_MARKERS):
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
    variants: set[str] = set()
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            variants.add(secret)
            raw = secret.encode("utf-8")
            variants.add(base64.b64encode(raw).decode("ascii"))
            variants.add(base64.urlsafe_b64encode(raw).decode("ascii"))
            variants.add(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    for secret in sorted(variants, key=len, reverse=True):
        out = out.replace(secret, f"{REDACTED}:base64" if secret not in extra_secrets else REDACTED)
    out = PEM_PRIVATE_KEY_RE.sub(f"{REDACTED}:pem-private-key", out)
    out = DSN_PASSWORD_RE.sub(rf"\1{REDACTED}\3", out)
    out = BEARER_AUTH_RE.sub(rf"\1{REDACTED}", out)
    out = BASIC_AUTH_RE.sub(rf"\1{REDACTED}", out)
    out = JWT_RE.sub(f"{REDACTED}:jwt", out)
    out = COOKIE_HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}", out)
    out = SENSITIVE_HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}", out)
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


def _safe_str(value: Any, *, extra_secrets: Sequence[str] = (), limit: int = 512) -> str:
    if not isinstance(value, str):
        return ""
    text = sanitize_text(value, extra_secrets=extra_secrets)
    return text if len(text) <= limit else text[:limit] + "…"


def _safe_int(value: Any, default: int | None = None) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _safe_bool(value: Any, default: bool = False) -> bool:
    return value if isinstance(value, bool) else default


def _safe_metadata(
    meta: dict[str, Any], *, include_key_names: bool = True, extra_secrets: Sequence[str] = ()
) -> dict[str, Any]:
    """Return fixed metadata fields; arbitrary label/annotation values are never emitted."""
    out: dict[str, Any] = {
        "name": _safe_str(meta.get("name"), extra_secrets=extra_secrets),
        "namespace": _safe_str(meta.get("namespace"), extra_secrets=extra_secrets),
        "uid": _safe_str(meta.get("uid"), extra_secrets=extra_secrets),
        "resourceVersion": _safe_str(meta.get("resourceVersion"), extra_secrets=extra_secrets),
        "creationTimestamp": _safe_str(meta.get("creationTimestamp"), extra_secrets=extra_secrets),
    }
    if include_key_names:
        labels = meta.get("labels") or {}
        annotations = meta.get("annotations") or {}
        if isinstance(labels, dict) and labels:
            out["labelKeys"] = sorted(_safe_str(k, extra_secrets=extra_secrets) for k in labels)
        if isinstance(annotations, dict) and annotations:
            out["annotationKeys"] = sorted(_safe_str(k, extra_secrets=extra_secrets) for k in annotations)
    return out


def _safe_container_spec(c: dict[str, Any], *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    env_summary: list[dict[str, Any]] = []
    for e in c.get("env") or []:
        if not isinstance(e, dict):
            continue
        item: dict[str, Any] = {"name": _safe_str(e.get("name"), extra_secrets=extra_secrets)}
        if "valueFrom" in e and isinstance(e["valueFrom"], dict):
            vf = e["valueFrom"]
            if "secretKeyRef" in vf and isinstance(vf["secretKeyRef"], dict):
                item["valueFrom"] = {
                    "secretKeyRef": {
                        "name": _safe_str(vf["secretKeyRef"].get("name"), extra_secrets=extra_secrets),
                        "key": _safe_str(vf["secretKeyRef"].get("key"), extra_secrets=extra_secrets),
                    }
                }
            elif "configMapKeyRef" in vf and isinstance(vf["configMapKeyRef"], dict):
                item["valueFrom"] = {
                    "configMapKeyRef": {
                        "name": _safe_str(vf["configMapKeyRef"].get("name"), extra_secrets=extra_secrets),
                        "key": _safe_str(vf["configMapKeyRef"].get("key"), extra_secrets=extra_secrets),
                    }
                }
            elif "fieldRef" in vf and isinstance(vf["fieldRef"], dict):
                item["valueFrom"] = {"fieldRef": {"fieldPath": _safe_str(vf["fieldRef"].get("fieldPath"), extra_secrets=extra_secrets)}}
        elif "value" in e:
            # Never emit raw container env values; only record that an inline value is set.
            item["value"] = REDACTED
        env_summary.append(item)
    return {
        "name": _safe_str(c.get("name"), extra_secrets=extra_secrets),
        "image": _safe_str(c.get("image"), extra_secrets=extra_secrets),
        "imagePullPolicy": _safe_str(c.get("imagePullPolicy"), extra_secrets=extra_secrets),
        "ports": [
            {"name": _safe_str(p.get("name"), extra_secrets=extra_secrets), "containerPort": _safe_int(p.get("containerPort"))}
            for p in (c.get("ports") or [])
            if isinstance(p, dict)
        ],
        "env": env_summary,
    }


def _safe_container_status(cs: dict[str, Any], *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    return {
        "name": _safe_str(cs.get("name"), extra_secrets=extra_secrets),
        "ready": _safe_bool(cs.get("ready")),
        "started": _safe_bool(cs.get("started"), default=False) if "started" in cs else None,
        "restartCount": _safe_int(cs.get("restartCount"), default=0),
        "image": _safe_str(cs.get("image"), extra_secrets=extra_secrets),
        "imageID": _safe_str(cs.get("imageID"), extra_secrets=extra_secrets),
        "state": _safe_container_state(cs.get("state"), extra_secrets=extra_secrets),
        "lastState": _safe_container_state(cs.get("lastState"), extra_secrets=extra_secrets),
    }


def _safe_container_state(state: Any, *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    """Keep stable state fields but omit free-form runtime messages."""
    if not isinstance(state, dict):
        return {}
    out: dict[str, Any] = {}
    waiting = state.get("waiting")
    if isinstance(waiting, dict):
        out["waiting"] = {"reason": _safe_str(waiting.get("reason"), extra_secrets=extra_secrets)}
    running = state.get("running")
    if isinstance(running, dict):
        out["running"] = {"startedAt": _safe_str(running.get("startedAt"), extra_secrets=extra_secrets)}
    terminated = state.get("terminated")
    if isinstance(terminated, dict):
        out["terminated"] = {
            "reason": _safe_str(terminated.get("reason"), extra_secrets=extra_secrets),
            "exitCode": _safe_int(terminated.get("exitCode")),
            "signal": _safe_int(terminated.get("signal")),
            "startedAt": _safe_str(terminated.get("startedAt"), extra_secrets=extra_secrets),
            "finishedAt": _safe_str(terminated.get("finishedAt"), extra_secrets=extra_secrets),
        }
    return out


def _safe_conditions(conditions: Any, *, extra_secrets: Sequence[str] = ()) -> list[dict[str, Any]]:
    if not isinstance(conditions, list):
        return []
    out: list[dict[str, Any]] = []
    for cond in conditions:
        if not isinstance(cond, dict):
            continue
        out.append(
            {
                "type": _safe_str(cond.get("type"), extra_secrets=extra_secrets),
                "status": _safe_str(cond.get("status"), extra_secrets=extra_secrets),
                "reason": _safe_str(cond.get("reason"), extra_secrets=extra_secrets),
                "lastTransitionTime": _safe_str(cond.get("lastTransitionTime"), extra_secrets=extra_secrets),
            }
        )
    return out


def inspect_k8s_object(
    obj: dict[str, Any], *, extra_secrets: Sequence[str] = (), _depth: int = 0
) -> dict[str, Any]:
    """Extract an allowlisted, credential-free diagnostic summary of a Kubernetes object."""
    if not isinstance(obj, dict):
        raise ValueError("Kubernetes object must be a JSON object")

    kind = _safe_str(obj.get("kind"), extra_secrets=extra_secrets, limit=128)
    api_version = _safe_str(obj.get("apiVersion"), extra_secrets=extra_secrets, limit=128)

    if (kind == "List" or kind.endswith("List")) and isinstance(obj.get("items"), list):
        items = obj["items"]
        if _depth >= 8:
            return {"apiVersion": api_version, "kind": kind, "itemCount": len(items),
                    "items": [], "truncated": True, "allowlistNote": "list nesting limit reached"}
        dict_items = [item for item in items[:1000] if isinstance(item, dict)]
        return {
            "apiVersion": api_version,
            "kind": kind,
            "itemCount": len(items),
            "items": [inspect_k8s_object(item, extra_secrets=extra_secrets, _depth=_depth + 1) for item in dict_items],
            "truncated": len(items) > len(dict_items),
        }

    meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    summary: dict[str, Any] = {
        "apiVersion": api_version,
        "kind": kind,
        # Secret metadata can itself contain accidental credential values in
        # labels or annotations. Emit only the fixed metadata allowlist there.
        "metadata": _safe_metadata(meta, include_key_names=kind != "Secret", extra_secrets=extra_secrets),
    }

    if kind == "Secret":
        # STRICT ALLOWLIST: never emit .data or .stringData values.
        data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
        string_data = obj.get("stringData") if isinstance(obj.get("stringData"), dict) else {}
        keys = sorted({_safe_str(k, extra_secrets=extra_secrets) for k in {*data.keys(), *string_data.keys()}})
        # Byte counts use only validated original keys; key names are sanitized
        # separately before they enter the emitted map.
        key_sizes: dict[str, int] = {}
        for source in (data, string_data):
            for raw_key, value in source.items():
                key = _safe_str(raw_key, extra_secrets=extra_secrets)
                if key in key_sizes:
                    continue
                if isinstance(value, str):
                    if source is data:
                        try:
                            key_sizes[key] = len(base64.b64decode(value, validate=True))
                        except Exception:
                            key_sizes[key] = len(value)
                    else:
                        key_sizes[key] = len(value.encode("utf-8"))
                else:
                    key_sizes[key] = 0
        summary["type"] = _safe_str(obj.get("type") or "Opaque", extra_secrets=extra_secrets)
        summary["immutable"] = _safe_bool(obj.get("immutable"))
        summary["dataKeys"] = keys
        summary["dataByteLengths"] = key_sizes
        summary["redactionNote"] = "Secret values are intentionally omitted by allowlist policy."
        return summary

    if kind == "Pod":
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
        summary["spec"] = {
            "nodeName": _safe_str(spec.get("nodeName"), extra_secrets=extra_secrets),
            "serviceAccountName": _safe_str(spec.get("serviceAccountName"), extra_secrets=extra_secrets),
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
            "phase": _safe_str(status.get("phase"), extra_secrets=extra_secrets),
            "podIP": _safe_str(status.get("podIP"), extra_secrets=extra_secrets),
            "conditions": _safe_conditions(status.get("conditions"), extra_secrets=extra_secrets),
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
        template = spec.get("template") if isinstance(spec.get("template"), dict) else {}
        pod_spec = template.get("spec") if isinstance(template.get("spec"), dict) else {}
        summary["spec"] = {
            "replicas": _safe_int(spec.get("replicas")),
            "serviceAccountName": _safe_str(pod_spec.get("serviceAccountName"), extra_secrets=extra_secrets),
            "containers": [
                _safe_container_spec(c, extra_secrets=extra_secrets)
                for c in (pod_spec.get("containers") or [])
                if isinstance(c, dict)
            ],
        }
        summary["status"] = {
            "replicas": _safe_int(status.get("replicas"), default=0),
            "readyReplicas": _safe_int(status.get("readyReplicas"), default=0),
            "availableReplicas": _safe_int(status.get("availableReplicas"), default=0),
            "updatedReplicas": _safe_int(status.get("updatedReplicas"), default=0),
            "conditions": _safe_conditions(status.get("conditions"), extra_secrets=extra_secrets),
        }
        return summary

    if kind == "Lease":
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        summary["spec"] = {
            "holderIdentity": _safe_str(spec.get("holderIdentity"), extra_secrets=extra_secrets),
            "leaseDurationSeconds": _safe_int(spec.get("leaseDurationSeconds")),
            "acquireTime": _safe_str(spec.get("acquireTime"), extra_secrets=extra_secrets),
            "renewTime": _safe_str(spec.get("renewTime"), extra_secrets=extra_secrets),
            "leaseTransitions": _safe_int(spec.get("leaseTransitions")),
        }
        return summary

    if kind == "ConfigMap":
        data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
        summary["dataKeys"] = sorted(_safe_str(k, extra_secrets=extra_secrets) for k in data)
        summary["dataByteLengths"] = {
            _safe_str(k, extra_secrets=extra_secrets): len(v.encode("utf-8")) if isinstance(v, str) else 0
            for k, v in sorted(data.items(), key=lambda item: str(item[0]))
        }
        binary_data = obj.get("binaryData") if isinstance(obj.get("binaryData"), dict) else {}
        summary["binaryDataKeys"] = sorted(_safe_str(k, extra_secrets=extra_secrets) for k in binary_data)
        return summary

    if kind == "Event":
        involved = obj.get("involvedObject") if isinstance(obj.get("involvedObject"), dict) else {}
        summary["type"] = _safe_str(obj.get("type"), extra_secrets=extra_secrets)
        summary["reason"] = _safe_str(obj.get("reason"), extra_secrets=extra_secrets)
        summary["count"] = _safe_int(obj.get("count"), default=1)
        summary["lastTimestamp"] = _safe_str(obj.get("lastTimestamp") or obj.get("eventTime"), extra_secrets=extra_secrets)
        summary["involvedObject"] = {
            "kind": _safe_str(involved.get("kind"), extra_secrets=extra_secrets),
            "name": _safe_str(involved.get("name"), extra_secrets=extra_secrets),
            "namespace": _safe_str(involved.get("namespace"), extra_secrets=extra_secrets),
        }
        return summary

    if kind == "Node":
        status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
        node_info = status.get("nodeInfo") if isinstance(status.get("nodeInfo"), dict) else {}
        summary["status"] = {
            "conditions": _safe_conditions(status.get("conditions"), extra_secrets=extra_secrets),
            "nodeInfo": {
                "kubeletVersion": _safe_str(node_info.get("kubeletVersion"), extra_secrets=extra_secrets),
                "osImage": _safe_str(node_info.get("osImage"), extra_secrets=extra_secrets),
                "kernelVersion": _safe_str(node_info.get("kernelVersion"), extra_secrets=extra_secrets),
                "containerRuntimeVersion": _safe_str(node_info.get("containerRuntimeVersion"), extra_secrets=extra_secrets),
            },
        }
        return summary

    if kind == "Service":
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        summary["spec"] = {
            "type": _safe_str(spec.get("type"), extra_secrets=extra_secrets),
            "clusterIP": _safe_str(spec.get("clusterIP"), extra_secrets=extra_secrets),
            "ports": [
                {
                    "name": _safe_str(port.get("name"), extra_secrets=extra_secrets),
                    "protocol": _safe_str(port.get("protocol"), extra_secrets=extra_secrets),
                    "port": _safe_int(port.get("port")),
                    "targetPort": _safe_int(port.get("targetPort")) if isinstance(port.get("targetPort"), int) else _safe_str(port.get("targetPort"), extra_secrets=extra_secrets),
                    "nodePort": _safe_int(port.get("nodePort")),
                }
                for port in (spec.get("ports") if isinstance(spec.get("ports"), list) else [])
                if isinstance(port, dict)
            ],
        }
        return summary

    # Fail-closed default for unknown kinds/CRDs: metadata only.
    summary["allowlistNote"] = f"Kind '{kind}' not in extended allowlist; returning metadata only."
    return summary


# --- Protected Temporary Files & Credential Injection ---


@contextlib.contextmanager
def secure_temp_dir(prefix: str = "kordex-safe-") -> Iterator[Path]:
    """Create a mode-0700 temporary directory and remove it on exit."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", prefix) or ".." in prefix:
        raise ValueError("temporary directory prefix must be a simple name")
    path = Path(tempfile.mkdtemp(prefix=prefix))
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
        shutil.rmtree(path, ignore_errors=True)
        raise RuntimeError("temporary directory is not a mode-0700 directory")
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def secure_write_file(path: Path, content: bytes | str, mode: int = 0o600) -> Path:
    """Atomically create a restrictive-mode regular file without following symlinks."""
    if mode < 0 or mode > 0o777 or mode & 0o077:
        raise ValueError("secure files must have owner-only permissions")
    if not path.name or path.name in {".", ".."}:
        raise ValueError("secure file path must name a file")
    if isinstance(content, str):
        data = content.encode("utf-8")
    else:
        data = content
    raw_parent = Path(os.path.abspath(path.parent))
    parent = raw_parent.resolve(strict=True)
    if raw_parent != parent:
        raise ValueError("secure file parent must not contain symlinks")
    parent_fd = os.open(str(parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temp_name = f".{path.name}.{secrets.token_hex(12)}.tmp"
    fd = -1
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != mode:
                raise RuntimeError("failed to enforce secure file mode")
        # linkat is atomic and refuses to overwrite an existing target.
        os.link(temp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
        os.unlink(temp_name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(temp_name, dir_fd=parent_fd)
        raise
    finally:
        os.close(parent_fd)
    return parent / path.name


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


SENSITIVE_ARG_FLAGS = {
    "-p", "-u", "--auth", "--authorization", "--client-secret", "--client_secret",
    "--cookie", "--credential", "--password", "--passwd", "--private-key",
    "--secret", "--signing-key", "--token", "--api-key", "--api_key",
}


def _redact_argv(argv: Sequence[str], *, extra_secrets: Sequence[str] = ()) -> list[str]:
    out: list[str] = []
    redact_next = False
    for raw in argv:
        arg = str(raw)
        if redact_next:
            out.append(REDACTED)
            redact_next = False
            continue
        if arg.lower() in SENSITIVE_ARG_FLAGS:
            out.append(arg)
            redact_next = True
            continue
        if "=" in arg:
            flag, _ = arg.split("=", 1)
            if flag.lower() in SENSITIVE_ARG_FLAGS:
                out.append(f"{flag}={REDACTED}")
                continue
        out.append(sanitize_text(arg, extra_secrets=extra_secrets))
    return out


def _safe_child_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if overrides:
        env.update(overrides)
    for key in ("BASH_XTRACEFD", "SHELLOPTS", "BASHOPTS", "BASH_ENV"):
        env.pop(key, None)
    return env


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

    if env_overrides:
        for key, value in env_overrides.items():
            if SENSITIVE_KEY_NAME_RE.search(key) and value:
                scrub_values.append(value)
    env = _safe_child_env(env_overrides)

    redacted_argv = _redact_argv(argv, extra_secrets=scrub_values)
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
    except OSError as exc:
        return SafeCommandResult(
            argv_redacted=redacted_argv,
            exit_code=127,
            stdout="",
            stderr=f"command could not be started ({type(exc).__name__})",
            timed_out=False,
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


def _main_impl(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "sanitize":
        raw = Path(args.input).read_text(encoding="utf-8", errors="replace") if args.input else sys.stdin.read()
        if args.json:
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                print(json.dumps({"ok": False, "error": "input is not valid JSON"}))
                return 2
            print(json.dumps(sanitize_structure(obj), indent=2, sort_keys=True))
        else:
            sys.stdout.write(sanitize_text(raw))
        return 0

    if args.command == "k8s-inspect":
        if args.resource:
            if args.input:
                print(json.dumps({"ok": False, "error": "choose either --input or --resource"}))
                return 2
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9.,/-]{0,252}", args.resource):
                print(json.dumps({"ok": False, "error": "invalid Kubernetes resource selector"}))
                return 2
            cmd = [args.kubectl]
            if args.kubeconfig:
                cmd.extend(["--kubeconfig", args.kubeconfig])
            if args.context:
                cmd.extend(["--context", args.context])
            cmd.extend(["get", "-o", "json"])
            if args.all_namespaces:
                cmd.append("-A")
            elif args.namespace:
                cmd.extend(["-n", args.namespace])
            cmd.extend(["--", args.resource])
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=60,
                    env=_safe_child_env(), check=False,
                )
            except subprocess.TimeoutExpired:
                print(json.dumps({"ok": False, "error": "kubectl inspection timed out"}, indent=2))
                return 124
            except OSError as exc:
                print(json.dumps({"ok": False, "error": f"kubectl could not be started ({type(exc).__name__})"}, indent=2))
                return 127
            if proc.returncode != 0:
                err = sanitize_text(proc.stderr)
                print(json.dumps({"ok": False, "error": err or f"kubectl exited {proc.returncode}"}, indent=2))
                return proc.returncode
            try:
                obj = json.loads(proc.stdout)
            except json.JSONDecodeError:
                print(json.dumps({"ok": False, "error": "kubectl returned invalid JSON"}, indent=2))
                return 2
            print(json.dumps(inspect_k8s_object(obj), indent=2, sort_keys=True))
            return 0
        elif args.input:
            raw = Path(args.input).read_text(encoding="utf-8", errors="replace")
        else:
            raw = sys.stdin.read()
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            print(json.dumps({"ok": False, "error": "input is not valid JSON"}, indent=2))
            return 2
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


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _main_impl(argv)
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
        print(json.dumps({"ok": False, "error": f"diagnostic failed safely ({type(exc).__name__})"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
