#!/usr/bin/env python3
"""Shared strict validation for the restricted Debian host-executor profile.

The validator reports structural errors only. It never emits the profile,
cluster identifiers, package pins, or public-key material.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any


class ProfileError(ValueError):
    pass


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProfileError("duplicate-key")
        result[key] = value
    return result


def validate_profile_bytes(raw: bytes) -> tuple[int, int]:
    if not raw or len(raw) > 16_384:
        raise ProfileError("profile-size")
    try:
        config = json.loads(raw, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
        raise ProfileError("profile-json") from exc
    expected = {
        "schemaVersion", "organizationId", "clusterId", "clusterUid", "nodeName",
        "nodeUid", "machineId", "minimumFencingGeneration", "allowedDebianArtifacts",
        "trustedKeys",
    }
    if not isinstance(config, dict) or set(config) != expected:
        raise ProfileError("profile-schema")
    uuid = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
    if isinstance(config["schemaVersion"], bool) or config["schemaVersion"] != 1 or any(
        not isinstance(config[key], str) or not uuid.fullmatch(config[key])
        for key in ("organizationId", "clusterId")
    ):
        raise ProfileError("profile-identity")
    if not isinstance(config["clusterUid"], str) or not 1 <= len(config["clusterUid"]) <= 128:
        raise ProfileError("profile-cluster-uid")
    if not isinstance(config["nodeName"], str) or len(config["nodeName"]) > 253 or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?", config["nodeName"]):
        raise ProfileError("profile-node-name")
    if not isinstance(config["nodeUid"], str) or not 1 <= len(config["nodeUid"]) <= 128:
        raise ProfileError("profile-node-uid")
    if not isinstance(config["machineId"], str) or not re.fullmatch(r"[a-f0-9]{32}", config["machineId"]):
        raise ProfileError("profile-machine-id")
    generation = config["minimumFencingGeneration"]
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 0:
        raise ProfileError("profile-fencing-generation")
    package_name = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9][a-z0-9-]{0,31})?")
    package_version = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~_-]{0,127}")
    digest_pattern = re.compile(r"[a-f0-9]{64}")
    pins = config["allowedDebianArtifacts"]
    if not isinstance(pins, list) or not 1 <= len(pins) <= 128:
        raise ProfileError("profile-artifact-pins")
    seen: set[str] = set()
    for pin in pins:
        if not isinstance(pin, dict) or set(pin) != {"name", "version", "artifactSHA256"}:
            raise ProfileError("profile-artifact-pin")
        if not all(isinstance(pin[k], str) for k in ("name", "version", "artifactSHA256")):
            raise ProfileError("profile-artifact-pin")
        if not package_name.fullmatch(pin["name"]) or not package_version.fullmatch(pin["version"]) or not digest_pattern.fullmatch(pin["artifactSHA256"]):
            raise ProfileError("profile-artifact-pin")
        if ":" in pin["name"] and pin["name"].split(":", 1)[1] != "amd64":
            raise ProfileError("profile-artifact-architecture")
        base_name = pin["name"].split(":", 1)[0]
        if base_name in seen:
            raise ProfileError("profile-duplicate-package")
        seen.add(base_name)
    keys = config["trustedKeys"]
    if not isinstance(keys, dict) or not 1 <= len(keys) <= 32:
        raise ProfileError("profile-trusted-keys")
    for key_id, encoded in keys.items():
        if not isinstance(key_id, str) or not digest_pattern.fullmatch(key_id) or not isinstance(encoded, str):
            raise ProfileError("profile-trusted-key")
        try:
            public_key = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise ProfileError("profile-trusted-key") from exc
        if len(public_key) != 32 or hashlib.sha256(public_key).hexdigest() != key_id:
            raise ProfileError("profile-trusted-key-fingerprint")
    return len(pins), len(keys)


def _read_profile_file(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProfileError("profile-not-regular")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(16_385)
    except OSError as exc:
        raise ProfileError("profile-unreadable") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    return raw


def validate_profile_file(path: Path) -> tuple[int, int]:
    return validate_profile_bytes(_read_profile_file(path))


def profile_artifact_pins(path: Path) -> list[tuple[str, str, str]]:
    raw = _read_profile_file(path)
    validate_profile_bytes(raw)
    config = json.loads(raw, object_pairs_hook=_unique_object)
    return [(item["name"], item["version"], item["artifactSHA256"]) for item in config["allowedDebianArtifacts"]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--check", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        pins, keys = validate_profile_file(args.check)
    except ProfileError:
        print("host executor configuration is invalid", file=sys.stderr)
        return 1
    print(f"host executor configuration valid ({pins} package pins, {keys} trusted public keys)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
