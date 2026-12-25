#!/usr/bin/env python3
"""Validate the public capability snapshot without promoting evidence."""

from __future__ import annotations

from datetime import date
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
STATUS_PATH = Path("docs/public/product-status.json")
REVISION_RE = re.compile(r"[0-9a-f]{40}\Z")
IMPLEMENTATION = {"IMPLEMENTED", "PARTIAL", "UNSUPPORTED"}
SURFACE = {"AVAILABLE", "PARTIAL", "BLOCKED_BY_GATE", "NOT_AVAILABLE", "NOT_APPLICABLE"}
FEATURE_GATE = {"ENABLED", "CONDITIONAL", "DISABLED", "NOT_APPLICABLE"}
QUALIFICATION = {"HISTORICAL_SCOPED_EVIDENCE", "NOT_QUALIFIED", "UNSUPPORTED"}
RELEASE_AUTHORIZATION = {"NOT_AUTHORIZED", "NOT_APPLICABLE"}


class StatusError(ValueError):
    pass


def _date(value: Any, field: str) -> date:
    if not isinstance(value, str):
        raise StatusError(f"{field} must be an ISO date")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise StatusError(f"{field} must be an ISO date") from exc


def _revision_exists(root: Path, revision: str) -> bool:
    if not REVISION_RE.fullmatch(revision):
        return False
    return subprocess.run(
        ["git", "-C", str(root), "cat-file", "-e", f"{revision}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0


def _is_ancestor(root: Path, ancestor: str, descendant: str) -> bool:
    return subprocess.run(
        ["git", "-C", str(root), "merge-base", "--is-ancestor", ancestor, descendant],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0


def _path_exists_at_revision(root: Path, revision: str, path: str) -> bool:
    return subprocess.run(
        ["git", "-C", str(root), "cat-file", "-e", f"{revision}:{path}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0


def validate_status(data: Any, root: Path = ROOT, *, check_git: bool = True) -> None:
    if not isinstance(data, dict) or data.get("schemaVersion") != 2:
        raise StatusError("product status must use schemaVersion 2")
    updated = _date(data.get("lastUpdated"), "lastUpdated")
    as_of = _date(data.get("evidenceAsOf"), "evidenceAsOf")
    if updated != as_of:
        raise StatusError("lastUpdated must match the evidence assessment date")
    revision = data.get("evidenceRevision")
    if not isinstance(revision, str) or not REVISION_RE.fullmatch(revision):
        raise StatusError("evidenceRevision must be a full lowercase Git SHA")
    if check_git and not _revision_exists(root, revision):
        raise StatusError("evidenceRevision is not an available Git commit")
    if check_git:
        current_head = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
        if current_head.returncode != 0 or not _is_ancestor(root, revision, current_head.stdout.strip()):
            raise StatusError("evidenceRevision is not an ancestor of the current source revision")
    snapshot_approval = data.get("snapshotApproval")
    if snapshot_approval not in {"PENDING_OWNER_REVIEW", "APPROVED"}:
        raise StatusError("snapshotApproval has an unknown state")
    snapshot_approval_evidence = data.get("snapshotApprovalEvidence")
    if snapshot_approval == "APPROVED":
        if not isinstance(snapshot_approval_evidence, dict):
            raise StatusError("approved snapshot requires an owner approval record")
        if not all(isinstance(snapshot_approval_evidence.get(field), str)
                   and snapshot_approval_evidence[field].strip()
                   for field in ("decisionReference", "scope", "approvedAt", "decisionSha256")):
            raise StatusError("snapshot owner approval record is incomplete")
        _date(snapshot_approval_evidence["approvedAt"], "snapshotApprovalEvidence.approvedAt")
        if not re.fullmatch(r"[0-9a-f]{64}", snapshot_approval_evidence["decisionSha256"]):
            raise StatusError("snapshot approval must bind a SHA-256 decision digest")
    elif snapshot_approval_evidence is not None:
        raise StatusError("snapshot approval evidence cannot be attached while review is pending")

    authorization = data.get("releaseAuthorization")
    if not isinstance(authorization, dict):
        raise StatusError("releaseAuthorization is required")
    auth_status = authorization.get("status")
    if auth_status not in {"NOT_AUTHORIZED", "AUTHORIZED"}:
        raise StatusError("release authorization status is invalid")
    if authorization.get("publicDistributionAllowed") is not (auth_status == "AUTHORIZED"):
        raise StatusError("publicDistributionAllowed must agree with release authorization")
    owner_approval = authorization.get("ownerApproval")
    if auth_status == "AUTHORIZED":
        if not isinstance(owner_approval, dict):
            raise StatusError("authorized distribution requires an explicit owner approval record")
        if not all(isinstance(owner_approval.get(field), str) and owner_approval[field].strip()
                   for field in ("decisionReference", "scope", "approvedAt", "decisionSha256")):
            raise StatusError("owner approval record is incomplete")
        _date(owner_approval["approvedAt"], "ownerApproval.approvedAt")
        if not re.fullmatch(r"[0-9a-f]{64}", owner_approval["decisionSha256"]):
            raise StatusError("owner approval record must bind a SHA-256 decision digest")
    elif owner_approval is not None:
        raise StatusError("owner approval evidence cannot be attached to an unauthorized snapshot")

    qualification = data.get("qualification")
    if not isinstance(qualification, dict):
        raise StatusError("qualification record is required")
    matrix_rel = qualification.get("authoritativeMatrix")
    if not isinstance(matrix_rel, str):
        raise StatusError("authoritative qualification matrix is required")
    matrix_path = (root / matrix_rel).resolve()
    try:
        matrix_path.relative_to(root.resolve())
    except ValueError as exc:
        raise StatusError("qualification matrix path escapes the repository") from exc
    try:
        actual_matrix_digest = hashlib.sha256(matrix_path.read_bytes()).hexdigest()
    except OSError as exc:
        raise StatusError("authoritative qualification matrix is unavailable") from exc
    if qualification.get("canonicalMatrixSha256") != actual_matrix_digest:
        raise StatusError("qualification matrix digest does not match its evidence")
    rows = qualification.get("acceptedRealHostRows")
    required_rows = qualification.get("requiredRealHostRows")
    if (not isinstance(rows, int) or isinstance(rows, bool) or rows < 0
            or not isinstance(required_rows, int) or isinstance(required_rows, bool)
            or required_rows <= 0 or rows > required_rows):
        raise StatusError("real-host qualification row counts are invalid")
    if qualification.get("status") == "COMPLETE" and rows != required_rows:
        raise StatusError("M3 cannot be complete before all required host rows pass")

    gates = data.get("executionGates")
    if not isinstance(gates, dict):
        raise StatusError("executionGates are required")
    for name in ("hostPackageUpgrade", "providerNodePoolUpgrade"):
        gate = gates.get(name)
        if not isinstance(gate, dict) or gate.get("default") not in {"ENABLED", "DISABLED"}:
            raise StatusError(f"{name} gate is malformed")
        if not isinstance(gate.get("productionQualified"), bool):
            raise StatusError(f"{name} productionQualified must be boolean")

    capabilities = data.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities:
        raise StatusError("capabilities must be a nonempty array")
    ids: set[str] = set()
    for item in capabilities:
        if not isinstance(item, dict):
            raise StatusError("each capability must be an object")
        capability_id = item.get("id")
        if not isinstance(capability_id, str) or not capability_id or capability_id in ids:
            raise StatusError("capability IDs must be nonempty and unique")
        ids.add(capability_id)
        enums = {
            "implementation": IMPLEMENTATION,
            "api": SURFACE,
            "cli": SURFACE,
            "dashboard": SURFACE,
            "featureGate": FEATURE_GATE,
            "qualification": QUALIFICATION,
            "releaseAuthorization": RELEASE_AUTHORIZATION,
        }
        for field, allowed in enums.items():
            if item.get(field) not in allowed:
                raise StatusError(f"{capability_id}.{field} has an unknown status")
        if item["featureGate"] == "DISABLED" and (
            item["api"] == "AVAILABLE" or item["dashboard"] == "AVAILABLE"
        ):
            raise StatusError(f"{capability_id} exposes an operation behind a disabled gate")
        if item["qualification"] == "HISTORICAL_SCOPED_EVIDENCE" and not any(
            isinstance(entry, dict)
            and entry.get("sourceRevision") != revision
            and isinstance(entry.get("path"), str)
            for entry in item.get("evidence", [])
        ):
            raise StatusError(f"{capability_id} historical qualification lacks a distinct evidence revision")
        if not isinstance(item.get("limitations"), str) or not item["limitations"].strip():
            raise StatusError(f"{capability_id} must state its limitations")
        evidence = item.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise StatusError(f"{capability_id} needs evidence references")
        for entry in evidence:
            if not isinstance(entry, dict):
                raise StatusError(f"{capability_id} evidence entry must be an object")
            path_value = entry.get("path")
            if not isinstance(path_value, str) or not path_value:
                raise StatusError(f"{capability_id} evidence path is required")
            evidence_path = (root / path_value).resolve()
            try:
                evidence_path.relative_to(root.resolve())
            except ValueError as exc:
                raise StatusError(f"{capability_id} evidence path escapes the repository") from exc
            if not evidence_path.is_file():
                raise StatusError(f"{capability_id} evidence file is missing")
            entry_date = _date(entry.get("asOf"), f"{capability_id}.evidence.asOf")
            if entry_date > as_of:
                raise StatusError(f"{capability_id} evidence is newer than the snapshot")
            entry_revision = entry.get("sourceRevision")
            if not isinstance(entry_revision, str) or not REVISION_RE.fullmatch(entry_revision):
                raise StatusError(f"{capability_id} evidence sourceRevision must be a full Git SHA")
            if check_git and not _revision_exists(root, entry_revision):
                raise StatusError(f"{capability_id} evidence sourceRevision is unavailable")
            if check_git and not _is_ancestor(root, entry_revision, revision):
                raise StatusError(f"{capability_id} evidence sourceRevision is outside the snapshot history")
            if check_git and not _path_exists_at_revision(root, entry_revision, path_value):
                raise StatusError(f"{capability_id} evidence path is absent from its sourceRevision")
        if item["releaseAuthorization"] == "AUTHORIZED" and auth_status != "AUTHORIZED":
            raise StatusError(f"{capability_id} claims release authorization not granted globally")

    public_references = data.get("publicEvidenceReferences")
    if not isinstance(public_references, list) or not public_references:
        raise StatusError("publicEvidenceReferences must be a nonempty array")
    for path_value in public_references:
        if not isinstance(path_value, str):
            raise StatusError("public evidence references must be repository paths")
        evidence_path = (root / path_value).resolve()
        try:
            evidence_path.relative_to(root.resolve())
        except ValueError as exc:
            raise StatusError("public evidence path escapes the repository") from exc
        if not evidence_path.is_file():
            raise StatusError("public evidence reference is missing")
        if check_git and not _path_exists_at_revision(root, revision, path_value):
            raise StatusError("public evidence reference is absent from evidenceRevision")


def main() -> int:
    try:
        data = json.loads((ROOT / STATUS_PATH).read_text(encoding="utf-8"))
        validate_status(data)
    except (OSError, UnicodeError, json.JSONDecodeError, StatusError) as exc:
        print(f"product status validation failed: {exc}", file=sys.stderr)
        return 1
    print("public product status structure and evidence bindings are valid")
    print("validation does not approve license, distribution, qualification, or release")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
