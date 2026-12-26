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

try:
    from m3_qualification import MATRIX_SHA256 as PINNED_M3_MATRIX_SHA256
except ImportError:
    from scripts.m3_qualification import MATRIX_SHA256 as PINNED_M3_MATRIX_SHA256


ROOT = Path(__file__).resolve().parent.parent
STATUS_PATH = Path("docs/public/product-status.json")
REVISION_RE = re.compile(r"[0-9a-f]{40}\Z")
IMPLEMENTATION = {"IMPLEMENTED", "PARTIAL", "UNSUPPORTED"}
SURFACE = {"AVAILABLE", "PARTIAL", "BLOCKED_BY_GATE", "NOT_AVAILABLE", "NOT_APPLICABLE"}
FEATURE_GATE = {"ENABLED", "CONDITIONAL", "DISABLED", "NOT_APPLICABLE"}
QUALIFICATION = {"HISTORICAL_SCOPED_EVIDENCE", "NOT_QUALIFIED", "UNSUPPORTED"}
RELEASE_AUTHORIZATION = {"NOT_AUTHORIZED", "NOT_APPLICABLE"}
OVERALL_QUALIFICATION = {"NOT_COMPLETE", "COMPLETE"}
AUTHORITATIVE_M3_MATRIX = "tests/integration/host_upgrade_failure_matrix.json"
REQUIRED_M3_REAL_HOST_ROWS = 22
LEGACY_RC16_SOURCE_REVISION = "e608d924f3b1ad26030f41cc65dbb9a33f060f2d"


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


def _blob_at_revision(root: Path, revision: str, path: str) -> bytes | None:
    """Return a regular-file blob from the pinned tree, excluding symlinks."""
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "-r", "-z", revision, "--", f":(literal){path}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if listing.returncode != 0:
        return None
    entries = [entry for entry in listing.stdout.split(b"\0") if entry]
    if len(entries) != 1:
        return None
    metadata, separator, entry_path = entries[0].partition(b"\t")
    if not separator or entry_path != path.encode("utf-8"):
        return None
    mode, object_type, object_id = metadata.split(b" ", 2)
    if mode not in {b"100644", b"100755"} or object_type != b"blob":
        return None
    blob = subprocess.run(
        ["git", "-C", str(root), "cat-file", "blob", object_id.decode("ascii")],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return blob.stdout if blob.returncode == 0 else None


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StatusError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _validate_m3_matrix_blob(blob: bytes, claimed_digest: Any) -> None:
    actual_digest = hashlib.sha256(blob).hexdigest()
    if actual_digest != PINNED_M3_MATRIX_SHA256:
        raise StatusError("M3 matrix content differs from the qualification controller's pinned digest")
    if claimed_digest != actual_digest:
        raise StatusError("qualification matrix digest does not match its evidence")


def load_status_json(raw: str) -> Any:
    """Parse the public snapshot without accepting parser-ambiguous duplicate keys."""
    try:
        return json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise StatusError("product status is not valid JSON") from exc


def validate_status(
    data: Any,
    root: Path = ROOT,
    *,
    check_git: bool = True,
    candidate_revision: str | None = None,
) -> None:
    if not isinstance(data, dict) or data.get("schemaVersion") != 2:
        raise StatusError("product status must use schemaVersion 2")
    updated = _date(data.get("lastUpdated"), "lastUpdated")
    as_of = _date(data.get("evidenceAsOf"), "evidenceAsOf")
    if updated != as_of:
        raise StatusError("lastUpdated must match the evidence assessment date")
    revision = data.get("evidenceRevision")
    if not isinstance(revision, str) or not REVISION_RE.fullmatch(revision):
        raise StatusError("evidenceRevision must be a full lowercase Git SHA")
    if check_git:
        if not _revision_exists(root, revision):
            raise StatusError("evidenceRevision is not an available Git commit")
        if candidate_revision is None:
            current_head = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD^{commit}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                text=True,
            )
            if current_head.returncode != 0:
                raise StatusError("current source revision is unavailable")
            candidate_revision = current_head.stdout.strip()
        if not REVISION_RE.fullmatch(candidate_revision) or not _revision_exists(root, candidate_revision):
            raise StatusError("candidate source revision is unavailable")
        if not _is_ancestor(root, revision, candidate_revision):
            raise StatusError("evidenceRevision is not an ancestor of the candidate source revision")
    snapshot_approval = data.get("snapshotApproval")
    # The repository has no cryptographically verifiable owner-decision input.
    # Hand-authored references and digests are not proof of owner authorization.
    if snapshot_approval != "PENDING_OWNER_REVIEW":
        raise StatusError("snapshotApproval cannot be promoted without a trusted owner-decision verifier")
    snapshot_approval_evidence = data.get("snapshotApprovalEvidence")
    if snapshot_approval_evidence is not None:
        raise StatusError("snapshot approval evidence cannot be attached while review is pending")

    authorization = data.get("releaseAuthorization")
    if not isinstance(authorization, dict):
        raise StatusError("releaseAuthorization is required")
    auth_status = authorization.get("status")
    # Public JSON is descriptive and cannot authenticate an owner decision. Keep
    # distribution fail-closed until a separately verifiable authorization
    # contract is introduced and reviewed.
    if auth_status != "NOT_AUTHORIZED":
        raise StatusError("release authorization cannot be granted by an unverified snapshot claim")
    if authorization.get("publicDistributionAllowed") is not False:
        raise StatusError("publicDistributionAllowed must agree with release authorization")
    owner_approval = authorization.get("ownerApproval")
    if owner_approval is not None:
        raise StatusError("owner approval evidence cannot be attached to an unauthorized snapshot")

    qualification = data.get("qualification")
    if not isinstance(qualification, dict):
        raise StatusError("qualification record is required")
    matrix_rel = qualification.get("authoritativeMatrix")
    if matrix_rel != AUTHORITATIVE_M3_MATRIX:
        raise StatusError("authoritative qualification matrix path is not the canonical M3 matrix")
    if check_git:
        matrix_blob = _blob_at_revision(root, revision, AUTHORITATIVE_M3_MATRIX)
        if matrix_blob is None:
            raise StatusError("authoritative qualification matrix is not a regular file at evidenceRevision")
        _validate_m3_matrix_blob(matrix_blob, qualification.get("canonicalMatrixSha256"))
    else:
        matrix_path = root / AUTHORITATIVE_M3_MATRIX
        if matrix_path.is_symlink() or not matrix_path.is_file():
            raise StatusError("authoritative qualification matrix is unavailable or unsafe")
        try:
            matrix_blob = matrix_path.read_bytes()
        except OSError as exc:
            raise StatusError("authoritative qualification matrix is unavailable") from exc
        _validate_m3_matrix_blob(matrix_blob, qualification.get("canonicalMatrixSha256"))
    rows = qualification.get("acceptedRealHostRows")
    required_rows = qualification.get("requiredRealHostRows")
    overall_qualification = qualification.get("status")
    if overall_qualification not in OVERALL_QUALIFICATION:
        raise StatusError("overall qualification status is unknown")
    if (not isinstance(rows, int) or isinstance(rows, bool) or rows < 0
            or not isinstance(required_rows, int) or isinstance(required_rows, bool)
            or required_rows != REQUIRED_M3_REAL_HOST_ROWS or rows > required_rows):
        raise StatusError("real-host qualification row counts are invalid")
    if overall_qualification == "COMPLETE" and rows != required_rows:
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
        if item["featureGate"] == "DISABLED" and any(
            item[surface] == "AVAILABLE" for surface in ("api", "cli", "dashboard")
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
            if not check_git and (evidence_path.is_symlink() or not evidence_path.is_file()):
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
            evidence_digest = entry.get("sha256")
            if not isinstance(evidence_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", evidence_digest):
                raise StatusError(f"{capability_id} evidence needs a pinned SHA-256 digest")
            if check_git:
                pinned_blob = _blob_at_revision(root, entry_revision, path_value)
                if pinned_blob is None:
                    raise StatusError(f"{capability_id} evidence is not a regular file in its sourceRevision")
                if hashlib.sha256(pinned_blob).hexdigest() != evidence_digest:
                    raise StatusError(f"{capability_id} evidence digest does not match its sourceRevision")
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
        if not check_git and (evidence_path.is_symlink() or not evidence_path.is_file()):
            raise StatusError("public evidence reference is missing")
        if check_git and _blob_at_revision(root, revision, path_value) is None:
            raise StatusError("public evidence reference is not a regular file in evidenceRevision")


def product_status_blob_at_revision(root: Path, revision: str) -> tuple[bytes, Any]:
    """Read the exact candidate snapshot and validate the current schema when present."""
    if not REVISION_RE.fullmatch(revision) or not _revision_exists(root, revision):
        raise StatusError("candidate source revision is unavailable")
    blob = _blob_at_revision(root, revision, STATUS_PATH.as_posix())
    if blob is None:
        raise StatusError("candidate product-status snapshot is missing or not a regular Git file")
    try:
        data = load_status_json(blob.decode("utf-8"))
    except (UnicodeDecodeError, StatusError) as exc:
        raise StatusError("candidate product-status snapshot is invalid") from exc
    if (not isinstance(data, dict) or type(data.get("schemaVersion")) is not int
            or data.get("schemaVersion") not in {1, 2}):
        raise StatusError("candidate product-status schema is unsupported")
    if data["schemaVersion"] == 2:
        validate_status(data, root, candidate_revision=revision)
    elif revision != LEGACY_RC16_SOURCE_REVISION:
        raise StatusError("legacy product-status schema is allowed only for the immutable RC16 source")
    return blob, data


def main() -> int:
    try:
        data = load_status_json((ROOT / STATUS_PATH).read_text(encoding="utf-8"))
        validate_status(data)
    except (OSError, UnicodeError, json.JSONDecodeError, StatusError) as exc:
        print(f"product status validation failed: {exc}", file=sys.stderr)
        return 1
    print("public product status structure and evidence bindings are valid")
    print("validation does not approve license, distribution, qualification, or release")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
