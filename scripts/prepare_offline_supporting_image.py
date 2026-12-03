#!/usr/bin/env python3
"""Verify and stage the supporting trust-state OCI image for offline release.

The six-image M3 qualification lock is intentionally untouched. This packaging
step independently verifies the trust-state image's signed SBOM and provenance
against the pinned Sigstore root, then copies the exact immutable OCI digest.
It requires gh and skopeo only on the connected bundle-building host; offline
deployment consumes the staged OCI archive and evidence without network access.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import assemble_m3_release_evidence as release_evidence  # noqa: E402
import m3_supply_chain_verify as supply  # noqa: E402


class SupportingImageError(ValueError):
    pass


IMAGE_RE = re.compile(r"^ghcr\.io/kevin-phan-25/kordex-trust-state@sha256:([a-f0-9]{64})$")
EVIDENCE_FILES = {
    "component.json", "SHA256SUMS", "image-reference.txt", "trust-state.cdx.json",
    "trust-state.sbom.bundle.jsonl", "trust-state.provenance.bundle.jsonl",
}


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise SupportingImageError(f"duplicate JSON field in supporting image manifest: {key}")
        value[key] = item
    return value


def _read_regular(path: Path, limit: int = 128 * 1024 * 1024) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise SupportingImageError(f"required supporting image input is missing or unsafe: {path.name}") from exc
    if (not stat.S_ISREG(before.st_mode) or not data or len(data) > limit or len(data) != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
        raise SupportingImageError(f"supporting image input is not a stable bounded file: {path.name}")
    return data


def _hash_large_regular(path: Path, limit: int = 16 * 1024 * 1024 * 1024) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > limit:
                raise SupportingImageError("offline OCI archive is not a bounded regular file")
            digest = hashlib.sha256()
            size = 0
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise SupportingImageError("offline OCI archive exceeds the size limit")
                digest.update(chunk)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise SupportingImageError("offline OCI archive is missing or unsafe") from exc
    if (size != before.st_size or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
        raise SupportingImageError("offline OCI archive changed while it was hashed")
    return digest.hexdigest()


def _snapshot_evidence(source: Path, destination: Path) -> dict[str, bytes]:
    if source.is_symlink() or not source.is_dir():
        raise SupportingImageError("supporting image evidence directory must be a real directory")
    entries = list(source.iterdir())
    if {entry.name for entry in entries} != EVIDENCE_FILES or any(entry.is_symlink() or not entry.is_file() for entry in entries):
        raise SupportingImageError("supporting trust-state evidence must contain exactly the six regular release evidence files")
    destination.mkdir(mode=0o700)
    captured = {}
    for name in sorted(EVIDENCE_FILES):
        data = _read_regular(source / name)
        target = destination / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        captured[name] = data
    return captured


def _verify_component_evidence(evidence_dir: Path, trusted_root: Path, trusted_root_sha256: str,
                               max_age_days: int, run) -> dict:
    try:
        manifest = json.loads(_read_regular(evidence_dir / "component.json", 1024 * 1024).decode("utf-8"),
                             object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SupportingImageError("supporting component manifest is malformed JSON") from exc
    if not isinstance(manifest, dict):
        raise SupportingImageError("supporting component manifest must be a JSON object")
    tag = manifest.get("releaseTag")
    commit = manifest.get("sourceCommit")
    run_id = manifest.get("runId")
    run_attempt = manifest.get("runAttempt")
    if (not isinstance(tag, str) or not isinstance(commit, str) or not isinstance(run_id, str)
            or not isinstance(run_attempt, str)):
        raise SupportingImageError("supporting component manifest lacks immutable release and run identities")
    try:
        parsed = release_evidence._parse_component_evidence(
            "trust-state", evidence_dir, tag=tag, commit=commit, run_id=run_id, run_attempt=run_attempt)
    except release_evidence.ReleaseEvidenceError as exc:
        raise SupportingImageError(f"supporting trust-state release evidence is invalid: {exc}") from exc
    image_reference = parsed["imageReference"]
    match = IMAGE_RE.fullmatch(image_reference)
    if match is None:
        raise SupportingImageError("trust-state release image must use the approved immutable GHCR digest reference")
    image_name = image_reference.split("@", 1)[0]
    item = {
        "sbom": str(evidence_dir / "trust-state.cdx.json"),
        "sbomBundle": str(evidence_dir / "trust-state.sbom.bundle.jsonl"),
        "provenanceBundle": str(evidence_dir / "trust-state.provenance.bundle.jsonl"),
        "sourceRef": manifest["sourceRef"],
        "sourceCommit": manifest["sourceCommit"],
        "buildMaterials": manifest["buildMaterials"],
    }
    try:
        result = supply.verify_image_attestations(
            {"imageAttestations": {"trust-state": item}, "sigstoreTrustedRoot": str(trusted_root),
             "sigstoreTrustedRootSHA256": trusted_root_sha256, "maxAgeDays": max_age_days},
            {"trust-state": image_reference}, now=dt.datetime.now(dt.timezone.utc), run=run)
    except (supply.SupplyChainError, OSError, ValueError, KeyError, TypeError) as exc:
        raise SupportingImageError(f"trust-state SBOM/provenance cryptographic verification failed: {exc}") from exc
    # The release signs the image manifest separately from its SBOM and SLSA
    # attestations, so verify that signature against the same pinned root.
    identity = (f"https://github.com/{manifest['repository']}/.github/workflows/ci.yaml"
                f"@refs/tags/{tag}")
    try:
        signature = run([
            "cosign", "verify", "--trusted-root", str(trusted_root),
            "--certificate-identity", identity,
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
            image_reference,
        ], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
        verified_signatures = json.loads(signature.stdout)
    except (OSError, subprocess.SubprocessError, UnicodeError, json.JSONDecodeError, TypeError) as exc:
        raise SupportingImageError("cosign could not verify the exact image signature against the pinned root") from exc
    if not isinstance(verified_signatures, list) or not verified_signatures:
        raise SupportingImageError("cosign returned no verified signatures for the trust-state image")
    bound_signatures = []
    for row in verified_signatures:
        critical = row.get("critical") if isinstance(row, dict) else None
        image = critical.get("image") if isinstance(critical, dict) else None
        identity_claim = critical.get("identity") if isinstance(critical, dict) else None
        if (not isinstance(image, dict) or image.get("docker-manifest-digest") != "sha256:" + match.group(1)
                or not isinstance(identity_claim, dict)
                or identity_claim.get("docker-reference") != image_name):
            continue
        bound_signatures.append(row)
    if not bound_signatures:
        raise SupportingImageError("cosign verified output did not bind the approved image name and exact manifest digest")
    signature_output = json.dumps(bound_signatures, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return {"component": manifest, "imageReference": image_reference,
            "imageDigest": match.group(1), "verification": result,
            "imageSignature": {"status": "VERIFIED", "identity": identity,
                               "oidcIssuer": "https://token.actions.githubusercontent.com",
                               "verifiedPayloadSha256": hashlib.sha256(signature_output).hexdigest()}}


def prepare(evidence_dir: Path, trusted_root: Path, trusted_root_sha256: str,
            output_dir: Path, max_age_days: int = 90, *, run=subprocess.run) -> dict:
    if not re.fullmatch(r"[a-f0-9]{64}", trusted_root_sha256) or not 1 <= max_age_days <= 365:
        raise SupportingImageError("trusted-root SHA-256 or attestation freshness policy is invalid")
    if output_dir.exists() or output_dir.is_symlink():
        raise SupportingImageError("supporting image output directory already exists")
    parent = output_dir.parent
    if parent.is_symlink() or not parent.is_dir():
        raise SupportingImageError("supporting image output parent must be an existing real directory")
    with tempfile.TemporaryDirectory(prefix=".trust-state-support.", dir=parent) as tmp:
        stage = Path(tmp) / "image"
        stage.mkdir(mode=0o700)
        evidence_stage = stage / "evidence"
        _snapshot_evidence(evidence_dir, evidence_stage)
        root_bytes = _read_regular(trusted_root, 32 * 1024 * 1024)
        if hashlib.sha256(root_bytes).hexdigest() != trusted_root_sha256:
            raise SupportingImageError("independently supplied Sigstore trusted root digest does not match")
        root_stage = stage / "sigstore-trusted-root.jsonl"
        root_fd = os.open(root_stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(root_fd, "wb") as root_copy:
            root_copy.write(root_bytes)
            root_copy.flush()
            os.fsync(root_copy.fileno())
        verified = _verify_component_evidence(evidence_stage, root_stage, trusted_root_sha256, max_age_days, run)
        archive = stage / "trust-state.oci.tar"
        image_ref = verified["imageReference"]
        try:
            run(["skopeo", "copy", "--all", "--preserve-digests", f"docker://{image_ref}",
                 f"oci-archive:{archive}:trust-state"], check=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=900)
            inspected = run(["skopeo", "inspect", "--raw", f"oci-archive:{archive}:trust-state"],
                            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SupportingImageError("skopeo could not export and inspect the verified immutable trust-state image") from exc
        if hashlib.sha256(inspected.stdout).hexdigest() != verified["imageDigest"]:
            raise SupportingImageError("offline OCI archive manifest digest differs from the verified release image digest")
        archive_sha256 = _hash_large_regular(archive)
        report = {
            "schemaVersion": 1,
            "kind": "kordex-offline-supporting-image-verification",
            "status": "PASS",
            "component": "trust-state",
            "imageReference": image_ref,
            "imageDigest": verified["imageDigest"],
            "ociArchive": "trust-state.oci.tar",
            "ociArchiveSha256": archive_sha256,
            "sourceRepository": verified["component"]["repository"],
            "sourceRef": verified["component"]["sourceRef"],
            "sourceCommit": verified["component"]["sourceCommit"],
            "builderId": verified["component"]["builderId"],
            "workflow": verified["component"]["workflow"],
            "sigstoreTrustedRootSha256": trusted_root_sha256,
            "attestations": verified["verification"]["images"]["trust-state"],
            "imageSignature": verified["imageSignature"],
            "verifiedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        raw = json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        (stage / "verification.json").write_bytes(raw)
        os.chmod(stage / "verification.json", 0o600)
        os.chmod(archive, 0o600)
        os.chmod(stage / "sigstore-trusted-root.jsonl", 0o600)
        os.rename(stage, output_dir)
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--trusted-root", type=Path, required=True)
    parser.add_argument("--trusted-root-sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-age-days", type=int, default=90)
    args = parser.parse_args()
    try:
        result = prepare(args.evidence_dir, args.trusted_root, args.trusted_root_sha256,
                         args.output_dir, args.max_age_days)
    except (OSError, UnicodeError, json.JSONDecodeError, SupportingImageError, ValueError) as exc:
        print(f"offline supporting image preparation failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
