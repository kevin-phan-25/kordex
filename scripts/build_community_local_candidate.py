#!/usr/bin/env python3
"""Build a private, signed Community candidate on the local workstation only."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
from importlib.metadata import version as package_version
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import community_rc_release as release


REPOSITORY = Path(__file__).resolve().parents[1]
PRIVATE_ROOT = Path.home() / ".local/state/kordex/private-candidates"
PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
SBOM_TYPE = "https://cyclonedx.org/bom"
LOCAL_BUILDER_TYPE = "https://kordex.dev/buildtypes/local-buildah/v1"
FILES = {
    "control-plane": "control-plane/Dockerfile",
    "dashboard": "dashboard/Dockerfile",
    "agent": "agent/Dockerfile",
    "agent-relay": "integrations/Containerfile.agent-relay",
    "operator": "operator/Dockerfile",
}


class CandidateError(RuntimeError):
    pass


def run(args: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        capture: bool = True) -> str:
    result = subprocess.run(args, cwd=cwd, env=env, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None, check=False)
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()[-4000:] if capture else ""
        raise CandidateError(f"command failed ({Path(args[0]).name}): {detail}")
    return result.stdout.strip() if capture else ""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def extract_oci_layout(archive_path: Path, destination: Path) -> Path:
    if destination.exists() or destination.is_symlink():
        raise CandidateError("OCI layout extraction path already exists")
    destination.mkdir(mode=0o700, parents=True)
    try:
        with tarfile.open(archive_path) as archive:
            archive.extractall(destination, filter="data")
    except (OSError, tarfile.TarError) as exc:
        raise CandidateError(f"cannot extract local OCI archive: {exc}") from exc
    if not ((destination / "index.json").is_file()
            and (destination / "oci-layout").is_file()
            and (destination / "blobs/sha256").is_dir()):
        raise CandidateError("Buildah output is not a complete OCI image layout")
    return destination


def check_private_output(path: Path) -> Path:
    resolved = Path(os.path.abspath(path.expanduser()))
    private_root = Path(os.path.abspath(PRIVATE_ROOT))
    physical_root = private_root.resolve(strict=False)
    physical_output = resolved.resolve(strict=False)
    if not resolved.is_relative_to(private_root) or not physical_output.is_relative_to(physical_root):
        raise CandidateError("candidate output must remain under the owner-only private-candidates directory")
    cursor = resolved
    while cursor != private_root.parent and cursor != cursor.parent:
        if cursor.is_symlink():
            raise CandidateError("candidate output path must not traverse symlinks")
        cursor = cursor.parent
    if physical_output.exists():
        raise CandidateError("candidate output already exists; refusing to overwrite evidence")
    PRIVATE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    PRIVATE_ROOT.chmod(0o700)
    physical_output.mkdir(mode=0o700, parents=True)
    return physical_output


def version_checks(bin_dir: Path) -> dict[str, str]:
    required = {
        "buildah": ("buildah", ["version"], r"Version:\s*(\S+)", "1.45.2"),
        "cosign": ("cosign", ["version"], r"GitVersion:\s*(\S+)", "v3.1.4"),
        "go": ("go", ["version"], r"(go[0-9.]+)", "go1.26.12"),
        "helm": ("helm", ["version", "--short"], r"(v[0-9.]+)", "v3.19.0"),
        "kubectl": ("kubectl", ["version", "--client", "--output=yaml"], r"gitVersion:\s*(\S+)", "v1.36.4"),
        "trivy": ("trivy", ["--version"], r"Version:\s*v?(\S+)", "0.69.3"),
    }
    observed = {}
    for name, (command, args, pattern, expected) in required.items():
        executable = bin_dir / command if (bin_dir / command).is_file() else shutil.which(command)
        if not executable:
            raise CandidateError(f"pinned local candidate tool is missing: {command}")
        output = run([str(executable), *args])
        match = re.search(pattern, output)
        if not match or match.group(1) != expected:
            raise CandidateError(f"{command} version does not match the pinned local candidate tool lock")
        observed[name] = match.group(1)
    import yaml
    jsonschema_version = package_version("jsonschema")
    packaging_version = package_version("packaging")
    if (sys.version_info[:2] != (3, 12) or yaml.__version__ != "6.0.2"
            or jsonschema_version != "4.23.0" or packaging_version != "24.2"):
        raise CandidateError(
            "Python 3.12 and the pinned PyYAML, jsonschema, and packaging versions are required by release tooling"
        )
    observed["python"] = platform.python_version()
    observed["pyyaml"] = yaml.__version__
    observed["jsonschema"] = jsonschema_version
    observed["packaging"] = packaging_version
    return observed


def configure_tool_path(bin_dir: Path) -> None:
    pinned_tool_path = str(bin_dir.resolve())
    current_path = [part for part in os.environ.get("PATH", "").split(os.pathsep)
                    if part and os.path.abspath(part) != pinned_tool_path]
    os.environ["PATH"] = os.pathsep.join([pinned_tool_path, *current_path])


def add_tool_lock(bundle: Path) -> Path:
    tools_dir = bundle / "tools"
    if tools_dir.is_symlink():
        raise CandidateError("installer tools directory must not be a symlink")
    tools_dir.mkdir(mode=0o700, exist_ok=True)
    tool_lock = tools_dir / "community-local-build-tools.json"
    if tool_lock.exists() or tool_lock.is_symlink():
        raise CandidateError("installer already contains a local candidate tool lock")
    shutil.copyfile(REPOSITORY / "scripts/community-local-build-tools.json", tool_lock)
    return tool_lock


def git_commit(root: Path, ref: str) -> str:
    return run(["git", "-C", str(root), "rev-parse", f"{ref}^{{commit}}"])


def assert_tooling_checkout() -> str:
    if run(["git", "-C", str(REPOSITORY), "diff", "--quiet", "HEAD", "--"], capture=True) != "":
        raise CandidateError("release-tooling worktree must have no tracked modifications")
    return git_commit(REPOSITORY, "HEAD")


def make_provenance(component: str, source_commit: str, archive: Path, digest: str,
                    base_images: list[str], environment: dict, started: str, finished: str) -> dict:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": release.IMAGE_PREFIX + component,
             "digest": {"sha256": digest.removeprefix("sha256:")}},
            {"name": "oci-archive", "digest": {"sha256": sha256(archive)}},
        ],
        "predicateType": PROVENANCE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": LOCAL_BUILDER_TYPE,
                "externalParameters": {"platform": "linux/amd64", "component": component},
                "internalParameters": {
                    "outputMode": "oci-archive", "registryPush": False,
                    "builderEnvironmentSha256": environment["environmentSha256"],
                    "toolLockSha256": environment["toolLockSha256"],
                    "toolVersions": environment["toolVersions"],
                },
                "resolvedDependencies": [
                    {"uri": "git+https://github.com/kevin-phan-25/kordex",
                     "digest": {"gitCommit": source_commit}},
                    *[{"uri": f"oci://{item.split('@', 1)[0]}",
                       "digest": {"sha256": item.split("@sha256:", 1)[1]}}
                      for item in base_images],
                ],
            },
            "runDetails": {
                "builder": {"id": environment["builderIdentity"]},
                "metadata": {"invocationId": str(uuid.uuid4()),
                              "startedOn": started, "finishedOn": finished},
                "byproducts": [{"name": "oci-archive", "digest": {"sha256": sha256(archive)}}],
            },
        },
    }


def sign_and_verify(cosign: Path, key: Path, public_key: Path, password: str,
                    archive: Path, sbom: Path, provenance: Path, statement: Path,
                    directory: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["COSIGN_PASSWORD"] = password
    proofs = {
        "cosign-bundle.json": ([str(cosign), "sign-blob", "--yes", "--key", str(key),
                                "--bundle", str(directory / "cosign-bundle.json"), str(archive)],
                               [str(cosign), "verify-blob", "--key", str(public_key),
                                "--bundle", str(directory / "cosign-bundle.json"), str(archive)]),
        "source-attestation.bundle.jsonl": ([str(cosign), "sign-blob", "--yes", "--key", str(key),
                                "--bundle", str(directory / "source-attestation.bundle.jsonl"), str(statement)],
                               [str(cosign), "verify-blob", "--key", str(public_key),
                                "--bundle", str(directory / "source-attestation.bundle.jsonl"), str(statement)]),
    }
    for args, verify in proofs.values():
        run(args, env=env)
        run(verify, env=env)
    for name, predicate, kind in (
        ("provenance.bundle.jsonl", provenance, PROVENANCE_TYPE),
        ("sbom-attestation.bundle.jsonl", sbom, SBOM_TYPE),
    ):
        bundle = directory / name
        run([str(cosign), "attest-blob", "--yes", "--key", str(key), "--type", kind,
             "--predicate", str(predicate), "--bundle", str(bundle), str(archive)], env=env)
        run([str(cosign), "verify-blob-attestation", "--key", str(public_key), "--type", kind,
             "--bundle", str(bundle), str(archive)], env=env)
    return {"publicKeySha256": sha256(public_key), "signingMethod": "cosign-key-pair"}


def build_candidate(args: argparse.Namespace) -> Path:
    tooling_commit = assert_tooling_checkout()
    release.validate_release(args.release_tag, args.source_commit)
    if git_commit(args.source_root, args.source_commit) != args.source_commit:
        raise CandidateError("requested source revision is unavailable")
    tool_versions = version_checks(args.bin_dir)
    configure_tool_path(args.bin_dir)
    if args.signing_key.is_symlink() or args.signing_public_key.is_symlink() or args.password_file.is_symlink():
        raise CandidateError("signing materials must be regular files, not symlinks")
    for path in (args.signing_key, args.signing_public_key, args.password_file):
        if not path.is_file():
            raise CandidateError(f"required separate local signing identity file is missing: {path.name}")
    if args.signing_key.stat().st_mode & 0o077 or args.password_file.stat().st_mode & 0o077:
        raise CandidateError("local signing key and password file permissions must be 0600")
    output = check_private_output(args.output)
    source_archive = output / "source.tar"
    with source_archive.open("wb") as stream:
        subprocess.run(["git", "-C", str(args.source_root), "archive", "--format=tar", args.source_commit],
                       stdout=stream, check=True)
    source_tree = output / "source"
    source_tree.mkdir(mode=0o700)
    with tarfile.open(source_archive) as archive:
        archive.extractall(source_tree, filter="data")
    source_isolation = release.validate_community_source_tree(source_tree)
    source_archive.unlink()
    run([sys.executable, str(source_tree / "scripts/verify_container_base_lock.py")])
    cosign = args.bin_dir / "cosign" if (args.bin_dir / "cosign").is_file() else Path(shutil.which("cosign") or "cosign")
    trivy = args.bin_dir / "trivy" if (args.bin_dir / "trivy").is_file() else Path(shutil.which("trivy") or "trivy")
    buildah = args.bin_dir / "buildah" if (args.bin_dir / "buildah").is_file() else Path(shutil.which("buildah") or "buildah")
    password = args.password_file.read_text(encoding="utf-8").strip()
    env = os.environ.copy()
    environment = {
        "builderIdentity": f"local://{socket.gethostname()}/kordex-community-qualification",
        "method": "Buildah local OCI archive; no registry login or remote upload",
        "architecture": platform.machine(),
        "platform": "linux/amd64",
        "os": platform.platform(),
        "toolVersions": tool_versions,
        "toolLockSha256": sha256(REPOSITORY / "scripts/community-local-build-tools.json"),
        "toolingCommit": tooling_commit,
        "communitySourceIsolation": source_isolation,
    }
    environment["environmentSha256"] = hashlib.sha256(
        json.dumps(environment, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    environment_record = output / "builder-environment.json"
    environment_record.write_text(json.dumps(environment, indent=2, sort_keys=True) + "\n")
    evidence_root = output / "candidate-evidence"
    evidence_root.mkdir(mode=0o700)
    for component, relative in FILES.items():
        folder = evidence_root / component
        folder.mkdir(mode=0o700)
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        image = f"localhost/kordex/{component}:{args.release_tag}"
        archive_path = folder / "image.oci.tar"
        dockerfile = source_tree / relative
        run([str(buildah), "bud", "--pull=always", "--platform", "linux/amd64", "--format", "oci",
             "--file", str(dockerfile), "--tag", image,
             "--label", "org.opencontainers.image.source=https://github.com/kevin-phan-25/kordex",
             "--label", f"org.opencontainers.image.revision={args.source_commit}",
             "--label", f"org.opencontainers.image.version={args.release_tag}", str(source_tree)], capture=False)
        run([str(buildah), "push", "--format", "oci", image, f"oci-archive:{archive_path}"], capture=False)
        digest = release.oci_archive_digest(archive_path)
        oci_layout = extract_oci_layout(archive_path, folder / "oci-layout")
        scan = folder / "trivy.json"
        sbom = folder / f"{component}.cdx.json"
        run([str(trivy), "image", "--input", str(oci_layout), "--format", "json", "--output", str(scan),
             "--exit-code", "1", "--severity", "HIGH,CRITICAL", "--pkg-types", "os,library"])
        run([str(trivy), "image", "--input", str(oci_layout), "--format", "cyclonedx", "--output", str(sbom),
             "--exit-code", "0"])
        release.validate_scan(scan, archive_path)
        run([sys.executable, str(source_tree / "scripts/validate_image_sbom.py"), str(sbom)])
        statement = folder / "source-statement.json"
        digest_file = folder / "digest.txt"
        release.write_source_statement(component, args.release_tag, args.source_commit,
                                       release.IMAGE_PREFIX + component, digest, archive_path,
                                       source_tree, statement, digest_file)
        source_statement = release._read_json(statement)
        bases = source_statement["baseImages"]
        finished = dt.datetime.now(dt.timezone.utc).isoformat()
        provenance = folder / "provenance.intoto.json"
        provenance.write_text(json.dumps(make_provenance(component, args.source_commit, archive_path,
            digest, bases, environment, started, finished), indent=2, sort_keys=True) + "\n")
        sign_and_verify(cosign, args.signing_key, args.signing_public_key, password,
                        archive_path, sbom, provenance, statement, folder)
        candidate_json = folder / "candidate.json"
        release.write_candidate_evidence(component, args.release_tag, args.source_commit,
            release.IMAGE_PREFIX + component, digest, sbom, scan, candidate_json)
        row = release._read_json(candidate_json)
        row.update({"builderIdentity": environment["builderIdentity"],
                    "builderMethod": environment["method"],
                    "signingKeyPublicSha256": sha256(args.signing_public_key),
                    "archiveSha256": sha256(archive_path),
                    "provenanceType": PROVENANCE_TYPE,
                    "attestationIssuer": "local-cosign-key"})
        candidate_json.write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
        release.verify_candidate(candidate_json, component, args.release_tag, args.source_commit,
                                 release.IMAGE_PREFIX + component)
    release.verify_candidate_set(evidence_root, args.release_tag, args.source_commit)
    bundle = output / "bundle"
    release.build_release_package(
        source_tree, REPOSITORY, evidence_root, bundle, args.release_tag, args.source_commit,
        candidate=True, support_image_evidence_dir=args.support_image_evidence_dir,
    )
    signing_dir = bundle / "signing"
    signing_dir.mkdir(mode=0o700)
    shutil.copyfile(args.signing_public_key, signing_dir / "community-local-candidate.pub")
    shutil.copyfile(environment_record, bundle / "builder-environment.json")
    add_tool_lock(bundle)
    manifest_path = bundle / "release-manifest.json"
    manifest = release._read_json(manifest_path)
    manifest["builder"] = environment
    manifest["signingIdentity"] = {
        "type": "local-cosign-key",
        "publicKey": "signing/community-local-candidate.pub",
        "publicKeySha256": sha256(args.signing_public_key),
        "githubOidcAttestation": False,
    }
    manifest["sourceRevision"] = args.source_commit
    manifest["toolingRevision"] = tooling_commit
    manifest["files"] = {
        path.relative_to(bundle).as_posix(): sha256(path)
        for path in sorted(bundle.rglob("*"))
        if path.is_file() and path.name not in {"release-manifest.json", "SHA256SUMS"}
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    release.refresh_community_isolation_record(bundle, manifest)
    sums = bundle / "SHA256SUMS"
    sums.write_text("\n".join(
        f"{sha256(path)}  {path.relative_to(bundle).as_posix()}"
        for path in sorted(bundle.rglob("*"))
        if path.is_file() and path.name not in {"SHA256SUMS", "release-manifest.sigstore.json",
                                                "SHA256SUMS.sigstore.json"}
    ) + "\n")
    signature_bundle = bundle / "release-manifest.sigstore.json"
    sign_env = os.environ.copy()
    sign_env["COSIGN_PASSWORD"] = password
    run([str(cosign), "sign-blob", "--yes", "--key", str(args.signing_key),
         "--bundle", str(signature_bundle), str(manifest_path)], env=sign_env)
    run([str(cosign), "verify-blob", "--key", str(args.signing_public_key),
         "--bundle", str(signature_bundle), str(manifest_path)], env=sign_env)
    checksum_signature = bundle / "SHA256SUMS.sigstore.json"
    run([str(cosign), "sign-blob", "--yes", "--key", str(args.signing_key),
         "--bundle", str(checksum_signature), str(sums)], env=sign_env)
    run([str(cosign), "verify-blob", "--key", str(args.signing_public_key),
         "--bundle", str(checksum_signature), str(sums)], env=sign_env)
    run(["sha256sum", "-c", "SHA256SUMS"], cwd=bundle)
    release.validate_community_package(bundle, candidate=True, require_signatures=True)
    shutil.rmtree(source_tree)
    shutil.rmtree(evidence_root)
    environment_record.unlink()
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-tag", default=release.RELEASE_TAG)
    parser.add_argument("--source-commit", default=release.SOURCE_COMMIT)
    parser.add_argument("--source-root", type=Path, default=REPOSITORY)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, default=Path.home() / ".local/state/kordex/private-candidates/tools/bin")
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--signing-public-key", type=Path, required=True)
    parser.add_argument("--password-file", type=Path, required=True)
    parser.add_argument("--support-image-evidence-dir", type=Path, required=True,
                        help="private scan/SBOM evidence for the exact locked Quickstart support images")
    args = parser.parse_args()
    try:
        output = build_candidate(args)
    except (CandidateError, release.ReleaseError, OSError, subprocess.SubprocessError) as exc:
        print(f"local Community candidate rejected: {exc}", file=sys.stderr)
        return 1
    print(f"private local Community candidate verified: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
