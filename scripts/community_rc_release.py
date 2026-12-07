#!/usr/bin/env python3
"""Validate and assemble the fixed Community v0.7.0-rc.2 release artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

RELEASE_TAG = "v0.7.0-rc.2"
SOURCE_COMMIT = "819fd573a8438f6cd90322961f16781f2b12e2e7"
SOURCE_REF = f"refs/tags/{RELEASE_TAG}"
COMPONENTS = ("control-plane", "dashboard", "agent", "agent-relay", "operator")
ARCHITECTURE = "linux/amd64"
IMAGE_PREFIX = "ghcr.io/kevin-phan-25/kordex-"
DIGEST_RE = re.compile(r"sha256:[a-f0-9]{64}\Z")


class ReleaseError(ValueError):
    """Release input or artifact is invalid."""


def validate_release(tag: str, source_commit: str) -> None:
    if tag != RELEASE_TAG or not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.(0|[1-9][0-9]*)", tag):
        raise ReleaseError("only the approved SemVer release-candidate tag v0.7.0-rc.2 is accepted")
    if source_commit != SOURCE_COMMIT:
        raise ReleaseError("release source commit does not match the pinned Community RC2 revision")


def _read_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ReleaseError(f"release evidence is missing, unsafe, or oversized: {path.name}")
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"invalid release evidence JSON: {path.name}") from exc
    if not isinstance(result, dict):
        raise ReleaseError(f"release evidence must be a JSON object: {path.name}")
    return result


def collect_evidence(evidence_dir: Path, tag: str, source_commit: str) -> dict[str, dict]:
    validate_release(tag, source_commit)
    files = sorted(evidence_dir.rglob("component.json"))
    if len(files) != len(COMPONENTS):
        raise ReleaseError("release evidence must contain exactly five Community components")
    result: dict[str, dict] = {}
    for evidence_path in files:
        row = _read_json(evidence_path)
        name = row.get("component")
        if name not in COMPONENTS or name in result:
            raise ReleaseError("release evidence contains an unsupported or duplicate component")
        expected_image = IMAGE_PREFIX + name
        digest = row.get("digest")
        if (row.get("releaseTag") != tag or row.get("sourceCommit") != source_commit
                or row.get("sourceRef") != SOURCE_REF or row.get("platform") != ARCHITECTURE
                or row.get("image") != expected_image or not isinstance(digest, str)
                or not DIGEST_RE.fullmatch(digest)
                or row.get("imageReference") != f"{expected_image}@{digest}"):
            raise ReleaseError(f"{name} evidence does not bind the expected source, tag, platform, or image digest")
        for proof in ("signatureVerified", "provenanceVerified", "sbomAttestationVerified", "visibilityVerified"):
            if row.get(proof) is not True:
                raise ReleaseError(f"{name} is missing required verified release evidence: {proof}")
        sbom_name = row.get("sbomFile")
        sbom_digest = row.get("sbomSha256")
        if sbom_name != f"{name}.cdx.json" or not isinstance(sbom_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", sbom_digest):
            raise ReleaseError(f"{name} SBOM evidence is malformed")
        sbom_path = evidence_path.parent / sbom_name
        if sbom_path.is_symlink() or not sbom_path.is_file() or hashlib.sha256(sbom_path.read_bytes()).hexdigest() != sbom_digest:
            raise ReleaseError(f"{name} SBOM checksum does not match its attested evidence")
        result[name] = {**row, "_sbomPath": sbom_path}
    if set(result) != set(COMPONENTS):
        raise ReleaseError("release evidence component set is incomplete")
    return result


def verify_cosign_output(path: Path, image: str, digest: str, expected_identity: str) -> None:
    """Check cosign's already-cryptographically-verified JSON result."""
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseError("Cosign verification output is missing or invalid") from exc
    if isinstance(rows, dict):
        rows = rows.get("signatures")
    if not isinstance(rows, list) or not rows:
        raise ReleaseError("Cosign returned no verified signatures")
    for row in rows:
        critical = row.get("critical", {}) if isinstance(row, dict) else {}
        image_data = critical.get("image", {})
        identity_data = critical.get("identity", {})
        optional = row.get("optional", {})
        if (image_data.get("docker-manifest-digest") == digest
                and identity_data.get("docker-reference") == image
                and optional.get("Subject") == expected_identity
                and optional.get("Issuer") == "https://token.actions.githubusercontent.com"):
            return
    raise ReleaseError("Cosign verification result does not bind the expected digest and GitHub workflow identity")


def verify_tag_absent(inspect_succeeded: bool, diagnostic: str) -> None:
    """Fail closed unless registry inspection proves the release tag is absent."""
    if inspect_succeeded:
        raise ReleaseError("release image tag already exists; refusing to overwrite it")
    absent_markers = ("manifest_unknown", "manifest unknown", "name_unknown", "name unknown", "404 not found")
    if not any(marker in diagnostic.lower() for marker in absent_markers):
        raise ReleaseError("registry inspection did not prove the release tag absent")


def write_evidence(component: str, tag: str, source_commit: str, image: str, digest: str,
                   sbom_path: Path, output_path: Path) -> None:
    validate_release(tag, source_commit)
    if component not in COMPONENTS or image != IMAGE_PREFIX + component or not DIGEST_RE.fullmatch(digest):
        raise ReleaseError("component evidence has an unexpected image or digest")
    if output_path.exists():
        raise ReleaseError("refusing to overwrite component evidence")
    if sbom_path.is_symlink() or not sbom_path.is_file():
        raise ReleaseError("verified SBOM file is unavailable")
    row = {
        "component": component,
        "releaseTag": tag,
        "sourceCommit": source_commit,
        "sourceRef": SOURCE_REF,
        "platform": ARCHITECTURE,
        "image": image,
        "digest": digest,
        "imageReference": f"{image}@{digest}",
        "signatureVerified": True,
        "provenanceVerified": True,
        "sbomAttestationVerified": True,
        "visibilityVerified": True,
        "sbomFile": f"{component}.cdx.json",
        "sbomSha256": _hash(sbom_path),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(row, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _dump_yaml(path: Path, document: dict) -> None:
    import yaml

    path.write_text(yaml.safe_dump(document, sort_keys=False, default_flow_style=False), encoding="utf-8")


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build_release_package(source_root: Path, docs_root: Path, evidence_dir: Path, output_dir: Path,
                          tag: str, source_commit: str) -> dict:
    evidence = collect_evidence(evidence_dir, tag, source_commit)
    if output_dir.exists():
        raise ReleaseError("output directory already exists; refusing to overwrite release artifacts")
    output_dir.mkdir(parents=True)
    charts_dir = output_dir / "charts"
    charts_dir.mkdir()
    sboms_dir = output_dir / "sboms"
    sboms_dir.mkdir()
    helm_source = output_dir / ".helm-source"
    helm_source.mkdir()

    images = []
    for name in COMPONENTS:
        row = evidence[name]
        chart_name = f"kordex-{name}"
        source_chart = source_root / "deployments" / "helm" / chart_name
        target_chart = helm_source / chart_name
        if not source_chart.is_dir() or source_chart.is_symlink():
            raise ReleaseError(f"Community Helm chart is missing: {chart_name}")
        shutil.copytree(source_chart, target_chart, symlinks=False)
        chart = _read_yaml(target_chart / "Chart.yaml")
        chart["version"] = tag.removeprefix("v")
        _dump_yaml(target_chart / "Chart.yaml", chart)
        values_path = target_chart / "values.yaml"
        values = _read_yaml(values_path)
        image_values = values.setdefault("image", {})
        image_values.update({"repository": row["image"], "digest": row["digest"]})
        if "requireDigest" in image_values:
            image_values["requireDigest"] = True
        _dump_yaml(values_path, values)
        package = subprocess.run(["helm", "package", str(target_chart), "--destination", str(charts_dir)],
                                 check=False, capture_output=True, text=True)
        if package.returncode:
            raise ReleaseError(f"Helm packaging failed for {chart_name}: {package.stderr.strip()}")
        sbom_target = sboms_dir / f"{name}.cdx.json"
        shutil.copyfile(row["_sbomPath"], sbom_target)
        images.append({
            "component": name,
            "image": row["image"],
            "digest": row["digest"],
            "reference": row["imageReference"],
            "platform": ARCHITECTURE,
            "signatureVerified": True,
            "provenanceVerified": True,
            "sbomAttestationVerified": True,
            "sbom": f"sboms/{sbom_target.name}",
            "sbomSha256": row["sbomSha256"],
            "helmChart": f"charts/{chart_name}-{tag.removeprefix('v')}.tgz",
        })

    _build_kustomize(source_root, output_dir, evidence, tag)
    docs_dir = output_dir / "docs"
    docs_dir.mkdir()
    hub_guide = docs_root / "docs" / "kustomize-hub.md"
    if hub_guide.is_symlink() or not hub_guide.is_file():
        raise ReleaseError("self-hosted hub installation guide is missing")
    shutil.copyfile(hub_guide, docs_dir / "kustomize-hub.md")
    _write_installation(output_dir / "INSTALLATION.md", tag, images)
    shutil.rmtree(helm_source)

    files = {}
    for path in sorted(p for p in output_dir.rglob("*") if p.is_file() and p.name != "release-manifest.json"):
        files[path.relative_to(output_dir).as_posix()] = _hash(path)
    manifest = {
        "schemaVersion": 1,
        "release": "Kordex Community",
        "releaseTag": tag,
        "sourceRevision": source_commit,
        "architecture": ARCHITECTURE,
        "components": images,
        "installers": {
            "helmCharts": [entry["helmChart"] for entry in images],
            "kustomize": f"installers/kustomize-community-{tag}.tar.gz",
            "hubKustomize": f"installers/kustomize-hub-{tag}.tar.gz",
            "instructions": "INSTALLATION.md",
        },
        "files": files,
    }
    (output_dir / "release-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    checksum_rows = []
    for path in sorted(p for p in output_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        checksum_rows.append(f"{_hash(path)}  {path.relative_to(output_dir).as_posix()}")
    (output_dir / "SHA256SUMS").write_text("\n".join(checksum_rows) + "\n", encoding="ascii")
    return manifest


def _read_yaml(path: Path) -> dict:
    import yaml

    if path.is_symlink() or not path.is_file():
        raise ReleaseError(f"required YAML file is missing or unsafe: {path}")
    try:
        result = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ReleaseError(f"invalid YAML: {path.name}") from exc
    if not isinstance(result, dict):
        raise ReleaseError(f"expected YAML mapping: {path.name}")
    return result


def _build_kustomize(source_root: Path, output_dir: Path, evidence: dict[str, dict], tag: str) -> None:
    source = source_root / "deployments" / "kustomize"
    destination = output_dir / "kustomize"
    destination.mkdir()
    for relative in ("base", "components/agent", "components/operator", "overlays/self-managed"):
        shutil.copytree(source / relative, destination / relative, symlinks=False)
    overlay_path = destination / "overlays/self-managed/kustomization.yaml"
    overlay = _read_yaml(overlay_path)
    replacements = {"kordex/agent": "agent", "kordex/operator": "operator"}
    seen = set()
    for entry in overlay.get("images", []):
        component = replacements.get(entry.get("name"))
        if not component:
            raise ReleaseError("Kustomize release overlay contains an unsupported image")
        row = evidence[component]
        entry.clear()
        entry.update({"name": f"kordex/{component}", "newName": row["image"], "digest": row["digest"]})
        seen.add(component)
    if seen != {"agent", "operator"}:
        raise ReleaseError("Kustomize release overlay must pin the agent and operator images")
    _dump_yaml(overlay_path, overlay)
    installer = destination / "README.md"
    installer.write_text(
        "# Community managed-cluster Kustomize installer\n\n"
        "Before rendering, add the hub-exported public `keys.json` to "
        "`overlays/self-managed/keys.json` and review the site-specific patches. "
        "The overlay pins the agent and operator to the release-manifest digests. "
        "It intentionally contains no private signing material or enrollment credentials.\n\n"
        "Render with `kubectl kustomize overlays/self-managed` from this directory. "
        "Apply only after reviewing the rendered resources and provisioning the "
        "short-lived enrollment secret using the documented onboarding workflow.\n",
        encoding="utf-8",
    )
    installer_dir = output_dir / "installers"
    installer_dir.mkdir()
    archive = installer_dir / f"kustomize-community-{tag}.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as archive_file:
        archive_file.add(destination, arcname="kustomize", recursive=True)

    # Include the self-hosted management plane, not only the spoke installer.
    hub_source = source_root / "deployments" / "kustomize" / "hub"
    hub_destination = output_dir / "hub"
    shutil.copytree(hub_source, hub_destination, symlinks=False)
    production_path = hub_destination / "overlays" / "self-hosted-production" / "kustomization.yaml"
    production = _read_yaml(production_path)
    expected_hub_images = {"control-plane", "dashboard"}
    seen_hub_images = set()
    for entry in production.get("images", []):
        component = entry.get("name", "").rsplit("/", 1)[-1]
        if component not in expected_hub_images:
            raise ReleaseError("self-hosted production overlay contains an unsupported image")
        row = evidence[component]
        entry["newName"] = row["image"]
        entry.pop("newTag", None)
        entry["digest"] = row["digest"]
        seen_hub_images.add(component)
    if seen_hub_images != expected_hub_images:
        raise ReleaseError("self-hosted production overlay must pin control-plane and dashboard")

    migration_path = hub_destination / "overlays" / "self-hosted-migration" / "kustomization.yaml"
    migration = _read_yaml(migration_path)
    migration_images = migration.get("images", [])
    if len(migration_images) != 1 or "control-plane" not in migration_images[0].get("name", ""):
        raise ReleaseError("self-hosted migration overlay must contain exactly one control-plane image")
    control_plane = evidence["control-plane"]
    migration_images[0].update({"newName": control_plane["image"], "digest": control_plane["digest"]})
    migration_images[0].pop("newTag", None)
    _dump_yaml(production_path, production)
    _dump_yaml(migration_path, migration)

    for overlay in ("self-hosted-production", "self-hosted-migration"):
        rendered = subprocess.run(["kubectl", "kustomize", str(hub_destination / "overlays" / overlay)],
                                  check=False, capture_output=True, text=True)
        if rendered.returncode:
            raise ReleaseError(f"hub Kustomize overlay failed to render: {overlay}: {rendered.stderr.strip()}")
        components = (("control-plane", "dashboard") if overlay == "self-hosted-production"
                      else ("control-plane",))
        for component in components:
            row = evidence[component]
            if f"{row['image']}@{row['digest']}" not in rendered.stdout:
                raise ReleaseError(f"hub {overlay} does not reference the verified {component} digest")

    hub_archive = installer_dir / f"kustomize-hub-{tag}.tar.gz"
    with tarfile.open(hub_archive, "w:gz", format=tarfile.PAX_FORMAT) as archive_file:
        archive_file.add(hub_destination, arcname="hub", recursive=True)


def _write_installation(path: Path, tag: str, images: list[dict]) -> None:
    lines = [
        f"# Kordex Community {tag}", "", f"Source revision: `{SOURCE_COMMIT}`", "",
        "This archive contains five Linux/amd64 images, digest-pinned Helm charts, "
        "a management-hub Kustomize installer, and a managed-cluster agent/operator "
        "installer. PostgreSQL, the OIDC provider, HTTPS gateway, certificates, and "
        "secret management are site-provided prerequisites.", "",
        "## Images", "",
    ]
    lines.extend(f"- `{item['component']}`: `{item['reference']}`" for item in images)
    lines += ["", "## Helm", "", "Each chart embeds its exact image repository and digest in `values.yaml`. "
              "Create reviewed site-specific values and secrets first. Do not override `image.repository` or `image.digest`.", "",
              "```sh"]
    for item in images:
        chart_name = f"kordex-{item['component']}"
        lines.append(
            f"helm upgrade --install {chart_name} {item['helmChart']} "
            f"--namespace kordex-system --create-namespace --values site-values/{item['component']}.yaml"
        )
    lines += ["```", "", "## Self-hosted management hub", "", "The full hub manifests and migration Job are in "
              "`hub/` and `installers/kustomize-hub-" + tag + ".tar.gz`. Provision PostgreSQL, OIDC, TLS, "
              "and referenced Kubernetes Secrets first. Follow `docs/kustomize-hub.md`; apply the migration "
              "overlay and wait for it to complete before applying `self-hosted-production`. These manifests "
              "pin API, scheduler, migration, and dashboard images to the exact release digests. No database, "
              "identity-provider, TLS private-key, or signing-key payload is included.", "",
              "```sh", "kubectl apply -f hub/overlays/self-hosted-migration/namespace.yaml",
              "kubectl apply -k hub/overlays/self-hosted-migration",
              "kubectl wait -n kordex-management --for=condition=complete job/kordex-migrate --timeout=10m",
              "kubectl apply -k hub/overlays/self-hosted-production",
              "kubectl rollout status -n kordex-management deployment/kordex-api --timeout=5m",
              "kubectl rollout status -n kordex-management deployment/kordex-scheduler --timeout=5m",
              "kubectl rollout status -n kordex-management deployment/kordex-dashboard --timeout=5m", "```", "",
              "## Managed cluster", "", "Extract the managed-cluster bundle, add the hub's public "
              "verification `keys.json`, and review the site-specific patches and short-lived enrollment secret.", "",
              "```sh",
              f"tar -xzf installers/kustomize-community-{tag}.tar.gz",
              "cp /secure/path/keys.json kustomize/overlays/self-managed/keys.json",
              "cd kustomize",
              "kubectl kustomize overlays/self-managed > rendered.yaml",
              "# Review rendered.yaml and provision enrollment credentials before applying.",
              "kubectl apply -f rendered.yaml",
              "```", "", "Verify the release files with `sha256sum -c SHA256SUMS`. Verify each image's "
              "Cosign signature and GitHub provenance against its exact digest in `release-manifest.json`; follow "
              "the published verification commands in the Kordex Community release supply-chain documentation.", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate the fixed release source and tag")
    validate.add_argument("--release-tag", required=True)
    validate.add_argument("--source-commit", required=True)
    package = sub.add_parser("package", help="assemble installers from verified image evidence")
    package.add_argument("--release-tag", required=True)
    package.add_argument("--source-commit", required=True)
    package.add_argument("--source-root", type=Path, required=True)
    package.add_argument("--docs-root", type=Path, required=True)
    package.add_argument("--evidence-dir", type=Path, required=True)
    package.add_argument("--output-dir", type=Path, required=True)
    cosign = sub.add_parser("verify-cosign-output", help="check verified Cosign identity and digest")
    cosign.add_argument("--verification-json", type=Path, required=True)
    cosign.add_argument("--image", required=True)
    cosign.add_argument("--digest", required=True)
    cosign.add_argument("--expected-identity", required=True)
    evidence = sub.add_parser("write-evidence", help="record evidence after the cryptographic checks pass")
    evidence.add_argument("--component", required=True)
    evidence.add_argument("--release-tag", required=True)
    evidence.add_argument("--source-commit", required=True)
    evidence.add_argument("--image", required=True)
    evidence.add_argument("--digest", required=True)
    evidence.add_argument("--sbom", type=Path, required=True)
    evidence.add_argument("--output", type=Path, required=True)
    tag_guard = sub.add_parser("verify-tag-absent", help="accept only a known missing OCI manifest response")
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            validate_release(args.release_tag, args.source_commit)
            print("Community RC source/tag contract: PASS")
        elif args.command == "package":
            manifest = build_release_package(args.source_root, args.docs_root, args.evidence_dir, args.output_dir,
                                             args.release_tag, args.source_commit)
            print(f"packaged {len(manifest['components'])} Community images for {manifest['architecture']}")
        elif args.command == "verify-cosign-output":
            verify_cosign_output(args.verification_json, args.image, args.digest, args.expected_identity)
            print("Cosign digest and workflow identity: PASS")
        elif args.command == "verify-tag-absent":
            verify_tag_absent(False, sys.stdin.read())
            print("release image tag is absent: PASS")
        else:
            write_evidence(args.component, args.release_tag, args.source_commit, args.image,
                           args.digest, args.sbom, args.output)
            print(f"recorded verified release evidence for {args.component}")
    except (ReleaseError, OSError, subprocess.SubprocessError) as exc:
        print(f"Community release rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
