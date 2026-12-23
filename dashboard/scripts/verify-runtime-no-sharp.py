#!/usr/bin/env python3
"""Fail if the Dashboard runtime bundle/image/SBOM contains unused Sharp packages."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import tarfile
from urllib.parse import unquote


def is_sharp_path(value: str) -> bool:
    normalized = "/" + value.replace("\\", "/").lstrip("./")
    return bool(re.search(r"(?:^|/)node_modules/(?:sharp|@img/sharp-[^/]+)(?:/|$)", normalized))


def verify_standalone(root: Path) -> None:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Next.js standalone output is missing or unsafe")
    matches = [path for path in root.rglob("*") if is_sharp_path(path.relative_to(root).as_posix())]
    if matches:
        raise ValueError(f"Sharp runtime files remain in standalone output ({len(matches)} paths)")


def verify_docker_archive(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Dashboard Docker archive is missing or unsafe")
    with tarfile.open(path, "r:*") as archive:
        manifest_member = archive.extractfile("manifest.json")
        if manifest_member is None:
            raise ValueError("Docker archive has no manifest")
        manifests = json.load(manifest_member)
        if not isinstance(manifests, list) or len(manifests) != 1 or not manifests[0].get("Layers"):
            raise ValueError("Docker archive must contain exactly one image with layers")
        for layer_name in manifests[0]["Layers"]:
            layer_member = archive.extractfile(layer_name)
            if layer_member is None:
                raise ValueError("Docker archive references a missing image layer")
            with tarfile.open(fileobj=layer_member, mode="r:*") as layer:
                if any(is_sharp_path(member.name.lstrip(".")) for member in layer.getmembers()):
                    raise ValueError("Dashboard image layer contains Sharp/libvips runtime files")


def verify_sbom(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Dashboard SBOM is missing or unsafe")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("bomFormat") != "CycloneDX" or not isinstance(doc.get("components"), list):
        raise ValueError("Dashboard SBOM is not a CycloneDX component inventory")
    for component in doc["components"]:
        if not isinstance(component, dict):
            raise ValueError("Dashboard SBOM contains a malformed component")
        name = component.get("name", "")
        purl = component.get("purl", "")
        name = name if isinstance(name, str) else ""
        purl = purl if isinstance(purl, str) else ""
        normalized_name = unquote(name).lower()
        normalized_purl = unquote(purl).lower()
        if (normalized_name == "sharp"
                or normalized_name.startswith("@img/sharp-")
                or normalized_purl.startswith("pkg:npm/@img/sharp-")
                or normalized_purl.startswith("pkg:npm/sharp@")):
            raise ValueError("Dashboard SBOM contains an unused Sharp/libvips package")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--standalone", type=Path)
    parser.add_argument("--docker-archive", type=Path)
    parser.add_argument("--sbom", type=Path)
    args = parser.parse_args()
    if not any((args.standalone, args.docker_archive, args.sbom)):
        parser.error("at least one runtime artifact is required")
    try:
        if args.standalone:
            verify_standalone(args.standalone)
        if args.docker_archive:
            verify_docker_archive(args.docker_archive)
        if args.sbom:
            verify_sbom(args.sbom)
    except (OSError, tarfile.TarError, json.JSONDecodeError, ValueError) as exc:
        parser.exit(1, f"Dashboard runtime dependency check failed: {exc}\n")
    print("Dashboard runtime contains no Sharp/libvips packages")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
