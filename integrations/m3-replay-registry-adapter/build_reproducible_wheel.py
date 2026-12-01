#!/usr/bin/env python3
"""Stdlib-only reproducible PEP-427 wheel builder and offline verifier/installer."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import tomllib
import zipfile

FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _record_digest(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def build_wheel(package_root: Path, out_dir: Path) -> dict[str, object]:
    meta = tomllib.loads((package_root / "pyproject.toml").read_text(encoding="utf-8"))
    project = meta["project"]
    dist_name = project["name"]
    version = project["version"]
    norm_name = dist_name.replace("-", "_")
    dist_info = f"{norm_name}-{version}.dist-info"
    wheel_filename = f"{norm_name}-{version}-py3-none-any.whl"

    src_root = package_root / "src"
    files: list[tuple[str, bytes]] = []
    for path in sorted(src_root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        files.append((path.relative_to(src_root).as_posix(), path.read_bytes()))

    metadata = "\n".join(
        [
            "Metadata-Version: 2.1",
            f"Name: {dist_name}",
            f"Version: {version}",
            f"Summary: {project.get('description', '')}",
            f"Requires-Python: {project.get('requires-python', '>=3.11')}",
            "",
        ]
    ).encode("utf-8")
    wheel_meta = "\n".join(
        [
            "Wheel-Version: 1.0",
            "Generator: kordex-reproducible-wheel-builder",
            "Root-Is-Purelib: true",
            "Tag: py3-none-any",
            "",
        ]
    ).encode("utf-8")

    files.append((f"{dist_info}/METADATA", metadata))
    files.append((f"{dist_info}/WHEEL", wheel_meta))
    files.sort(key=lambda item: item[0])

    record_path = f"{dist_info}/RECORD"
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for rel_path, content in files:
        writer.writerow([rel_path, _record_digest(content), str(len(content))])
    writer.writerow([record_path, "", ""])
    record_bytes = buf.getvalue().encode("utf-8")
    all_files = [*files, (record_path, record_bytes)]

    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / wheel_filename
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel_path, content in all_files:
            info = zipfile.ZipInfo(rel_path, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, content)
    os.chmod(wheel_path, 0o644)
    wheel_sha256 = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    tree_records = [
        {"path": rel_path, "sha256": hashlib.sha256(content).hexdigest()}
        for rel_path, content in sorted(all_files, key=lambda item: item[0])
    ]
    tree_sha256 = hashlib.sha256(
        (json.dumps(tree_records, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    ).hexdigest()
    return {
        "distribution": dist_name,
        "version": version,
        "wheelPath": str(wheel_path),
        "wheelSha256": wheel_sha256,
        "adapterTreeSha256": tree_sha256,
        "fileCount": len(all_files),
    }


def install_wheel(wheel_path: Path, target_site_packages: Path) -> dict[str, object]:
    target_site_packages.mkdir(parents=True, exist_ok=True)
    os.chmod(target_site_packages, 0o755)
    root = target_site_packages.resolve(strict=True)
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()
        record_names = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(record_names) != 1:
            raise ValueError("wheel must contain exactly one .dist-info/RECORD")
        record_name = record_names[0]
        record_rows: dict[str, tuple[str, str]] = {}
        for row in csv.reader(io.StringIO(zf.read(record_name).decode("utf-8"))):
            if len(row) != 3:
                raise ValueError("malformed RECORD row")
            record_rows[row[0]] = (row[1], row[2])
        if set(record_rows) != set(names):
            raise ValueError("wheel file inventory does not match RECORD")
        extracted = []
        for name in sorted(names):
            rel = Path(name)
            if rel.is_absolute() or ".." in rel.parts or name.endswith("/"):
                raise ValueError(f"unsafe wheel member path: {name}")
            data = zf.read(name)
            if name != record_name:
                expected_digest, expected_size = record_rows[name]
                if expected_digest != _record_digest(data) or expected_size != str(len(data)):
                    raise ValueError(f"wheel member digest mismatch: {name}")
            dest = root / rel
            if not dest.resolve(strict=False).is_relative_to(root):
                raise ValueError(f"wheel member escapes target root: {name}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            for parent in dest.parents:
                if parent == root:
                    break
                if parent.is_relative_to(root):
                    os.chmod(parent, 0o755)
            dest.write_bytes(data)
            os.chmod(dest, 0o644)
            extracted.append({"path": rel.as_posix(), "sha256": hashlib.sha256(data).hexdigest()})
    tree_sha256 = hashlib.sha256(
        (json.dumps(extracted, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    ).hexdigest()
    return {
        "installedSitePackages": str(root),
        "adapterTreeSha256": tree_sha256,
        "installedFiles": len(extracted),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--package-root", type=Path, default=Path(__file__).resolve().parent)
    b.add_argument("--out-dir", type=Path, required=True)
    inst = sub.add_parser("install")
    inst.add_argument("--wheel", type=Path, required=True)
    inst.add_argument("--target", type=Path, required=True)
    args = parser.parse_args(argv)
    info = build_wheel(args.package_root, args.out_dir) if args.cmd == "build" else install_wheel(args.wheel, args.target)
    print(json.dumps(info, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
