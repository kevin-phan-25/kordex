#!/usr/bin/env python3
"""Create isolated, explicitly development-only Kordex signing and mTLS fixtures.

The generated keys are for disposable local integration tests only. The output
is intentionally not an M3 trust document and cannot satisfy production trust,
approval, or qualification requirements.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


REPO_ROOT = Path(__file__).resolve().parents[1]
SIGNING_IDENTITIES = {
    "development-root": "development-root",
    "maintenance-signer": "maintenance-signer",
    "evidence-collector": "evidence-collector",
    "independent-reviewer-fixture": "independent-reviewer-fixture",
    "trust-state-attestor": "trust-state-attestor",
    "recovery-authority": "recovery-authority",
    "recovery-witness": "recovery-witness",
    "replay-registry": "replay-registry",
    "release-signer-fixture": "release-signer-fixture",
    "release-verifier-fixture": "release-verifier-fixture",
}
TLS_IDENTITIES = {
    "control-plane": ("clientAuth,serverAuth", "DNS:localhost,IP:127.0.0.1"),
    "agent": ("clientAuth", "DNS:kordex-agent"),
    "operator": ("clientAuth", "DNS:kordex-operator"),
    "trust-state": ("clientAuth,serverAuth", "DNS:kordex-trust-state,DNS:localhost,IP:127.0.0.1"),
    "recovery-signer": ("clientAuth,serverAuth", "DNS:kordex-recovery-signer,DNS:localhost,IP:127.0.0.1"),
    "recovery-witness": ("serverAuth", "DNS:kordex-recovery-witness,DNS:localhost,IP:127.0.0.1"),
    "replay-registry": ("serverAuth", "DNS:kordex-replay-registry,DNS:localhost,IP:127.0.0.1"),
    "replay-registry-client": ("clientAuth", "DNS:kordex-replay-registry-client"),
    "development-test-client": ("clientAuth", "DNS:kordex-test-client"),
}


class FixtureError(ValueError):
    pass


def _run(openssl: str, *args: str) -> bytes:
    try:
        result = subprocess.run(
            [openssl, *args], check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise FixtureError("OpenSSL fixture generation failed") from exc
    return result.stdout


def _write(path: Path, content: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, mode)


def _safe_output(path: Path) -> Path:
    requested = path.expanduser().absolute()
    if requested.is_symlink():
        raise FixtureError("output directory may not be a symlink")
    try:
        normalized = requested.resolve(strict=False)
        repo = REPO_ROOT.resolve()
    except OSError as exc:
        raise FixtureError("output path cannot be resolved") from exc
    if normalized == repo or repo in normalized.parents:
        raise FixtureError("refusing to place development trust material inside the repository")
    if normalized.exists() or normalized.is_symlink():
        raise FixtureError("output directory already exists; refusing to overwrite trust material")
    return normalized


def generate(output_dir: Path, openssl: str = "openssl") -> dict[str, object]:
    destination = _safe_output(output_dir)
    if shutil.which(openssl) is None:
        raise FixtureError("OpenSSL executable is required")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".kordex-dev-trust-", dir=destination.parent))
    os.chmod(stage, 0o700)
    destination_created = False
    try:
        signing_dir = stage / "signing"
        tls_dir = stage / "tls"
        signing_dir.mkdir(mode=0o700)
        tls_dir.mkdir(mode=0o700)
        signing: dict[str, dict[str, str]] = {}
        for identity in SIGNING_IDENTITIES:
            private = signing_dir / f"{identity}.key.pem"
            public = signing_dir / f"{identity}.pub.pem"
            _run(openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private))
            os.chmod(private, 0o600)
            _write(public, _run(openssl, "pkey", "-in", str(private), "-pubout"), 0o644)
            der = _run(openssl, "pkey", "-pubin", "-in", str(public), "-outform", "DER")
            signing[identity] = {
                "privateKey": f"signing/{private.name}",
                "publicKey": f"signing/{public.name}",
                "publicKeySha256": hashlib.sha256(der).hexdigest(),
                "role": SIGNING_IDENTITIES[identity],
            }

        ca_key = tls_dir / "dev-ca.key.pem"
        ca_cert = tls_dir / "dev-ca.cert.pem"
        _run(
            openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(ca_key),
            "-out", str(ca_cert), "-days", "30", "-subj",
            "/CN=Kordex Disposable Development TLS CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        os.chmod(ca_key, 0o600)
        os.chmod(ca_cert, 0o644)
        tls: dict[str, dict[str, str]] = {}
        for identity, (usage, sans) in TLS_IDENTITIES.items():
            key = tls_dir / f"{identity}.key.pem"
            csr = tls_dir / f"{identity}.csr.pem"
            cert = tls_dir / f"{identity}.cert.pem"
            ext = tls_dir / f"{identity}.ext"
            _run(
                openssl, "req", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(key),
                "-out", str(csr), "-subj", f"/CN=kordex-dev-{identity}",
            )
            os.chmod(key, 0o600)
            _write(
                ext,
                ("basicConstraints=critical,CA:FALSE\n"
                 "keyUsage=critical,digitalSignature\n"
                 f"extendedKeyUsage={usage}\nsubjectAltName={sans}\n").encode(),
                0o600,
            )
            _run(
                openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca_cert),
                "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert),
                "-days", "7", "-sha256", "-extfile", str(ext),
            )
            os.chmod(cert, 0o644)
            csr.unlink()
            ext.unlink()
            tls[identity] = {
                "privateKey": f"tls/{key.name}",
                "certificate": f"tls/{cert.name}",
                "subject": f"CN=kordex-dev-{identity}",
                "extendedKeyUsage": usage,
                "subjectAltNames": sans,
            }
        serial_file = tls_dir / "dev-ca.cert.pem.srl"
        if serial_file.exists():
            serial_file.unlink()

        manifest: dict[str, object] = {
            "schemaVersion": 1,
            "environment": "development-only",
            "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "opensslVersion": _run(openssl, "version").decode("utf-8", "replace").strip(),
            "signingIdentities": signing,
            "tls": {
                "caCertificate": "tls/dev-ca.cert.pem",
                "caPrivateKey": "tls/dev-ca.key.pem",
                "caValidityDays": 30,
                "leafValidityDays": 7,
                "identities": tls,
            },
            "limitations": [
                "not production trust material",
                "not an M3 qualification input or acceptance artifact",
                "not an independent human approval",
                "no production key custody, revocation service, or rotation authority",
            ],
        }
        _write(stage / "manifest.json", (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode(), 0o600)
        _write(stage / "DEVELOPMENT-ONLY", b"Disposable Kordex development trust fixture. Never use in production or M3 acceptance.\n", 0o600)
        destination.mkdir(mode=0o700)
        destination_created = True
        for item in stage.iterdir():
            os.replace(item, destination / item.name)
        stage.rmdir()
        return manifest
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        if destination_created:
            shutil.rmtree(destination, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path, help="new directory outside the repository; it must not already exist")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL executable")
    args = parser.parse_args(argv)
    try:
        manifest = generate(args.output_dir, args.openssl)
    except (FixtureError, OSError) as exc:
        print(f"development trust fixture failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "status": "created",
        "environment": manifest["environment"],
        "outputDirectory": str(args.output_dir.expanduser().absolute()),
        "signingIdentityCount": len(manifest["signingIdentities"]),
        "tlsIdentityCount": len(manifest["tls"]["identities"]),
        "privateKeyContentsPrinted": False,
        "productionOrM3Trust": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
