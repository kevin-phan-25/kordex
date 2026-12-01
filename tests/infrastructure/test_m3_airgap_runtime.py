"""Cryptographic offline artifact inspection and real --network=none runtime verification (M3-AIRGAP-RUNTIME-AGY-001)."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "inventory"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_customer_trust as customer_trust  # noqa: E402
import verify_m3_airgap_runtime as airgap  # noqa: E402


def _gen_ed25519(directory: Path, name: str) -> tuple[Path, Path, bytes, str]:
    priv = directory / f"{name}.key.pem"
    pub = directory / f"{name}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, stderr=subprocess.DEVNULL)
    os.chmod(priv, 0o600)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, stderr=subprocess.DEVNULL)
    os.chmod(pub, 0o644)
    pub_bytes = pub.read_bytes()
    return priv, pub, pub_bytes, customer_trust.fingerprint(pub_bytes)


def _sign(priv: Path, payload: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="kordex-ag-sign-") as td:
        in_p = Path(td) / "in"
        out_p = Path(td) / "sig"
        in_p.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(in_p), "-out", str(out_p)],
            check=True, stderr=subprocess.DEVNULL,
        )
        return out_p.read_bytes()


def _tar_add_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 1700000000
    tf.addfile(info, io.BytesIO(data))


def _create_real_oci_archive(
    dest_path: Path,
    images: list[tuple[str, tuple[str, ...]]],
) -> dict[str, str]:
    """Create a genuine OCI 1.0.0 layout tar archive containing multi-platform image indexes.

    Returns {component_name: top_level_index_sha256_hex}.
    """
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    blobs: dict[str, bytes] = {}
    top_entries: list[dict[str, object]] = []
    digests_by_comp: dict[str, str] = {}

    for comp, platforms in images:
        child_descriptors = []
        for plat in platforms:
            os_name, arch = plat.split("/", 1)
            layer_bytes = f"kordex-oci-layer-{comp}-{plat}".encode("utf-8")
            layer_hex = hashlib.sha256(layer_bytes).hexdigest()
            blobs[layer_hex] = layer_bytes

            cfg_bytes = json.dumps(
                {
                    "architecture": arch,
                    "os": os_name,
                    "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_hex}"]},
                    "config": {"Labels": {"org.kordex.component": comp}},
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            cfg_hex = hashlib.sha256(cfg_bytes).hexdigest()
            blobs[cfg_hex] = cfg_bytes

            manifest_bytes = json.dumps(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": f"sha256:{cfg_hex}",
                        "size": len(cfg_bytes),
                    },
                    "layers": [
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar",
                            "digest": f"sha256:{layer_hex}",
                            "size": len(layer_bytes),
                        }
                    ],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            manifest_hex = hashlib.sha256(manifest_bytes).hexdigest()
            blobs[manifest_hex] = manifest_bytes

            child_descriptors.append(
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": f"sha256:{manifest_hex}",
                    "size": len(manifest_bytes),
                    "platform": {"os": os_name, "architecture": arch},
                }
            )

        index_bytes = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": child_descriptors,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        index_hex = hashlib.sha256(index_bytes).hexdigest()
        blobs[index_hex] = index_bytes
        digests_by_comp[comp] = index_hex
        top_entries.append(
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": f"sha256:{index_hex}",
                "size": len(index_bytes),
                "annotations": {"org.opencontainers.image.ref.name": f"kordex-{comp}"},
            }
        )

    layout_bytes = json.dumps({"imageLayoutVersion": "1.0.0"}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    root_index_bytes = json.dumps(
        {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": top_entries},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    with tarfile.open(dest_path, "w") as tf:
        _tar_add_bytes(tf, "oci-layout", layout_bytes)
        _tar_add_bytes(tf, "index.json", root_index_bytes)
        for hex_dig, data in sorted(blobs.items()):
            _tar_add_bytes(tf, f"blobs/sha256/{hex_dig}", data)

    return digests_by_comp


def _write_artifact(bundle_dir: Path, rel: str, content: bytes) -> dict[str, str]:
    target = bundle_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return {"path": rel, "sha256": hashlib.sha256(content).hexdigest()}


class TestM3AirgapBundleValidation(unittest.TestCase):
    def _build_signed_trust(self, keys_dir: Path) -> tuple[dict, str, Path, Path]:
        keys_dir.mkdir(parents=True, exist_ok=True)
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        issued = (now - dt.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        expires = (now + dt.timedelta(days=15)).isoformat().replace("+00:00", "Z")
        signer_priv, _, signer_pub, signer_fp = _gen_ed25519(keys_dir, "lock-signer")
        verifier_priv, _, verifier_pub, verifier_fp = _gen_ed25519(keys_dir, "lock-verifier")
        commit_sha = "a" * 40
        trust_doc = {
            "schemaVersion": 1,
            "customerId": "kordex-internal-qualification",
            "sequence": 1,
            "issuedAt": issued,
            "expiresAt": expires,
            "keys": [
                {
                    "identity": "kiqt-lock-signer-01",
                    "role": "release-lock-signer",
                    "fingerprint": signer_fp,
                    "publicKeyPem": signer_pub.decode("ascii"),
                    "validFrom": issued,
                    "validUntil": expires,
                    "revokedAt": None,
                },
                {
                    "identity": "kiqt-lock-verifier-01",
                    "role": "release-lock-verifier",
                    "fingerprint": verifier_fp,
                    "publicKeyPem": verifier_pub.decode("ascii"),
                    "validFrom": issued,
                    "validUntil": expires,
                    "revokedAt": None,
                },
            ],
            "releaseLockSigning": {
                "signerIdentity": "kiqt-lock-signer-01",
                "signerFingerprint": signer_fp,
                "signerSourceCommit": commit_sha,
                "verifierSourceCommit": commit_sha,
            },
            "releaseLockVerification": {
                "verifierIdentity": "kiqt-lock-verifier-01",
                "verifierFingerprint": verifier_fp,
                "sourceCommit": commit_sha,
            },
        }
        trust_digest = hashlib.sha256(customer_trust.canonical_json(trust_doc)).hexdigest()
        return trust_doc, trust_digest, signer_priv, verifier_priv

    def _build_complete_bundle(
        self,
        bundle_dir: Path,
        trust_digest: str,
        signer_priv: Path,
        verifier_priv: Path,
        *,
        multi_image_archive: bool = False,
        platforms: tuple[str, ...] = ("linux/amd64", "linux/arm64"),
        supporting_components: tuple[str, ...] = airgap.REQUIRED_SUPPORTING_IMAGES,
    ) -> Path:
        reg = "oci-mirror.enclave.local:5000"
        all_comps = list(airgap.REQUIRED_SIX_IMAGES) + list(supporting_components)
        digests: dict[str, str] = {}
        oci_archives: list[dict[str, str]] = []

        if multi_image_archive:
            combined_path = bundle_dir / "oci" / "kordex-all-images.oci.tar"
            digests = _create_real_oci_archive(combined_path, [(c, platforms) for c in all_comps])
            oci_archives.append(
                {"path": "oci/kordex-all-images.oci.tar", "sha256": hashlib.sha256(combined_path.read_bytes()).hexdigest()}
            )
        else:
            for comp in all_comps:
                p = bundle_dir / "oci" / f"{comp}.oci.tar"
                dmap = _create_real_oci_archive(p, [(comp, platforms)])
                digests[comp] = dmap[comp]
                oci_archives.append({"path": f"oci/{comp}.oci.tar", "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})

        six_bytes = ("\n".join(f"{c}\t{reg}/kordex/{c}@sha256:{digests[c]}" for c in airgap.REQUIRED_SIX_IMAGES) + "\n").encode("utf-8")
        (bundle_dir / "six-images.lock").write_bytes(six_bytes)
        (bundle_dir / "six-images.lock.sig").write_bytes(_sign(signer_priv, six_bytes))

        sup_bytes = ("\n".join(f"{c}\t{reg}/kordex/{c}@sha256:{digests[c]}" for c in supporting_components) + "\n").encode("utf-8")
        (bundle_dir / "supporting-images.lock").write_bytes(sup_bytes)
        (bundle_dir / "supporting-images.lock.sig").write_bytes(_sign(signer_priv, sup_bytes))

        wheels_dir = bundle_dir / "wheels"
        wheel_entries = []
        for pkg in ("m3-trust-state-adapter", "m3-replay-registry-adapter"):
            builder = REPO_ROOT / "integrations" / pkg / "build_reproducible_wheel.py"
            info = json.loads(
                subprocess.run(
                    [sys.executable, "-B", str(builder), "build", "--out-dir", str(wheels_dir)],
                    check=True, capture_output=True, text=True,
                ).stdout
            )
            rel = Path(info["wheelPath"]).relative_to(bundle_dir).as_posix()
            wheel_entries.append({"path": rel, "sha256": info["wheelSha256"]})

        k3s_artifacts = [
            _write_artifact(bundle_dir, "k3s/k3s", b"k3s-v1.36.6+k3s1-binary-fixture"),
            _write_artifact(bundle_dir, "k3s/k3s-airgap-images-amd64.tar", b"k3s-airgap-tar-fixture"),
        ]
        os_mirror = [_write_artifact(bundle_dir, "mirrors/repomd.xml", b"<repomd/>")]
        trust_roots = [_write_artifact(bundle_dir, "trust/qualification-root.pub.pem", b"-----BEGIN PUBLIC KEY-----\n")]

        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        release_ev = {
            "schemaVersion": 1,
            "attestationVerified": True,
            "trustConfigurationSha256": trust_digest,
            "sixImageLockSha256": hashlib.sha256(six_bytes).hexdigest(),
            "supportingImageLockSha256": hashlib.sha256(sup_bytes).hexdigest(),
            "expectedPlatforms": list(platforms),
            "osFamily": "rhel",
            "verifiedAt": (now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            "k3sArtifacts": {row["path"]: row["sha256"] for row in k3s_artifacts},
            "osMirrorMetadata": {row["path"]: row["sha256"] for row in os_mirror},
            "adapterWheels": {row["path"]: row["sha256"] for row in wheel_entries},
            "trustRoots": {row["path"]: row["sha256"] for row in trust_roots},
        }
        release_ev_bytes = customer_trust.canonical_json(release_ev)
        (bundle_dir / "release-evidence.json").write_bytes(release_ev_bytes)
        (bundle_dir / "release-evidence.json.sig").write_bytes(_sign(verifier_priv, release_ev_bytes))

        manifest = {
            "schemaVersion": 1,
            "sixImageLockFile": "six-images.lock",
            "sixImageLockSignatureFile": "six-images.lock.sig",
            "supportingImageLockFile": "supporting-images.lock",
            "supportingImageLockSignatureFile": "supporting-images.lock.sig",
            "releaseEvidenceFile": "release-evidence.json",
            "releaseEvidenceSignatureFile": "release-evidence.json.sig",
            "ociArchives": oci_archives,
            "k3sArtifacts": k3s_artifacts,
            "osMirrorMetadata": os_mirror,
            "adapterWheels": wheel_entries,
            "trustRoots": trust_roots,
        }
        (bundle_dir / "airgap-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return bundle_dir

    def test_signed_locks_and_real_oci_inspection_pass_and_reject_adversarial_probes(self) -> None:
        inv_path = FIXTURES_DIR / "proxmox-airgapped-rhel98.json"
        with tempfile.TemporaryDirectory(prefix="kordex-airgap-bundle-") as td:
            root = Path(td)
            trust_doc, trust_digest, signer_priv, verifier_priv = self._build_signed_trust(root / "keys")

            # 1. Valid per-component OCI archives pass with honest non-overstated status!
            bundle = self._build_complete_bundle(root / "bundle", trust_digest, signer_priv, verifier_priv)
            report = airgap.validate_airgap_bundle(bundle, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)
            self.assertEqual(report["status"], "ARTIFACTS_CRYPTOGRAPHICALLY_VERIFIED_OFFLINE")
            self.assertIs(report["platformAirGapQualified"], False)
            self.assertIs(report["offlineRuntimeExecuted"], False)
            self.assertEqual(len(report["sixImageLockComponents"]), 6)
            self.assertEqual(report["supportingImageComponents"], ["replay-registry", "trust-state"])

            # 2. Legitimate multi-image OCI archive containing all 8 distinct images independently verified!
            multi = self._build_complete_bundle(
                root / "multi", trust_digest, signer_priv, verifier_priv, multi_image_archive=True
            )
            multi_report = airgap.validate_airgap_bundle(multi, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)
            self.assertEqual(multi_report["ociArchiveCount"], 1)
            self.assertEqual(len(multi_report["verifiedComponents"]), 8)

            # 3. Event 307 adversarial probe #1: repeating 1 OCI archive 6 times MUST FAIL CLOSED!
            m_doc = json.loads((bundle / "airgap-manifest.json").read_text(encoding="utf-8"))
            orig_manifest_text = (bundle / "airgap-manifest.json").read_text(encoding="utf-8")
            m_doc["ociArchives"] = [m_doc["ociArchives"][0]] * 8
            (bundle / "airgap-manifest.json").write_text(json.dumps(m_doc) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(airgap.AirgapValidationError, "duplicate archive path"):
                airgap.validate_airgap_bundle(bundle, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)
            # Even if copied to 6 distinct filenames with the same single-image content, MUST FAIL CLOSED!
            single_bytes = (bundle / "oci" / "control-plane.oci.tar").read_bytes()
            copied_entries = []
            for idx in range(8):
                rel = f"oci/fake-copy-{idx}.oci.tar"
                (bundle / rel).write_bytes(single_bytes)
                copied_entries.append({"path": rel, "sha256": hashlib.sha256(single_bytes).hexdigest()})
            m_doc["ociArchives"] = copied_entries
            (bundle / "airgap-manifest.json").write_text(json.dumps(m_doc) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(airgap.AirgapValidationError, "not found in any verified OCI archive"):
                airgap.validate_airgap_bundle(bundle, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)
            (bundle / "airgap-manifest.json").write_text(orig_manifest_text, encoding="utf-8")

            # 4. Event 307 adversarial probe #2: supporting lock with ONLY replay-registry (missing trust-state) MUST FAIL!
            incomplete_sup = self._build_complete_bundle(
                root / "incomplete-sup", trust_digest, signer_priv, verifier_priv, supporting_components=("replay-registry",)
            )
            with self.assertRaisesRegex(airgap.AirgapValidationError, "BOTH required components"):
                airgap.validate_airgap_bundle(incomplete_sup, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)

            # 5. Unsigned / tampered six-image lock signature MUST FAIL!
            orig_sig = (bundle / "six-images.lock.sig").read_bytes()
            (bundle / "six-images.lock.sig").write_bytes(b"\x00" * 64)
            with self.assertRaisesRegex(airgap.AirgapValidationError, "signature verification failed"):
                airgap.validate_airgap_bundle(bundle, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)
            (bundle / "six-images.lock.sig").write_bytes(orig_sig)

            # 6. Missing required platform manifest (archive has only linux/amd64 when release evidence demands arm64 too) MUST FAIL!
            amd_only = self._build_complete_bundle(
                root / "amd-only", trust_digest, signer_priv, verifier_priv, platforms=("linux/amd64",)
            )
            ev_doc = json.loads((amd_only / "release-evidence.json").read_text(encoding="utf-8"))
            ev_doc["expectedPlatforms"] = ["linux/amd64", "linux/arm64"]
            ev_bytes = customer_trust.canonical_json(ev_doc)
            (amd_only / "release-evidence.json").write_bytes(ev_bytes)
            (amd_only / "release-evidence.json.sig").write_bytes(_sign(verifier_priv, ev_bytes))
            with self.assertRaisesRegex(airgap.AirgapValidationError, "missing platform manifest"):
                airgap.validate_airgap_bundle(amd_only, inv_path, trust_doc=trust_doc, trust_digest=trust_digest)


class TestM3NetworkDeniedRuntimeExecution(unittest.TestCase):
    def test_disconnected_oci_import_service_operations_and_restart_inside_network_none(self) -> None:
        if shutil.which("podman") is None or shutil.which("go") is None or shutil.which("openssl") is None:
            self.skipTest("podman, go, and openssl are required for disconnected runtime verification")
        for img in ("docker.io/library/postgres:17-alpine", "gcr.io/distroless/static-debian12:nonroot"):
            chk = subprocess.run(["podman", "image", "exists", img], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if chk.returncode != 0:
                self.skipTest(f"required cached image not present locally: {img}")

        tag = f"localhost/kordex-airgap-replay-test:{secrets.token_hex(6)}"
        pg_name = f"kordex-airgap-pg-{secrets.token_hex(4)}"
        srv_name = f"kordex-airgap-srv-{secrets.token_hex(4)}"

        def cleanup() -> None:
            subprocess.run(["podman", "rm", "-f", "-t", "0", srv_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["podman", "rm", "-f", "-t", "0", pg_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["podman", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        self.addCleanup(cleanup)

        with tempfile.TemporaryDirectory(prefix="kordex-netnone-full-") as td:
            work = Path(td)
            os.chmod(work, 0o755)

            # 1. Offline wheel build & local installation (zero PyPI / zero internet).
            for pkg in ("m3-trust-state-adapter", "m3-replay-registry-adapter"):
                builder = REPO_ROOT / "integrations" / pkg / "build_reproducible_wheel.py"
                built = json.loads(
                    subprocess.run(
                        [sys.executable, "-B", str(builder), "build", "--out-dir", str(work / "dist")],
                        check=True, capture_output=True, text=True,
                    ).stdout
                )
                installed = json.loads(
                    subprocess.run(
                        [sys.executable, "-B", str(builder), "install", "--wheel", built["wheelPath"], "--target", str(work / "offline-site")],
                        check=True, capture_output=True, text=True,
                    ).stdout
                )
                self.assertEqual(installed["adapterTreeSha256"], built["adapterTreeSha256"])

            # 2. Build static kordex-replay-registry binary AND static airgap-driver binary offline.
            build_env = dict(os.environ, CGO_ENABLED="0", GOWORK="off")
            replay_bin = work / "kordex-replay-registry"
            subprocess.run(
                ["go", "build", "-C", str(REPO_ROOT / "control-plane"), "-trimpath", "-o", str(replay_bin), "./cmd/kordex-replay-registry"],
                env=build_env, check=True,
            )
            os.chmod(replay_bin, 0o755)

            # Build tiny static Go driver that runs inside --network=none to serve a loopback
            # test-only kordex-recovery-witness-v1 peer AND drive authenticated mTLS+Bearer operations.
            driver_src = work / "driver"
            driver_src.mkdir()
            (driver_src / "main.go").write_text(
                textwrap.dedent(
                    """\
                    package main

                    import (
                        "bytes"
                        "crypto/ed25519"
                        "crypto/rand"
                        "crypto/sha256"
                        "crypto/tls"
                        "crypto/x509"
                        "encoding/base64"
                        "encoding/hex"
                        "encoding/json"
                        "encoding/pem"
                        "flag"
                        "fmt"
                        "io"
                        "net"
                        "net/http"
                        "os"
                        "sync"
                        "time"
                    )

                    const emptyDigest = "0000000000000000000000000000000000000000000000000000000000000000"

                    func canonJSON(v any) []byte {
                        var buf bytes.Buffer
                        enc := json.NewEncoder(&buf)
                        enc.SetEscapeHTML(false)
                        if err := enc.Encode(v); err != nil {
                            panic(err)
                        }
                        return buf.Bytes()
                    }

                    func sha256Hex(b []byte) string {
                        s := sha256.Sum256(b)
                        return hex.EncodeToString(s[:])
                    }

                    func loadEdPub(p string) (ed25519.PublicKey, string) {
                        blk, _ := pem.Decode(mustRead(p))
                        pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
                        if err != nil {
                            panic(err)
                        }
                        pub := pubAny.(ed25519.PublicKey)
                        der, _ := x509.MarshalPKIXPublicKey(pub)
                        return pub, sha256Hex(der)
                    }

                    func loadEdPriv(p string) ed25519.PrivateKey {
                        blk, _ := pem.Decode(mustRead(p))
                        privAny, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
                        if err != nil {
                            panic(err)
                        }
                        return privAny.(ed25519.PrivateKey)
                    }

                    type witHead struct {
                        Seq     int64
                        Digest  string
                        Prev    string
                        OpID    string
                        OpSHA   string
                    }

                    func main() {
                        mode := flag.String("mode", "", "witness|exercise|post-restart")
                        dir := flag.String("dir", "/mnt/work/cfg", "config dir")
                        flag.Parse()
                        switch *mode {
                        case "witness":
                            runWitness(*dir)
                        case "exercise":
                            runExercise(*dir, false)
                        case "post-restart":
                            runExercise(*dir, true)
                        default:
                            fmt.Fprintln(os.Stderr, "unknown mode")
                            os.Exit(2)
                        }
                    }

                    func mustRead(p string) []byte {
                        b, err := os.ReadFile(p)
                        if err != nil {
                            panic(err)
                        }
                        return b
                    }

                    func runWitness(dir string) {
                        caPool := x509.NewCertPool()
                        caPool.AppendCertsFromPEM(mustRead(dir + "/ca.crt"))
                        srvCert, err := tls.LoadX509KeyPair(dir+"/server.crt", dir+"/server.key")
                        if err != nil {
                            panic(err)
                        }
                        authPub, authFP := loadEdPub(dir + "/cp.pub")
                        witKey := loadEdPriv(dir + "/wit.key")
                        var mu sync.Mutex
                        heads := map[string]witHead{}
                        signRec := func(customerID, ns, reqID string, h witHead) []byte {
                            m := map[string]any{
                                "protocolVersion": "kordex-recovery-witness-v1", "witnessId": "airgap-test-witness",
                                "authorityId": "airgap-replay-v1", "authorityKeyFingerprint": authFP,
                                "customerId": customerID, "namespace": ns, "sequence": h.Seq, "digest": h.Digest,
                                "previousDigest": h.Prev, "operationId": h.OpID, "operationSha256": h.OpSHA,
                                "requestId": reqID, "issuedAt": time.Now().UTC().Format(time.RFC3339Nano), "signature": "",
                            }
                            u := canonJSON(m)
                            m["signature"] = base64.RawStdEncoding.EncodeToString(ed25519.Sign(witKey, u))
                            return canonJSON(m)
                        }
                        mux := http.NewServeMux()
                        mux.HandleFunc("/v1/checkpoints/read", func(w http.ResponseWriter, r *http.Request) {
                            var req map[string]any
                            if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
                                http.Error(w, "bad", 400)
                                return
                            }
                            sig, _ := base64.RawStdEncoding.DecodeString(req["signature"].(string))
                            req["signature"] = ""
                            if !ed25519.Verify(authPub, canonJSON(req), sig) {
                                http.Error(w, "unauth", 401)
                                return
                            }
                            cust, ns, reqID := req["customerId"].(string), req["namespace"].(string), req["requestId"].(string)
                            mu.Lock()
                            cur, ok := heads[cust+"/"+ns]
                            if !ok {
                                cur = witHead{Seq: -1, Digest: emptyDigest}
                            }
                            mu.Unlock()
                            w.Header().Set("Content-Type", "application/json")
                            _, _ = w.Write(signRec(cust, ns, reqID, cur))
                        })
                        mux.HandleFunc("/v1/checkpoints/advance", func(w http.ResponseWriter, r *http.Request) {
                            var env struct {
                                Checkpoint          map[string]any `json:"checkpoint"`
                                Payload             string         `json:"payload"`
                                CheckpointSignature string         `json:"checkpointSignature"`
                                RequestSignature    string         `json:"requestSignature"`
                            }
                            if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
                                http.Error(w, "bad", 400)
                                return
                            }
                            cpPayload, _ := base64.RawStdEncoding.DecodeString(env.Payload)
                            cpSig, _ := base64.RawStdEncoding.DecodeString(env.CheckpointSignature)
                            if !ed25519.Verify(authPub, cpPayload, cpSig) {
                                http.Error(w, "bad cp sig", 401)
                                return
                            }
                            cp := env.Checkpoint
                            cust, ns := cp["customerId"].(string), cp["namespace"].(string)
                            seq := int64(cp["sequence"].(float64))
                            dig, prev := cp["digest"].(string), cp["previousDigest"].(string)
                            opID, opSHA, reqID := cp["operationId"].(string), cp["operationSha256"].(string), cp["requestId"].(string)
                            mu.Lock()
                            cur, ok := heads[cust+"/"+ns]
                            if !ok {
                                cur = witHead{Seq: -1, Digest: emptyDigest}
                            }
                            if cur.Seq == seq && cur.Digest == dig {
                                // idempotent
                            } else if seq == cur.Seq+1 && prev == cur.Digest {
                                cur = witHead{Seq: seq, Digest: dig, Prev: prev, OpID: opID, OpSHA: opSHA}
                                heads[cust+"/"+ns] = cur
                            } else {
                                mu.Unlock()
                                http.Error(w, "conflict", 409)
                                return
                            }
                            mu.Unlock()
                            w.Header().Set("Content-Type", "application/json")
                            _, _ = w.Write(signRec(cust, ns, reqID, cur))
                        })
                        srv := &http.Server{
                            Addr: "127.0.0.1:8449", Handler: mux,
                            TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}, ClientCAs: caPool, ClientAuth: tls.RequireAndVerifyClientCert},
                        }
                        if err := srv.ListenAndServeTLS("", ""); err != nil {
                            panic(err)
                        }
                    }

                    func randHex() string {
                        var b [32]byte
                        _, _ = rand.Read(b[:])
                        return hex.EncodeToString(b[:])
                    }

                    func runExercise(dir string, postRestart bool) {
                        if conn, err := net.DialTimeout("tcp", "1.1.1.1:443", time.Second); err == nil {
                            _ = conn.Close()
                            panic("public IP unexpectedly reachable")
                        }
                        if _, err := net.LookupHost("example.com"); err == nil {
                            panic("public DNS unexpectedly resolved")
                        }
                        fmt.Println("NETWORK_AND_DNS_DENIED=true")

                        caPool := x509.NewCertPool()
                        caPool.AppendCertsFromPEM(mustRead(dir + "/ca.crt"))
                        cliCert, err := tls.LoadX509KeyPair(dir+"/client.crt", dir+"/client.key")
                        if err != nil {
                            panic(err)
                        }
                        regPub, _ := loadEdPub(dir + "/reg.pub")
                        token := string(bytes.TrimSpace(mustRead(dir + "/token")))
                        authCli := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool, Certificates: []tls.Certificate{cliCert}, ServerName: "localhost"}}}
                        noAuthCli := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool, ServerName: "localhost"}}}

                        call := func(c *http.Client, tok string, body map[string]any) (int, []byte) {
                            raw := canonJSON(body)
                            req, _ := http.NewRequest("POST", "https://127.0.0.1:8443/v1/replay-registry", bytes.NewReader(raw))
                            req.Header.Set("Content-Type", "application/json")
                            if tok != "" {
                                req.Header.Set("Authorization", "Bearer "+tok)
                            }
                            resp, err := c.Do(req)
                            if err != nil {
                                return 0, nil
                            }
                            defer resp.Body.Close()
                            out, _ := io.ReadAll(resp.Body)
                            return resp.StatusCode, out
                        }
                        verifySig := func(raw []byte) map[string]any {
                            var m map[string]any
                            dec := json.NewDecoder(bytes.NewReader(raw))
                            dec.UseNumber()
                            if err := dec.Decode(&m); err != nil {
                                panic(err)
                            }
                            sig, _ := hex.DecodeString(m["signature"].(string))
                            u := map[string]any{}
                            for k, val := range m {
                                if k != "signature" {
                                    u[k] = val
                                }
                            }
                            if !ed25519.Verify(regPub, canonJSON(u), sig) {
                                panic("invalid Ed25519 signature")
                            }
                            return m
                        }

                        runID := "airgap-run-001"
                        nonce := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        matrixSHA := "1111111111111111111111111111111111111111111111111111111111111111"
                        trustSHA := "2222222222222222222222222222222222222222222222222222222222222222"
                        manifestSHA := "3333333333333333333333333333333333333333333333333333333333333333"
                        reviewSHA := "4444444444444444444444444444444444444444444444444444444444444444"

                        if !postRestart {
                            code, _ := call(noAuthCli, "", map[string]any{"schemaVersion": 1, "action": "lookup-run", "runId": runID, "runNonce": nonce})
                            if code == 200 {
                                panic("unauthenticated call succeeded")
                            }
                            now := time.Now().UTC().Truncate(time.Second)
                            code, resRaw := call(authCli, token, map[string]any{
                                "schemaVersion": 1, "action": "reserve-run", "runId": runID, "runNonce": nonce,
                                "canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
                                "createdAt": now.Add(-time.Minute).Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339),
                            })
                            if code != 200 || verifySig(resRaw)["status"] != "newly-reserved" {
                                panic(fmt.Sprintf("reserve failed: %d %s", code, string(resRaw)))
                            }
                            resSHA := sha256Hex(resRaw)
                            fmt.Println("RESERVE_VERIFIED=true")

                            code, accRaw := call(authCli, token, map[string]any{
                                "schemaVersion": 1, "action": "accept-run", "challenge": randHex(),
                                "runId": runID, "runNonce": nonce, "manifestSha256": manifestSHA, "reviewSha256": reviewSHA,
                                "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
                            })
                            if code != 200 || verifySig(accRaw)["claim"] != "newly-accepted" {
                                panic(fmt.Sprintf("accept failed: %d %s", code, string(accRaw)))
                            }
                            fmt.Println("ACCEPT_VERIFIED=true")

                            code, retryRaw := call(authCli, token, map[string]any{
                                "schemaVersion": 1, "action": "accept-run", "challenge": randHex(),
                                "runId": runID, "runNonce": nonce, "manifestSha256": manifestSHA, "reviewSha256": reviewSHA,
                                "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
                            })
                            if code != 200 || verifySig(retryRaw)["claim"] != "already-accepted" {
                                panic(fmt.Sprintf("idempotent retry failed: %d %s", code, string(retryRaw)))
                            }
                            code, badManRaw := call(authCli, token, map[string]any{
                                "schemaVersion": 1, "action": "accept-run", "challenge": randHex(),
                                "runId": runID, "runNonce": nonce, "manifestSha256": "9999999999999999999999999999999999999999999999999999999999999999", "reviewSha256": reviewSHA,
                                "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
                            })
                            if code != 200 || verifySig(badManRaw)["claim"] != "conflict" {
                                panic(fmt.Sprintf("changed manifest not rejected: %d %s", code, string(badManRaw)))
                            }
                            fmt.Println("DUPLICATE_AND_CHANGED_DIGEST_REJECTED=true")
                            return
                        }

                        code, lkRaw := call(authCli, token, map[string]any{"schemaVersion": 1, "action": "lookup-run", "runId": runID, "runNonce": nonce})
                        if code != 200 || verifySig(lkRaw)["state"] != "accepted" {
                            panic(fmt.Sprintf("post-restart lookup failed: %d %s", code, string(lkRaw)))
                        }
                        code, resOpRaw := call(authCli, token, map[string]any{"schemaVersion": 1, "action": "resolve-operation", "challenge": randHex(), "runId": runID, "runNonce": nonce})
                        resOp := verifySig(resOpRaw)
                        if code != 200 || resOp["state"] != "accepted" || resOp["manifestSha256"] != manifestSHA || resOp["reviewSha256"] != reviewSHA {
                            panic(fmt.Sprintf("post-restart resolve-operation failed: %d %s", code, string(resOpRaw)))
                        }
                        fmt.Println("RESTART_PERSISTENCE_AND_IDEMPOTENT_RESOLUTION_VERIFIED=true")
                    }
                    """
                ),
                encoding="utf-8",
            )
            driver_bin = work / "airgap-driver"
            subprocess.run(
                ["go", "build", "-trimpath", "-o", str(driver_bin), str(driver_src / "main.go")],
                env=build_env, check=True,
            )
            os.chmod(driver_bin, 0o755)

            # 3. Build a REAL OCI image for kordex-replay-registry offline, export to OCI archive,
            #    inspect with verify_m3_airgap_runtime.inspect_oci_archive, remove, and load offline!
            oci_ctx = work / "oci-build"
            oci_ctx.mkdir()
            shutil.copy2(replay_bin, oci_ctx / "kordex-replay-registry")
            (oci_ctx / "Containerfile").write_text(
                "FROM gcr.io/distroless/static-debian12:nonroot\n"
                "COPY kordex-replay-registry /kordex-replay-registry\n"
                "USER 65532:65532\n"
                "ENTRYPOINT [\"/kordex-replay-registry\"]\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["podman", "build", "--network=none", "--pull=never", "-t", tag, "-f", str(oci_ctx / "Containerfile"), str(oci_ctx)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            oci_archive = work / "kordex-replay-registry.oci.tar"
            save_res = subprocess.run(
                ["podman", "save", "--format", "oci-archive", "-o", str(oci_archive), tag],
                capture_output=True, text=True,
            )
            self.assertEqual(save_res.returncode, 0, msg=f"podman save failed: {save_res.stderr}")
            inspected = airgap.inspect_oci_archive(oci_archive)
            self.assertEqual(len(inspected), 1)
            only_meta = next(iter(inspected.values()))
            self.assertIn("linux/amd64", only_meta["platforms"])

            # Delete from local storage and prove genuine offline import from the OCI archive!
            subprocess.run(["podman", "rmi", "-f", tag], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["podman", "load", "-i", str(oci_archive)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

            # 4. Generate mTLS PKI, distinct keys, root-signed witness binding, and mandatory production floor.
            cfg_dir = work / "cfg"
            cfg_dir.mkdir(mode=0o755)
            # Generate CA + server + client certs.
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(cfg_dir / "ca.key"), "-out", str(cfg_dir / "ca.crt"),
                 "-days", "1", "-subj", "/CN=airgap-ca"], check=True, stderr=subprocess.DEVNULL,
            )
            (cfg_dir / "srv.ext").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
            subprocess.run(
                ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(cfg_dir / "server.key"), "-out", str(cfg_dir / "srv.csr"), "-subj", "/CN=localhost"],
                check=True, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(cfg_dir / "srv.csr"), "-CA", str(cfg_dir / "ca.crt"),
                 "-CAkey", str(cfg_dir / "ca.key"), "-CAcreateserial", "-out", str(cfg_dir / "server.crt"),
                 "-days", "1", "-extfile", str(cfg_dir / "srv.ext")], check=True, stderr=subprocess.DEVNULL,
            )
            (cfg_dir / "cli.ext").write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
            subprocess.run(
                ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(cfg_dir / "client.key"), "-out", str(cfg_dir / "cli.csr"), "-subj", "/CN=airgap-client"],
                check=True, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(cfg_dir / "cli.csr"), "-CA", str(cfg_dir / "ca.crt"),
                 "-CAkey", str(cfg_dir / "ca.key"), "-CAcreateserial", "-out", str(cfg_dir / "client.crt"),
                 "-days", "1", "-extfile", str(cfg_dir / "cli.ext")], check=True, stderr=subprocess.DEVNULL,
            )

            root_priv, root_pub, _, root_fp = _gen_ed25519(cfg_dir, "root")
            reg_priv, reg_pub, _, _ = _gen_ed25519(cfg_dir, "reg")
            cp_priv, cp_pub, _, cp_fp = _gen_ed25519(cfg_dir, "cp")
            wit_priv, wit_pub, _, wit_fp = _gen_ed25519(cfg_dir, "wit")
            # Normalize expected names for driver and container.
            shutil.copy2(root_pub, cfg_dir / "root.pub")
            shutil.copy2(reg_priv, cfg_dir / "reg.key")
            shutil.copy2(reg_pub, cfg_dir / "reg.pub")
            shutil.copy2(cp_priv, cfg_dir / "cp.key")
            shutil.copy2(cp_pub, cfg_dir / "cp.pub")
            shutil.copy2(wit_priv, cfg_dir / "wit.key")
            shutil.copy2(wit_pub, cfg_dir / "wit.pub")

            now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            binding_doc = {
                "schemaVersion": 1,
                "protocolVersion": "kordex-recovery-witness-binding-v1",
                "witnessId": "airgap-test-witness",
                "endpoint": "https://127.0.0.1:8449",
                "keyFingerprint": wit_fp,
                "authorityKeyFingerprint": cp_fp,
                "rootFingerprint": root_fp,
                "customerId": "airgap-customer",
                "authorityId": "airgap-replay-v1",
                "issuedAt": (now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (now + dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            }
            binding_bytes = customer_trust.canonical_json(binding_doc)
            (cfg_dir / "witness-binding.json").write_bytes(binding_bytes)
            (cfg_dir / "witness-binding.sig").write_bytes(_sign(root_priv, binding_bytes))
            (cfg_dir / "floors.json").write_text(json.dumps([{"namespace": "production", "minSequence": 0}]) + "\n", encoding="utf-8")
            (cfg_dir / "authorization-policy.json").write_text(
                json.dumps(
                    {
                        "airgap-client": {
                            "namespaces": ["production"],
                            "actions": ["reserve-run", "accept-run", "lookup-run", "resolve-operation"],
                        }
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )
            (cfg_dir / "token").write_text("kordex-airgap-netnone-token-0123456789\n", encoding="utf-8")
            (cfg_dir / "db.url").write_text("postgres://kordex:airgappass@127.0.0.1:5432/kordex_airgap?sslmode=disable\n", encoding="utf-8")
            # Projected-secret compatible read-only modes (0440 for secret files, 0444 for public files).
            for p in cfg_dir.iterdir():
                if p.name.endswith(".key") or p.name in ("token", "db.url"):
                    os.chmod(p, 0o440)
                else:
                    os.chmod(p, 0o444)

            # 5. Start Container 1 (postgres:17-alpine) strictly under --network=none + loopback witness!
            pg_init = work / "pg_init.sh"
            pg_init.write_text(
                "#!/bin/sh\nset -eu\n"
                "mkdir -p /tmp/pgdata /run/postgresql /tmp/witcfg\n"
                "cp /mnt/work/cfg/* /tmp/witcfg/\n"
                "chmod 0600 /tmp/witcfg/*.key /tmp/witcfg/token /tmp/witcfg/db.url\n"
                "chown -R postgres:postgres /tmp/pgdata /run/postgresql\n"
                "su -s /bin/sh postgres -c 'initdb -D /tmp/pgdata --auth=trust --username=kordex >/dev/null'\n"
                "su -s /bin/sh postgres -c 'pg_ctl -D /tmp/pgdata -l /tmp/pg.log -o \"-h 127.0.0.1 -p 5432\" start >/dev/null'\n"
                "su -s /bin/sh postgres -c 'createdb -h 127.0.0.1 -U kordex kordex_airgap'\n"
                "psql -h 127.0.0.1 -U kordex -d kordex_airgap -c \"ALTER USER kordex WITH PASSWORD 'airgappass';\" >/dev/null\n"
                "exec /mnt/work/airgap-driver --mode witness --dir /tmp/witcfg\n",
                encoding="utf-8",
            )
            os.chmod(pg_init, 0o755)
            subprocess.run(
                [
                    "podman", "run", "-d", "--name", pg_name, "--network=none",
                    "-v", f"{work}:/mnt/work:ro,z",
                    "--entrypoint", "/bin/sh",
                    "docker.io/library/postgres:17-alpine",
                    "/mnt/work/pg_init.sh",
                ],
                check=True, stdout=subprocess.DEVNULL,
            )
            for _ in range(60):
                r = subprocess.run(
                    ["podman", "exec", pg_name, "pg_isready", "-h", "127.0.0.1", "-U", "kordex", "-d", "kordex_airgap"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                if r.returncode == 0:
                    break
                time.sleep(0.25)
            else:
                self.fail("PostgreSQL inside --network=none did not become ready")

            # 6. Start Container 2: the REAL offline-loaded OCI image of kordex-replay-registry sharing --network=none!
            subprocess.run(
                [
                    "podman", "run", "-d", "--name", srv_name,
                    f"--network=container:{pg_name}",
                    "--user", "0:0",
                    "-v", f"{cfg_dir}:/etc/kordex:ro,z",
                    tag,
                    "--listen=127.0.0.1:8443",
                    "--probe-listen=127.0.0.1:8081",
                    "--database-url-file=/etc/kordex/db.url",
                    "--customer-id=airgap-customer",
                    "--registry-identity=airgap-replay-v1",
                    "--namespace=production",
                    "--signing-key-file=/etc/kordex/reg.key",
                    "--checkpoint-authority-key-file=/etc/kordex/cp.key",
                    "--production-root-pub-file=/etc/kordex/root.pub",
                    "--recovery-witness-binding-file=/etc/kordex/witness-binding.json",
                    "--recovery-witness-binding-signature-file=/etc/kordex/witness-binding.sig",
                    "--recovery-witness-public-key-file=/etc/kordex/wit.pub",
                    "--recovery-witness-ca-file=/etc/kordex/ca.crt",
                    "--recovery-witness-client-cert-file=/etc/kordex/client.crt",
                    "--recovery-witness-client-key-file=/etc/kordex/client.key",
                    "--recovery-floor-file=/etc/kordex/floors.json",
                    "--tls-cert-file=/etc/kordex/server.crt",
                    "--tls-key-file=/etc/kordex/server.key",
                    "--client-ca-file=/etc/kordex/ca.crt",
                    "--allowed-client-subjects=airgap-client",
                    "--authorization-policy-file=/etc/kordex/authorization-policy.json",
                    "--auth-token-file=/etc/kordex/token",
                    "--allow-projected-secret-key",
                ],
                check=True, stdout=subprocess.DEVNULL,
            )
            for _ in range(50):
                chk = subprocess.run(
                    ["podman", "exec", pg_name, "wget", "-q", "-O", "-", "http://127.0.0.1:8081/readyz"],
                    capture_output=True, text=True,
                )
                if chk.returncode == 0 and '"status":"ready"' in chk.stdout:
                    break
                time.sleep(0.2)
            else:
                srv_logs = subprocess.run(["podman", "logs", srv_name], capture_output=True, text=True)
                self.fail(f"imported kordex-replay-registry container not ready:\n{srv_logs.stdout}\n{srv_logs.stderr}")

            # 7. Execute authenticated reserve, accept, idempotent retry, and changed-digest rejection inside --network=none!
            ex1 = subprocess.run(
                ["podman", "exec", pg_name, "/mnt/work/airgap-driver", "--mode", "exercise", "--dir", "/tmp/witcfg"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("NETWORK_AND_DNS_DENIED=true", ex1.stdout)
            self.assertIn("RESERVE_VERIFIED=true", ex1.stdout)
            self.assertIn("ACCEPT_VERIFIED=true", ex1.stdout)
            self.assertIn("DUPLICATE_AND_CHANGED_DIGEST_REJECTED=true", ex1.stdout)

            # 8. Real restart of BOTH imported kordex-replay-registry container AND PostgreSQL 17 inside --network=none!
            subprocess.run(["podman", "restart", srv_name], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(
                ["podman", "exec", pg_name, "su", "-s", "/bin/sh", "postgres", "-c",
                 "pg_ctl -D /tmp/pgdata -l /tmp/pg.log -o '-h 127.0.0.1 -p 5432' restart >/dev/null"],
                check=True,
            )
            for _ in range(50):
                chk = subprocess.run(
                    ["podman", "exec", pg_name, "wget", "-q", "-O", "-", "http://127.0.0.1:8081/readyz"],
                    capture_output=True, text=True,
                )
                if chk.returncode == 0 and '"status":"ready"' in chk.stdout:
                    break
                time.sleep(0.2)
            else:
                self.fail("restarted kordex-replay-registry container did not return ready")

            ex2 = subprocess.run(
                ["podman", "exec", pg_name, "/mnt/work/airgap-driver", "--mode", "post-restart", "--dir", "/tmp/witcfg"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("RESTART_PERSISTENCE_AND_IDEMPOTENT_RESOLUTION_VERIFIED=true", ex2.stdout)


if __name__ == "__main__":
    unittest.main()
