from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts import assemble_m3_release_evidence as release_evidence
from scripts import m3_supply_chain_verify as supply
from scripts.prepare_offline_supporting_image import SupportingImageError, prepare


class SupportingTrustStateOfflineImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="kordex-support-image-test-")
        self.root = Path(self.temp.name)
        self.manifest_raw = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}'
        self.image_ref = "ghcr.io/kevin-phan-25/kordex-trust-state@sha256:" + hashlib.sha256(self.manifest_raw).hexdigest()
        self.source_commit = "a" * 40
        self.tag = "v1.2.3"
        self.sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                     "components": [{"type": "library", "name": "openssl", "version": "3.0.2"}]}
        subject = [{"name": self.image_ref.split("@", 1)[0], "digest": {"sha256": self.image_ref.split(":")[-1]}}]
        self.sbom_statement = {"_type": "https://in-toto.io/Statement/v1", "subject": subject,
                               "predicateType": supply.CYCLONEDX_PREDICATE, "predicate": self.sbom}
        source_uri = f"git+https://github.com/{supply.REPOSITORY}@refs/tags/{self.tag}"
        self.provenance_statement = {
            "_type": "https://in-toto.io/Statement/v1", "subject": subject,
            "predicateType": supply.SLSA_PREDICATE,
            "predicate": {"buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                "externalParameters": {"workflow": {"repository": supply.REPOSITORY,
                    "ref": f"refs/tags/{self.tag}", "path": ".github/workflows/ci.yaml"}},
                "internalParameters": {"github": {"event_name": "workflow_dispatch",
                    "runner_environment": "github-hosted", "repository_id": "12345", "repository_owner_id": "123"}},
                "resolvedDependencies": [{"uri": source_uri, "digest": {"gitCommit": self.source_commit}},
                    {"uri": "oci://registry.example/base", "digest": {"sha256": "b" * 64}}]},
                "runDetails": {"builder": {"id": supply.EXPECTED_BUILDER_ID}}}}
        self.evidence_dir = self.root / "release-evidence"
        sbom_file = self.root / "trust-state.cdx.json"
        sbom_file.write_text(json.dumps(self.sbom, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        sbom_bundle = self.root / "sbom.bundle.jsonl"
        sbom_bundle.write_text(self._dsse(self.sbom_statement), encoding="utf-8")
        provenance_bundle = self.root / "provenance.bundle.jsonl"
        provenance_bundle.write_text(self._dsse(self.provenance_statement), encoding="utf-8")
        release_evidence.component_command(argparse.Namespace(
            component="trust-state", image_reference=self.image_ref, sbom=sbom_file,
            sbom_bundle=sbom_bundle, provenance_bundle=provenance_bundle,
            source_ref=f"refs/tags/{self.tag}", source_commit=self.source_commit,
            release_tag=self.tag, run_id="4321", run_attempt="1", output_dir=self.evidence_dir))
        self.trusted_root = self.root / "trusted-root.jsonl"
        self.trusted_root.write_text('{"fixture":"test-only root"}\n', encoding="utf-8")
        self.trusted_digest = hashlib.sha256(self.trusted_root.read_bytes()).hexdigest()
        self.output = self.root / "bundle/images/supporting/trust-state"
        self.output.parent.mkdir(parents=True)
        self.bad_attestation = False
        self.bad_archive = False
        self.bad_image_signature = False
        self.fail_image_signature = False
        self.commands = []

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _dsse(self, statement: dict) -> str:
        payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
        return json.dumps({"dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(payload).decode(), "signatures": [{"sig": "fixture-only"}]}}) + "\n"

    def _run(self, command, **kwargs):
        command = list(command)
        self.commands.append(command)
        if command[0] == "gh":
            predicate = command[command.index("--predicate-type") + 1]
            statement = self.sbom_statement if predicate == supply.CYCLONEDX_PREDICATE else self.provenance_statement
            if self.bad_attestation:
                statement = dict(statement, subject=[{"name": self.image_ref.split("@", 1)[0], "digest": {"sha256": "0" * 64}}])
            response = [{"verificationResult": {"statement": statement,
                "signature": {"certificate": {"issuer": supply.GH_OIDC_ISSUER}},
                "verifiedTimestamps": [{"timestamp": dt.datetime.now(dt.timezone.utc).isoformat()}]}}]
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(response), stderr="")
        if command[0] == "cosign":
            if self.fail_image_signature:
                raise subprocess.CalledProcessError(1, command, stderr=b"fixture signature rejection")
            image_ref = command[-1]
            identity = command[command.index("--certificate-identity") + 1]
            if self.bad_image_signature:
                image_ref = image_ref.rsplit(":", 1)[0] + ":" + "0" * 64
            response = [{"critical": {
                "identity": {"docker-reference": image_ref.split("@", 1)[0]},
                "image": {"docker-manifest-digest": image_ref.split("@", 1)[1]},
            }, "testOnlyCertificateIdentity": identity}]
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(response), stderr="")
        if command[0] == "skopeo" and command[1] == "copy":
            archive_spec = command[-1].removeprefix("oci-archive:")
            archive_path = archive_spec.rsplit(":", 1)[0]
            Path(archive_path).write_bytes(b"test-only OCI archive fixture")
            return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
        if command[0] == "skopeo" and command[1:3] == ["inspect", "--raw"]:
            raw = self.manifest_raw + (b"-changed" if self.bad_archive else b"")
            return subprocess.CompletedProcess(command, 0, stdout=raw, stderr=b"")
        raise AssertionError(f"unexpected tool invocation: {command}")

    def test_stages_digest_bound_image_and_cryptographically_verified_evidence(self) -> None:
        result = prepare(self.evidence_dir, self.trusted_root, self.trusted_digest, self.output, run=self._run)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["component"], "trust-state")
        self.assertEqual(result["imageReference"], self.image_ref)
        self.assertEqual(result["imageSignature"]["status"], "VERIFIED")
        self.assertEqual(result["imageSignature"]["identity"],
                         f"https://github.com/{supply.REPOSITORY}/.github/workflows/ci.yaml@refs/tags/{self.tag}")
        signature_command = next(command for command in self.commands if command[0] == "cosign")
        self.assertIn("--trusted-root", signature_command)
        self.assertEqual(signature_command[signature_command.index("--certificate-oidc-issuer") + 1],
                         "https://token.actions.githubusercontent.com")
        self.assertEqual(signature_command[-1], self.image_ref)
        self.assertTrue((self.output / "trust-state.oci.tar").is_file())
        self.assertTrue((self.output / "evidence/trust-state.provenance.bundle.jsonl").is_file())
        self.assertEqual(hashlib.sha256((self.output / "sigstore-trusted-root.jsonl").read_bytes()).hexdigest(), self.trusted_digest)

    def test_rejects_attestation_subject_mismatch_before_image_export(self) -> None:
        self.bad_attestation = True
        with self.assertRaisesRegex(SupportingImageError, "cryptographic verification failed"):
            prepare(self.evidence_dir, self.trusted_root, self.trusted_digest, self.output, run=self._run)
        self.assertFalse(self.output.exists())

    def test_rejects_archive_manifest_digest_mismatch(self) -> None:
        self.bad_archive = True
        with self.assertRaisesRegex(SupportingImageError, "archive manifest digest"):
            prepare(self.evidence_dir, self.trusted_root, self.trusted_digest, self.output, run=self._run)
        self.assertFalse(self.output.exists())

    def test_rejects_image_signature_subject_mismatch(self) -> None:
        self.bad_image_signature = True
        with self.assertRaisesRegex(SupportingImageError, "cosign verified output"):
            prepare(self.evidence_dir, self.trusted_root, self.trusted_digest, self.output, run=self._run)
        self.assertFalse(self.output.exists())

    def test_rejects_invalid_image_signature(self) -> None:
        self.fail_image_signature = True
        with self.assertRaisesRegex(SupportingImageError, "cosign could not verify"):
            prepare(self.evidence_dir, self.trusted_root, self.trusted_digest, self.output, run=self._run)
        self.assertFalse(self.output.exists())

    def test_rejects_changed_evidence_checksum(self) -> None:
        with (self.evidence_dir / "trust-state.cdx.json").open("a", encoding="utf-8") as stream:
            stream.write(" ")
        with self.assertRaises(SupportingImageError):
            prepare(self.evidence_dir, self.trusted_root, self.trusted_digest, self.output, run=self._run)
        self.assertFalse(self.output.exists())

    def test_rejects_unpinned_trust_root(self) -> None:
        with self.assertRaisesRegex(SupportingImageError, "trusted root digest"):
            prepare(self.evidence_dir, self.trusted_root, "0" * 64, self.output, run=self._run)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
