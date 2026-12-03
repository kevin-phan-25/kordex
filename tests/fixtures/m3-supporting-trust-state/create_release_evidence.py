#!/usr/bin/env python3
"""Create explicitly synthetic evidence for offline supporting-image tests only."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from scripts import assemble_m3_release_evidence as release_evidence
from scripts import m3_supply_chain_verify as supply


def dsse(statement: dict) -> bytes:
    payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    envelope = {"dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                                "payload": base64.b64encode(payload).decode(),
                                "signatures": [{"sig": "TEST FIXTURE ONLY; NOT A SIGNATURE"}]}}
    return (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    raw_manifest = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}'
    digest = hashlib.sha256(raw_manifest).hexdigest()
    image_name = "ghcr.io/kevin-phan-25/kordex-trust-state"
    image_ref = f"{image_name}@sha256:{digest}"
    tag, commit = "v1.2.3", "a" * 40
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type": "library", "name": "test-only", "version": "1.0"}]}
    subject = [{"name": image_name, "digest": {"sha256": digest}}]
    sbom_statement = {"_type": "https://in-toto.io/Statement/v1", "subject": subject,
                      "predicateType": supply.CYCLONEDX_PREDICATE, "predicate": sbom}
    provenance_statement = {"_type": "https://in-toto.io/Statement/v1", "subject": subject,
        "predicateType": supply.SLSA_PREDICATE,
        "predicate": {"buildDefinition": {
            "buildType": "https://actions.github.io/buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"repository": supply.REPOSITORY,
                "ref": f"refs/tags/{tag}", "path": ".github/workflows/ci.yaml"}},
            "internalParameters": {"github": {"event_name": "workflow_dispatch",
                "runner_environment": "github-hosted", "repository_id": "12345", "repository_owner_id": "123"}},
            "resolvedDependencies": [
                {"uri": f"git+https://github.com/{supply.REPOSITORY}@refs/tags/{tag}",
                 "digest": {"gitCommit": commit}},
                {"uri": "oci://registry.example.test/base", "digest": {"sha256": "b" * 64}}]},
            "runDetails": {"builder": {"id": supply.EXPECTED_BUILDER_ID}}}}
    sbom_path, sbom_bundle, provenance_bundle = out / "sbom.json", out / "sbom.bundle", out / "provenance.bundle"
    sbom_path.write_text(json.dumps(sbom, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    sbom_bundle.write_bytes(dsse(sbom_statement))
    provenance_bundle.write_bytes(dsse(provenance_statement))
    evidence = out / "evidence"
    release_evidence.component_command(argparse.Namespace(
        component="trust-state", image_reference=image_ref, sbom=sbom_path,
        sbom_bundle=sbom_bundle, provenance_bundle=provenance_bundle,
        source_ref=f"refs/tags/{tag}", source_commit=commit, release_tag=tag,
        run_id="4321", run_attempt="1", output_dir=evidence))
    (out / "trusted-root.jsonl").write_text('{"fixture":"test-only root; not production trust"}\n', encoding="utf-8")
    (out / "raw-manifest.json").write_bytes(raw_manifest)
    (out / "sbom-statement.json").write_text(json.dumps(sbom_statement), encoding="utf-8")
    (out / "provenance-statement.json").write_text(json.dumps(provenance_statement), encoding="utf-8")
    print(hashlib.sha256((out / "trusted-root.jsonl").read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
