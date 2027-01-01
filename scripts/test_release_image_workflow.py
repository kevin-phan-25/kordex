from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/ci.yaml"
RELEASE_JOB = "  release-images:\n"
ACTION_REF = re.compile(r"^\s+uses:\s+([^\s]+)\s*$", re.MULTILINE)
ALL_ACTION_REFS = re.compile(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)")
SHA_PIN = re.compile(r"^[^@]+@[0-9a-f]{40}$")


class ReleaseImageWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        if RELEASE_JOB not in workflow:
            raise AssertionError("release-images job is missing")
        cls.workflow = workflow
        cls.release = workflow.split(RELEASE_JOB, maxsplit=1)[1]

    def test_release_is_manual_tag_dispatch_with_second_explicit_gate(self) -> None:
        self.assertIn("  workflow_dispatch:\n", self.workflow)
        self.assertIn("      publish_images:\n", self.workflow)
        self.assertIn(
            "        description: Explicitly authorize publishing six M3 images, supplemental agent-relay, and the supporting trust-state service\n",
            self.workflow,
        )
        self.assertIn("        type: boolean\n", self.workflow)
        self.assertIn("        default: false\n", self.workflow)
        self.assertRegex(
            self.release.split("    needs:\n", maxsplit=1)[0],
            r"if: github\.event_name == 'workflow_dispatch' && inputs\.publish_images == true && startsWith\(github\.ref, 'refs/tags/v'\)",
        )
        self.assertIn('[[ "$GITHUB_REF" == "refs/tags/$RELEASE_TAG" ]]', self.release)
        self.assertIn('[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]', self.release)
        self.assertIn(r"^v[0-9]+\.[0-9]+\.[0-9]+$", self.release)

    def test_runtime_image_evaluation_is_non_publishing_and_covers_both_platforms(self) -> None:
        marker = "  multiarch-runtime-evaluation:\n"
        self.assertIn(marker, self.workflow)
        evaluation = self.workflow.split(marker, maxsplit=1)[1].split("\n  release-images:\n", maxsplit=1)[0]
        for component in ("postgres", "ansible-ee"):
            for platform, arch in (("linux/amd64", "amd64"), ("linux/arm64", "arm64")):
                with self.subTest(component=component, platform=platform):
                    self.assertIn(f"- component: {component}\n            platform: {platform}\n            arch: {arch}", evaluation)
        self.assertIn("permissions:\n      contents: read", evaluation)
        self.assertNotIn("packages: write", evaluation)
        self.assertNotIn("id-token: write", evaluation)
        self.assertIn("push: false", evaluation)
        self.assertIn("load: true", evaluation)
        self.assertIn("BUILD_METADATA: ${{ steps.build.outputs.metadata }}", evaluation)
        self.assertIn('descriptor.get("platform")', evaluation)
        self.assertIn('original_config != imported_config', evaluation)
        self.assertNotIn("metadata-file:", evaluation)
        self.assertNotIn("provenance: mode=max", evaluation)
        self.assertIn("severity: HIGH,CRITICAL", evaluation)
        self.assertIn("format: cyclonedx", evaluation)
        self.assertIn("output: kordex-${{ matrix.component }}-${{ matrix.arch }}.cdx.json", evaluation)
        self.assertNotIn("matrix.platform }}.cdx.json", evaluation)
        self.assertIn(
            "python3 -m pip install --disable-pip-version-check jsonschema==4.23.0 referencing==0.35.1",
            evaluation,
        )
        self.assertLess(
            evaluation.index("Install pinned SBOM schema validator dependencies"),
            evaluation.index("Validate SBOM and bind it to the source and platform image"),
        )
        self.assertIn("scripts/test_postgres_runtime_image.py", evaluation)
        self.assertIn("scripts/test_ansible_ee_runtime_container.py", evaluation)
        self.assertIn("--arch \"${{ matrix.platform == 'linux/arm64' && 'arm64' || 'amd64' }}\"", evaluation)
        self.assertIn("docker save", evaluation)
        self.assertIn("docker load", evaluation)

    def test_all_ci_jobs_install_pinned_sbom_validator_dependencies(self) -> None:
        for job, next_job, validator in (
            ("container", "multiarch-runtime-evaluation", "Validate SBOM structure and package inventory"),
            ("multiarch-runtime-evaluation", "release-images", "Validate SBOM and bind it to the source and platform image"),
            ("release-images", "assemble-m3-release-evidence", "Validate release SBOM"),
        ):
            section = self.workflow.split(f"  {job}:\n", maxsplit=1)[1].split(f"\n  {next_job}:\n", maxsplit=1)[0]
            with self.subTest(job=job):
                self.assertIn("Install pinned SBOM schema validator dependencies", section)
                self.assertIn(
                    "python3 -m pip install --disable-pip-version-check jsonschema==4.23.0 referencing==0.35.1",
                    section,
                )
                self.assertLess(section.index("Install pinned SBOM schema validator dependencies"), section.index(validator))

    def test_release_waits_for_all_current_ci_jobs(self) -> None:
        required = (
            "terraform-self-managed-lab",
            "ansible-ee-contract",
            "offline-oci-podman",
            "go",
            "container",
            "multiarch-runtime-evaluation",
            "dashboard",
            "envtest",
            "helm",
            "kustomize",
            "kind-registration",
            "trust-state-postgres-integration",
        )
        needs = self.release.split("    runs-on:", maxsplit=1)[0]
        for job in required:
            with self.subTest(job=job):
                self.assertRegex(needs, rf"(?m)^      - {re.escape(job)}$")

    def test_required_postgres_trust_state_integration_gate_cannot_skip(self) -> None:
        integration = self.workflow.split("  trust-state-postgres-integration:\n", maxsplit=1)[1]
        integration = integration.split("\n  container:\n", maxsplit=1)[0]
        self.assertIn("name: Trust-state PostgreSQL integration (required)", integration)
        self.assertIn("image: mirror.gcr.io/library/postgres@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428", integration)
        self.assertIn("KORDEX_TEST_DATABASE_URL:", integration)
        self.assertIn("go test -C control-plane -json -race -count=1", integration)
        self.assertIn('required = "TestPostgresEndToEndProtocolV2"', integration)
        self.assertIn("tests.infrastructure.test_m3_reference_trust_state_e2e", integration)
        self.assertIn("grep -q 'test_installed_wheel_conformance_and_production_flow_against_real_go_and_postgres .* ok'", integration)

    def test_release_scans_and_attests_the_candidate_digest_before_tagging(self) -> None:
        digest_ref = "${{ env.IMAGE }}@${{ steps.build.outputs.digest }}"
        self.assertGreaterEqual(self.release.count(digest_ref), 2)
        self.assertGreaterEqual(self.release.count("subject-digest: ${{ steps.build.outputs.digest }}"), 2)
        self.assertIn("severity: HIGH,CRITICAL", self.release)
        self.assertIn("sbom-path: kordex-${{ matrix.component }}-${{ inputs.release_tag }}.cdx.json", self.release)
        self.assertIn('cosign sign --yes "$IMAGE@${{ steps.build.outputs.digest }}"', self.release)
        self.assertIn('docker buildx imagetools create \\\n', self.release)
        self.assertIn("published version tag does not resolve to the scanned and signed manifest digest", self.release)
        self.assertGreaterEqual(self.release.count("could not safely determine"), 2)
        self.assertIn("component: [control-plane, agent, operator, dashboard, ansible-ee, postgres, agent-relay, trust-state, replay-registry]", self.release)
        self.assertIn("integrations/Containerfile.agent-relay", self.release)
        self.assertIn("integrations/ansible-ee/Containerfile", self.release)
        self.assertIn("integrations/postgres/Containerfile", self.release)
        self.assertIn("scripts/prepare-release-image-build-args.sh", self.release)
        self.assertIn("KORDEX_ANSIBLE_EE_BASE", self.release)
        self.assertIn("KORDEX_POSTGRES_BASE", self.release)
        self.assertLess(self.release.index("Scan exact candidate digest"), self.release.index("Publish the release version tag by verified digest"))
        self.assertLess(self.release.index("Sign exact release image digest"), self.release.index("Publish the release version tag by verified digest"))

    def test_each_component_retains_the_exact_preflight_attestation_bundle_format(self) -> None:
        self.assertIn("id: provenance-attestation", self.release)
        self.assertIn("id: sbom-attestation", self.release)
        self.assertIn("steps.sbom-attestation.outputs.bundle-path", self.release)
        self.assertIn("steps.provenance-attestation.outputs.bundle-path", self.release)
        self.assertIn("scripts/assemble_m3_release_evidence.py component", self.release)
        self.assertIn("{component}.sbom.bundle.jsonl", (ROOT / "scripts/assemble_m3_release_evidence.py").read_text())
        self.assertIn("{component}.provenance.bundle.jsonl", (ROOT / "scripts/assemble_m3_release_evidence.py").read_text())
        self.assertIn("image-reference.txt", (ROOT / "scripts/assemble_m3_release_evidence.py").read_text())
        intake = (ROOT / "docs/m3-artifact-intake.md").read_text()
        self.assertIn("/artifacts/kordex-m3-six-image/components/agent/agent.cdx.json", intake)
        self.assertIn("/artifacts/kordex-m3-six-image/components/postgres/postgres.provenance.bundle.jsonl", intake)
        self.assertIn("retention-days: 90", self.release)
        self.assertIn("if-no-files-found: error", self.release)

    def test_hosted_release_only_packages_verification_inputs_and_never_signs_lock(self) -> None:
        self.assertIn("  assemble-m3-release-evidence:\n", self.release)
        signer = self.release.split("  assemble-m3-release-evidence:\n", maxsplit=1)[1]
        self.assertRegex(
            signer.split("    needs:", maxsplit=1)[0],
            r"if: github\.event_name == 'workflow_dispatch' && inputs\.publish_images == true && startsWith\(github\.ref, 'refs/tags/v'\)",
        )
        self.assertIn("needs: [release-images]", signer)
        self.assertIn("      actions: read\n      contents: read", signer)
        self.assertNotIn("packages: write", signer)
        self.assertNotIn("id-token: write", signer)
        self.assertNotIn("attestations: write", signer)
        self.assertNotIn("KORDEX_RELEASE_PRIVATE_KEY", self.release)
        self.assertNotIn("KORDEX_RELEASE_PUBLIC_KEY", self.release)
        self.assertNotIn("kordex-m3-release-signing", self.release)
        self.assertNotIn("assemble_m3_release_evidence.py assemble", signer)
        self.assertIn("Package verification-ready evidence without signing", signer)
        self.assertIn('"cryptographicVerification": "NOT RUN"', signer)
        self.assertIn('"releaseLockCandidate": "NOT PRODUCED"', signer)
        self.assertIn('"signature": "NOT PRODUCED"', signer)
        self.assertNotIn("actions/checkout", signer)
        normal_ci = self.workflow.split("  container:\n", maxsplit=1)[1].split("\n  dashboard:", maxsplit=1)[0]
        self.assertNotIn("kordex-m3-release-signing", normal_ci)
        self.assertNotIn("KORDEX_RELEASE_PRIVATE_KEY", normal_ci)
        self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", self.release)
        self.assertIn("exact six M3 component evidence sets are required", signer)
        self.assertIn("component evidence contains a symbolic link", signer)
        self.assertIn("component evidence must contain only regular files", signer)
        self.assertIn("SHA256SUMS", signer)
        self.assertGreaterEqual(self.release.count("retention-days: 90"), 2)
        self.assertIn("kordex-m3-six-image-release-${{ inputs.release_tag }}-${{ github.run_id }}-${{ github.run_attempt }}", self.release)

    def test_release_actions_are_pinned_to_full_commit_shas(self) -> None:
        for action in ACTION_REF.findall(self.release):
            with self.subTest(action=action):
                self.assertRegex(action, SHA_PIN)

    def test_every_workflow_action_is_pinned_to_a_full_commit_sha(self) -> None:
        for action in ALL_ACTION_REFS.findall(self.workflow):
            with self.subTest(action=action):
                self.assertRegex(action, SHA_PIN)

    def test_exact_six_m3_images_are_in_the_attested_release_matrix(self) -> None:
        required = {"control-plane", "agent", "operator", "dashboard", "ansible-ee", "postgres"}
        matrix = re.search(r"(?m)^\s+component: \[([^]]+)\]$", self.release)
        self.assertIsNotNone(matrix)
        components = set(matrix.group(1).replace(" ", "").split(","))
        self.assertTrue(required.issubset(components))
        self.assertEqual(components - required, {"agent-relay", "trust-state", "replay-registry"})

    def test_ci_container_job_builds_each_locked_component_with_its_real_context(self) -> None:
        container = self.workflow.split("  container:\n", maxsplit=1)[1].split("\n  dashboard:", maxsplit=1)[0]
        self.assertIn("component: [control-plane, agent, operator, dashboard, ansible-ee, postgres, agent-relay, trust-state, replay-registry]", container)
        self.assertIn("scripts/prepare-release-image-build-args.sh", container)
        self.assertIn("vars.KORDEX_ANSIBLE_EE_BASE", container)
        self.assertIn("vars.KORDEX_POSTGRES_BASE", container)
        self.assertIn("ansible-ee) file=integrations/ansible-ee/Containerfile; context=integrations/ansible-ee", container)
        self.assertIn("postgres) file=integrations/postgres/Containerfile; context=integrations/postgres", container)
        self.assertIn("control-plane/Dockerfile.trust-state", container)
        self.assertIn("control-plane/Dockerfile.replay-registry", container)
        self.assertIn('docker buildx build --load "${build_args[@]}"', container)

    def test_root_build_context_excludes_private_enterprise_worktrees(self) -> None:
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        exclusions = {
            line.strip().lstrip("/").rstrip("/")
            for line in dockerignore.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        self.assertTrue({".worktrees", "commercial/enterprise", "enterprise"}.issubset(exclusions))
        container = self.workflow.split("  container:\n", maxsplit=1)[1].split("\n  dashboard:", maxsplit=1)[0]
        self.assertIn("context=.", container)

    def test_github_container_pull_paths_use_the_digest_pinned_public_cache(self) -> None:
        workflow = self.workflow
        self.assertIn("image: mirror.gcr.io/library/registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373", workflow)
        self.assertGreaterEqual(workflow.count("image: mirror.gcr.io/library/postgres@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428"), 4)
        self.assertIn("mirror.gcr.io/kindest/node@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5", workflow)
        quickstart = workflow.split("  quickstart-customer-journey:\n", maxsplit=1)[1].split(
            "\n  alpine-busybox-arm64-source:", maxsplit=1,
        )[0]
        self.assertIn('[registry."docker.io"]', quickstart)
        self.assertIn('mirrors = ["mirror.gcr.io"]', quickstart)
        parsed = yaml.safe_load(workflow)
        buildx_steps = [
            step
            for job in parsed.get("jobs", {}).values()
            for step in job.get("steps", [])
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("docker/setup-buildx-action@")
        ]
        self.assertGreaterEqual(len(buildx_steps), 4)
        self.assertEqual(workflow.count('mirrors = ["mirror.gcr.io"]'), len(buildx_steps))
        for step in buildx_steps:
            with self.subTest(buildx=step.get("uses")):
                self.assertIn('mirrors = ["mirror.gcr.io"]',
                              step.get("with", {}).get("buildkitd-config-inline", ""))
                self.assertIn("image=mirror.gcr.io/moby/buildkit@sha256:",
                              step.get("with", {}).get("driver-opts", ""))
        self.assertNotIn("image: postgres:17-alpine", workflow)
        self.assertNotIn("image: registry:2", workflow)

    def test_quickstart_kind_preload_preserves_supporting_image_digest_references(self) -> None:
        quickstart = self.workflow.split("  quickstart-customer-journey:\n", maxsplit=1)[1].split(
            "\n  kind-registration:\n", maxsplit=1,
        )[0]
        self.assertIn('docker tag "$image" "$tag"', quickstart)
        self.assertIn('ctr --namespace k8s.io images tag --force "$tag" "$image"', quickstart)
        self.assertIn('crictl inspecti "$image" >/dev/null', quickstart)

    def test_ansible_ee_base_build_arg_is_redeclared_after_from(self) -> None:
        containerfile = (ROOT / "integrations/ansible-ee/Containerfile").read_text(encoding="utf-8")
        lines = [line.strip() for line in containerfile.splitlines()]
        from_index = next(i for i, line in enumerate(lines) if line.startswith("FROM "))
        self.assertIn("ARG KORDEX_EE_BASE", lines[from_index + 1:])
        self.assertIn("ARG KORDEX_REQUIREMENTS_SHA256", lines[from_index + 1:])

    def test_ansible_runtime_dependencies_are_hash_locked_and_arch_scoped(self) -> None:
        containerfile = (ROOT / "integrations/ansible-ee/Containerfile").read_text(encoding="utf-8")
        requirements = (ROOT / "integrations/ansible-ee/requirements.lock").read_text(encoding="utf-8")
        self.assertIn("ansible-core==2.21.7", requirements)
        self.assertNotIn("setuptools==84.2.1", requirements)
        self.assertNotIn("import setuptools; assert", containerfile)
        self.assertIn("--require-hashes", containerfile)
        self.assertIn("apk-packages-amd64.lock", containerfile)
        self.assertIn("apk-packages-arm64.lock", containerfile)
        self.assertIn("apk add --no-network", containerfile)
        self.assertIn('done < /tmp/kordex-apks/lock.tsv;', containerfile)
        self.assertIn('https://dl-cdn.alpinelinux.org/alpine/v3.25/main/', containerfile)
        self.assertIn("USER 1000:1000", containerfile)

    def test_arm64_busybox_uses_a_signed_pinned_source_build(self) -> None:
        source_lock = (ROOT / "integrations/alpine-busybox/source.lock").read_text(encoding="utf-8")
        builder = (ROOT / "scripts/build_alpine_busybox_arm64.sh").read_text(encoding="utf-8")
        self.assertIn("APORTS_COMMIT=6237f7c2daa1e39a746a51cc3901a4545d61e3a5", source_lock)
        self.assertIn("APORTS_REPOSITORY=https://github.com/alpinelinux/aports.git", source_lock)
        self.assertIn("APKBUILD_SHA256=2e0465297d357519f43ce1ee3466eb9c94a96ae7a0c082c457ab8d3c35490e41", source_lock)
        self.assertIn("BUILDER_IMAGE=docker.io/alpinelinux/build-base@sha256:1690349cce6b2336080dc06516ecc148d24b5104861c20f999fdc4e78879ddda", source_lock)
        self.assertIn("abuild-keygen -a -i -n", builder)
        self.assertIn("abuild -r", builder)
        self.assertIn("sha256sum -c SHA256SUMS", builder)
        self.assertIn("native AArch64 host", builder)
        self.assertIn("busybox-binsh) printf '%s\\n' \"$metadata\" | grep -Fx 'arch = noarch'", builder)
        for component in ("postgres", "ansible-ee"):
            lock = (ROOT / f"integrations/{component}/apk-packages-arm64.lock").read_text(encoding="utf-8")
            for package in ("busybox ", "busybox-binsh ", "ssl_client "):
                self.assertNotIn(package, lock)
            containerfile = (ROOT / f"integrations/{component}/Containerfile").read_text(encoding="utf-8")
            self.assertIn("COPY arm64-apks/ /tmp/kordex-arm64-apks/", containerfile)
            self.assertIn("busybox-1.38.0-r13.apk", containerfile)
            self.assertIn("apk add --no-network", containerfile)
        evaluation = self.workflow.split("  multiarch-runtime-evaluation:\n", maxsplit=1)[1].split("\n  release-images:\n", maxsplit=1)[0]
        release = self.release
        source_job = self.workflow.split("  alpine-busybox-arm64-source:\n", maxsplit=1)[1].split("\n  release-images:\n", maxsplit=1)[0]
        self.assertIn("matrix.arch == 'arm64' && 'ubuntu-24.04-arm'", evaluation)
        self.assertIn("scripts/build_alpine_busybox_arm64.sh", evaluation)
        self.assertIn("matrix.component == 'postgres' || matrix.component == 'ansible-ee'", release)
        self.assertIn("scripts/build_alpine_busybox_arm64.sh", source_job)
        self.assertIn('git clone --filter=blob:none --no-checkout "$APORTS_REPOSITORY"', builder)
        self.assertIn("contents: read", source_job)
        self.assertIn("packages: write", release)
        self.assertIn("actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093", release)
        self.assertIn("alpine-busybox-arm64-source", release)
        builder = (ROOT / "scripts/build_alpine_busybox_arm64.sh").read_text(encoding="utf-8")
        self.assertIn("docker run --rm --interactive --pull=always --platform linux/arm64", builder)
        self.assertIn("<<'BUILDER'", builder)

    def test_x86_64_busybox_runtime_locks_include_the_security_fixed_release(self) -> None:
        for path in (
            ROOT / "integrations/ansible-ee/apk-packages-amd64.lock",
            ROOT / "integrations/postgres/apk-packages-amd64.lock",
        ):
            entries = {
                fields[0]: fields[1]
                for line in path.read_text(encoding="utf-8").splitlines()
                if (fields := line.split())
            }
            with self.subTest(path=path):
                for package in ("busybox", "busybox-binsh", "ssl_client"):
                    self.assertEqual(entries[package], "1.38.0-r13")

    def test_ansible_ee_vex_is_limited_to_the_pip_vendor_metadata_finding(self) -> None:
        vex = json.loads((ROOT / "integrations/ansible-ee/ansible-ee.openvex.json").read_text(encoding="utf-8"))
        statement = next(
            item for item in vex["statements"]
            if item["vulnerability"]["name"] == "CVE-2025-47273"
        )
        self.assertEqual(statement["products"], [{"@id": "pkg:pypi/setuptools@70.3.0"}])
        self.assertEqual(statement["status"], "not_affected")
        self.assertEqual(statement["justification"], "vulnerable_code_not_present")
        self.assertIn("setuptools/package_index.py", statement["impact_statement"])
        self.assertNotIn("pkg:pypi/setuptools@84.2.1", json.dumps(statement))

    def test_ansible_runtime_locks_pin_fixed_sqlite_for_both_architectures(self) -> None:
        expected = {
            "amd64": "sqlite-libs 3.54.1-r2 81474c3a0f78efab97c95c3043e6fe6db4248fc5d4fac37a98c57603731b112d",
            "arm64": "sqlite-libs 3.54.1-r2 29bcaa0def7dc8d9ccce1f0c69e6a89bf2ef5ea036b814400715a4b3e8fcb948",
        }
        for architecture in ("amd64", "arm64"):
            lock = (ROOT / f"integrations/ansible-ee/apk-packages-{architecture}.lock").read_text(
                encoding="utf-8")
            sqlite_lines = [line for line in lock.splitlines() if line.startswith("sqlite-libs ")]
            self.assertEqual(len(sqlite_lines), 1, architecture)
            self.assertEqual(sqlite_lines[0], expected[architecture])

    def test_ansible_runtime_locks_pin_krb5_transitive_libraries_for_both_architectures(self) -> None:
        for architecture in ("amd64", "arm64"):
            lock = (ROOT / f"integrations/ansible-ee/apk-packages-{architecture}.lock").read_text(
                encoding="utf-8")
            for package, version in (
                ("krb5-conf", "1.0-r2"), ("keyutils-libs", "1.6.3-r4"),
                ("libcom_err", "1.47.4-r0"), ("libverto", "0.3.2-r2"),
            ):
                with self.subTest(architecture=architecture, package=package):
                    matches = [line for line in lock.splitlines() if line.startswith(package + " ")]
                    self.assertEqual(len(matches), 1)
                    self.assertRegex(matches[0], rf"^{re.escape(package)} {re.escape(version)} [a-f0-9]{{64}}$")

    def test_ansible_runtime_locks_pin_available_signed_krb5_packages(self) -> None:
        expected = {
            "amd64": "krb5-libs 1.22.5-r0 983c76541fd9f466a2c37685e3b0c6214c5646284cfbfcb66a02e149ea87875b",
            "arm64": "krb5-libs 1.22.5-r0 cd05d0c7b30814471f604e57a1beeec1a15a6021e078e670d30aef75550b340f",
        }
        for architecture, package_lock in expected.items():
            lock = (ROOT / f"integrations/ansible-ee/apk-packages-{architecture}.lock").read_text(
                encoding="utf-8")
            with self.subTest(architecture=architecture):
                self.assertEqual(
                    next(line for line in lock.splitlines() if line.startswith("krb5-libs ")),
                    package_lock,
                )

    def test_arm64_ansible_runtime_lock_pins_fixed_sqlite_package(self) -> None:
        lock = (ROOT / "integrations/ansible-ee/apk-packages-arm64.lock").read_text(encoding="utf-8")
        self.assertIn(
            "sqlite-libs 3.54.1-r2 29bcaa0def7dc8d9ccce1f0c69e6a89bf2ef5ea036b814400715a4b3e8fcb948",
            lock.splitlines(),
        )

    def test_supporting_trust_state_release_evidence_is_separate_from_six_image_package(self) -> None:
        component_source = (ROOT / "scripts/assemble_m3_release_evidence.py").read_text()
        self.assertIn('SUPPORTING_COMPONENTS = ("trust-state", "replay-registry")', component_source)
        self.assertIn("control-plane/Dockerfile.trust-state", self.release)
        self.assertIn("control-plane/Dockerfile.replay-registry", self.release)
        self.assertIn("kordex-supporting-image-evidence-{0}", self.release)
        self.assertIn("pattern: kordex-m3-image-evidence-*", self.release)
        assembler = self.release.split("  assemble-m3-release-evidence:\n", maxsplit=1)[1]
        self.assertIn("pattern: kordex-supporting-image-evidence-trust-state-", assembler)
        self.assertIn("path: release-evidence-supporting-inputs", assembler)
        self.assertIn("Package supporting trust-state evidence separately", assembler)
        self.assertIn('"cryptographicVerification": "NOT RUN"', assembler)
        self.assertIn("kordex-supporting-trust-state-release-", assembler)
        self.assertIn("retention-days: 90", assembler)
        self.assertIn("supporting trust-state service", self.workflow)
        self.assertIn("python3 -m unittest scripts.test_prepare_offline_supporting_image -v", self.workflow)

    def test_assemble_job_validates_and_excludes_supplemental_agent_relay(self) -> None:
        signer = self.release.split("  assemble-m3-release-evidence:\n", maxsplit=1)[1]
        match = re.search(r"python3 - <<'PY'\n(.*?)\n\s+PY", signer, re.S)
        self.assertIsNotNone(match)
        script = textwrap.dedent(match.group(1))
        core = ("agent", "operator", "control-plane", "dashboard", "ansible-ee", "postgres")

        def write_component(base: Path, name: str, folder_name: str | None = None) -> None:
            folder = base / (folder_name or f"kordex-m3-image-evidence-{name}-v1.2.3-42-1")
            folder.mkdir(parents=True)
            row = {
                "component": name,
                "buildResult": "PASS",
                "releaseTag": "v1.2.3",
                "sourceRef": "refs/tags/v1.2.3",
                "sourceCommit": "a" * 40,
                "runId": "42",
                "runAttempt": "1",
                "imageReference": f"ghcr.io/kevin-phan-25/kordex-{name}@sha256:" + "b" * 64,
            }
            comp_bytes = json.dumps(row).encode("utf-8")
            (folder / "component.json").write_bytes(comp_bytes)
            digest = hashlib.sha256(comp_bytes).hexdigest()
            (folder / "SHA256SUMS").write_text(f"{digest}  component.json\n", encoding="ascii")

        env = {
            **os.environ,
            "RELEASE_TAG": "v1.2.3",
            "SOURCE_COMMIT": "a" * 40,
            "RUN_ID": "42",
            "RUN_ATTEMPT": "1",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "release-evidence-inputs"
            for name in (*core, "agent-relay"):
                write_component(inputs, name)
            res = subprocess.run([sys.executable, "-c", script], cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            manifest = json.loads((root / "release-evidence/kordex-m3-six-image/package-manifest.json").read_text())
            self.assertEqual(set(manifest["components"]), set(core))
            self.assertNotIn("agent-relay", manifest["components"])
            self.assertEqual(manifest["signature"], "NOT PRODUCED")

            # Duplicate supplemental agent-relay must fail closed.
            write_component(inputs, "agent-relay", "kordex-m3-image-evidence-agent-relay-dup")
            dup = subprocess.run([sys.executable, "-c", script], cwd=root, env=env, text=True, capture_output=True)
            self.assertNotEqual(dup.returncode, 0)
            self.assertIn("duplicate supplemental", dup.stderr)


if __name__ == "__main__":
    unittest.main()
