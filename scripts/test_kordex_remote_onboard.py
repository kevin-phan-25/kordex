#!/usr/bin/env python3
"""Tests for KORDEX Remote Multi-Site Cluster Onboarding Generator.

Includes actual Helm rendering against deployments/helm/kordex-agent and
deployments/helm/kordex-operator, actual kubectl kustomize build, shell/YAML
injection rejection, fresh output directory enforcement, and symlink protection.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import kordex_remote_onboard as onboard

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENT_IMG = "registry.internal:5000/kordex/kordex-agent@sha256:" + ("a" * 64)
OP_IMG = "registry.internal:5000/kordex/kordex-operator@sha256:" + ("b" * 64)
CLUSTER_ID_1 = "11111111-1111-4111-8111-111111111111"
CLUSTER_ID_2 = "22222222-2222-4222-8222-222222222222"
MYLAB_KUBE_UID = "8eb6cbda-06ea-413d-a094-5c9aa6fe9708"
ALMA_KUBE_UID = "6df7ebce-0607-4a19-b76c-62f3813b1fb5"


def generate_bundle(**kwargs):
    kwargs.setdefault("kube_context", "main")
    kwargs.setdefault("expected_kubernetes_cluster_uid", MYLAB_KUBE_UID)
    return onboard.generate_onboarding_bundle(**kwargs)


class TestKordexRemoteOnboard(unittest.TestCase):
    def test_bootstrap_requires_mtls_files_before_cluster_mutation_or_token_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "remote-site"
            generate_bundle(
                output_dir=out,
                cluster_id=CLUSTER_ID_1,
                cluster_name="remote-prod-01",
                site_name="dc-west-02",
                environment="production",
                hub_relay_url="https://relay.kordex.internal:8443",
                agent_image=AGENT_IMG,
                operator_image=OP_IMG,
            )
            marker = root / "kubectl-was-called"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_kubectl = fake_bin / "kubectl"
            fake_kubectl.write_text(
                "#!/usr/bin/env bash\nprintf called > \"$KORDEX_KUBECTL_MARKER\"\n",
                encoding="utf-8",
            )
            fake_kubectl.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["KORDEX_KUBECTL_MARKER"] = str(marker)
            for name in ("KORDEX_CA_BUNDLE", "KORDEX_CLIENT_TLS_CERT", "KORDEX_CLIENT_TLS_KEY"):
                env.pop(name, None)

            proc = subprocess.run(
                [str(out / "bootstrap-remote-site.sh")],
                input="should-not-be-used\n",
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("KORDEX_CA_BUNDLE", proc.stderr)
            self.assertFalse(marker.exists(), "bootstrap must fail before any kubectl mutation")

    def test_bootstrap_rejects_missing_enrollment_file_before_cluster_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "remote-site"
            generate_bundle(
                output_dir=out,
                cluster_id=CLUSTER_ID_1,
                cluster_name="remote-prod-01",
                site_name="dc-west-02",
                environment="production",
                hub_relay_url="https://relay.kordex.internal:8443",
                agent_image=AGENT_IMG,
                operator_image=OP_IMG,
            )
            marker = root / "kubectl-was-called"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_kubectl = fake_bin / "kubectl"
            fake_kubectl.write_text(
                "#!/usr/bin/env bash\nprintf called > \"$KORDEX_KUBECTL_MARKER\"\n",
                encoding="utf-8",
            )
            fake_kubectl.chmod(0o700)
            tls_inputs = [root / name for name in ("ca.crt", "client.crt", "client.key")]
            for path in tls_inputs:
                path.write_text("test-only", encoding="utf-8")
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["KORDEX_KUBECTL_MARKER"] = str(marker)
            env["KORDEX_CA_BUNDLE"], env["KORDEX_CLIENT_TLS_CERT"], env["KORDEX_CLIENT_TLS_KEY"] = map(str, tls_inputs)
            env["KORDEX_ENROLLMENT_TOKEN_FILE"] = str(root / "missing-token")

            proc = subprocess.run(
                [str(out / "bootstrap-remote-site.sh")],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("enrollment token file", proc.stderr)
            self.assertFalse(marker.exists(), "bootstrap must fail before any kubectl mutation")

    def test_generates_isolated_multisite_bundle_and_renders_helm_and_kustomize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "remote-site-a"
            meta = generate_bundle(
                output_dir=out,
                cluster_id=CLUSTER_ID_1,
                cluster_name="remote-prod-01",
                site_name="dc-west-02",
                environment="production",
                hub_relay_url="https://relay.kordex.internal:8443",
                agent_image=AGENT_IMG,
                operator_image=OP_IMG,
                transport="wireguard",
                control_plane_nodes=3,
                worker_nodes=4,
                pod_cidr="10.244.0.0/16",
                service_cidr="10.96.0.0/12",
                offline_oci_dir="/opt/kordex-oci",
                known_cluster_ids=[CLUSTER_ID_2],
            )
            self.assertTrue(meta["mtls"]["enabled"])
            self.assertEqual(meta["mtls"]["clientCertificateSecretName"], "kordex-agent-mtls-client")
            self.assertEqual(meta["mtls"]["serverCASecretName"], "kordex-hub-ca")
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)

            agent_vals = out / "agent-helm-values.yaml"
            op_vals = out / "operator-helm-values.yaml"
            self.assertTrue(agent_vals.is_file())
            self.assertTrue(op_vals.is_file())
            self.assertEqual(stat.S_IMODE(agent_vals.stat().st_mode), 0o600)

            # Verify bootstrap & OCI scripts pass bash -n
            for script in ("bootstrap-remote-site.sh", "import-offline-oci.sh"):
                p = out / script
                proc = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            # Verify SHA256SUMS matches every file
            sums = (out / "SHA256SUMS").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(sums), 6)
            for line in sums:
                expected_hex, rel = line.split(None, 1)
                self.assertEqual(hashlib.sha256((out / rel).read_bytes()).hexdigest(), expected_hex)

            # Actual Helm rendering against both charts
            helm_bin = shutil.which("helm")
            self.assertIsNotNone(helm_bin, "helm binary must be available for chart render validation")
            agent_render = subprocess.run(
                [helm_bin, "template", "kordex-agent", str(REPO_ROOT / "deployments/helm/kordex-agent"), "-f", str(agent_vals)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(agent_render.returncode, 0, agent_render.stderr)
            self.assertIn(CLUSTER_ID_1, agent_render.stdout)
            self.assertIn("kordex-agent-mtls-client", agent_render.stdout)

            admission_ca = Path(td) / "admission-ca.crt"
            admission_key = Path(td) / "admission-ca.key"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(admission_key), "-out", str(admission_ca),
                    "-days", "1", "-nodes", "-subj", "/CN=kordex-admission-test-ca",
                ],
                check=True,
                capture_output=True,
            )
            op_render = subprocess.run(
                [
                    helm_bin, "template", "kordex-operator",
                    str(REPO_ROOT / "deployments/helm/kordex-operator"),
                    "-f", str(op_vals),
                    "--set-file", f"registrationRecoveryAdmission.caBundle={admission_ca}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(op_render.returncode, 0, op_render.stderr)
            self.assertIn(CLUSTER_ID_1, op_render.stdout)
            self.assertIn("kordex-hub-public-keys", op_render.stdout)

            # Actual Kustomize build
            kubectl_bin = shutil.which("kubectl")
            self.assertIsNotNone(kubectl_bin, "kubectl binary must be available for kustomize validation")
            kust = subprocess.run(
                [kubectl_bin, "kustomize", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(kust.returncode, 0, kust.stderr)
            self.assertIn("kordex-agent-settings", kust.stdout)
            self.assertIn('mtlsEnabled: "true"', kust.stdout)


    def test_mylab_bundle_rejects_almalinux_cluster_before_any_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "mylab-bundle"
            meta = generate_bundle(
                output_dir=out,
                cluster_id=CLUSTER_ID_1,
                cluster_name="mylab-main-k8s",
                site_name="mylab",
                environment="lab",
                hub_relay_url="https://agent-api.local:18447",
                agent_image=AGENT_IMG,
                operator_image=OP_IMG,
                kube_context="main",
                expected_kubernetes_cluster_uid=MYLAB_KUBE_UID,
            )
            self.assertEqual(meta["targetKubernetes"]["namespaceUid"], MYLAB_KUBE_UID)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            trace = root / "kubectl-calls.txt"
            fake = fake_bin / "kubectl"
            fake.write_text(
                """#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TRACE"
if [[ " $* " == *' get namespace kube-system '* ]]; then printf '%s' "$ALMA_UID"; exit 0; fi
case " $* " in *' create '*|*' apply '*|*' label '*) touch "$MUTATION_MARKER";; esac
exit 0
""",
                encoding="utf-8",
            )
            fake.chmod(0o700)
            tls = [root / n for n in ("ca.crt", "client.crt", "client.key")]
            for f in tls:
                f.write_text("synthetic-test-only", encoding="utf-8")
            kubeconfig = root / "mylab.kubeconfig"
            kubeconfig.write_text("synthetic", encoding="utf-8")
            trace.touch()
            marker = root / "mutation-attempted"
            env = os.environ.copy()
            env.update({
                "PATH": f"{fake_bin}:{env['PATH']}",
                "TRACE": str(trace),
                "MUTATION_MARKER": str(marker),
                "ALMA_UID": ALMA_KUBE_UID,
                "KORDEX_KUBECONFIG": str(kubeconfig),
                "KORDEX_KUBE_CONTEXT": "main",
                "KORDEX_CA_BUNDLE": str(tls[0]),
                "KORDEX_CLIENT_TLS_CERT": str(tls[1]),
                "KORDEX_CLIENT_TLS_KEY": str(tls[2]),
                "KORDEX_ENROLLMENT_TOKEN_FILE": str(root / "token"),
            })
            (root / "token").write_text("synthetic-token", encoding="utf-8")
            proc = subprocess.run([str(out / "bootstrap-remote-site.sh")], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("Kubernetes cluster UID does not match", proc.stderr)
            self.assertIn("--kubeconfig", trace.read_text(encoding="utf-8"))
            self.assertIn("--context main", trace.read_text(encoding="utf-8"))
            self.assertFalse(marker.exists(), "Mylab package must fail before any Alma cluster mutation")

    def test_bootstrap_fails_closed_when_namespace_ownership_cannot_be_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "remote-site"
            generate_bundle(
                output_dir=out,
                cluster_id=CLUSTER_ID_1,
                cluster_name="remote-prod-01",
                site_name="dc-west-02",
                environment="lab",
                hub_relay_url="https://relay.kordex.internal:8443",
                agent_image=AGENT_IMG,
                operator_image=OP_IMG,
            )
            fake_bin = root / "bin"
            fake_bin.mkdir()
            trace = root / "kubectl-calls.txt"
            marker = root / "mutation-attempted"
            fake = fake_bin / "kubectl"
            fake.write_text(
                """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$TRACE"
if [[ " $* " == *' get namespace kube-system '* ]]; then printf '%s' "$EXPECTED_UID"; exit 0; fi
if [[ " $* " == *' get namespace kordex-system '* ]]; then printf '%s\\n' 'Forbidden' >&2; exit 1; fi
case " $* " in *' create '*|*' apply '*|*' label '*) touch "$MUTATION_MARKER";; esac
exit 0
""",
                encoding="utf-8",
            )
            fake.chmod(0o700)
            tls = [root / n for n in ("ca.crt", "client.crt", "client.key")]
            for path in tls:
                path.write_text("synthetic-test-only", encoding="utf-8")
            kubeconfig = root / "target.kubeconfig"
            kubeconfig.write_text("synthetic", encoding="utf-8")
            (root / "token").write_text("synthetic-token", encoding="utf-8")
            env = os.environ.copy()
            env.update({
                "PATH": f"{fake_bin}:{env['PATH']}",
                "TRACE": str(trace),
                "MUTATION_MARKER": str(marker),
                "EXPECTED_UID": MYLAB_KUBE_UID,
                "KORDEX_KUBECONFIG": str(kubeconfig),
                "KORDEX_KUBE_CONTEXT": "main",
                "KORDEX_CA_BUNDLE": str(tls[0]),
                "KORDEX_CLIENT_TLS_CERT": str(tls[1]),
                "KORDEX_CLIENT_TLS_KEY": str(tls[2]),
                "KORDEX_ENROLLMENT_TOKEN_FILE": str(root / "token"),
            })
            proc = subprocess.run([str(out / "bootstrap-remote-site.sh")], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("Could not verify existing Kordex namespace ownership", proc.stderr)
            self.assertIn("--context main", trace.read_text(encoding="utf-8"))
            self.assertFalse(marker.exists(), "ownership lookup failure must stop before any mutation")

    def test_enforces_fresh_output_dir_and_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            existing = root / "already-exists"
            existing.mkdir()
            with self.assertRaises(onboard.OnboardingError):
                generate_bundle(
                    output_dir=existing,
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-dup",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image=AGENT_IMG,
                    operator_image=OP_IMG,
                )
            link = root / "symlink-out"
            link.symlink_to(existing)
            with self.assertRaises(onboard.OnboardingError):
                generate_bundle(
                    output_dir=link,
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-link",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image=AGENT_IMG,
                    operator_image=OP_IMG,
                )

    def test_rejects_shell_and_yaml_injection_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for kwargs in (
                {"cluster_name": "bad$(id)"},
                {"site_name": "bad\n  evil: true"},
                {"ca_secret_name": "sec;rm -rf /"},
                {"offline_oci_dir": "/tmp/oci;whoami"},
                {"hub_relay_url": "https://relay.internal:8443\nevil: true"},
            ):
                base = dict(
                    output_dir=root / f"inj-{abs(hash(str(kwargs)))}",
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-ok",
                    site_name="dc-ok",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image=AGENT_IMG,
                    operator_image=OP_IMG,
                )
                base.update(kwargs)
                with self.assertRaises(onboard.OnboardingError, msg=f"failed to reject {kwargs}"):
                    generate_bundle(**base)

    def test_rejects_reused_cluster_id_and_unpinned_images(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(onboard.OnboardingError):
                generate_bundle(
                    output_dir=root / "dup",
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-dup",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image=AGENT_IMG,
                    operator_image=OP_IMG,
                    known_cluster_ids=[CLUSTER_ID_1],
                )
            with self.assertRaises(onboard.OnboardingError):
                generate_bundle(
                    output_dir=root / "unpinned",
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-bad",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image="registry.internal:5000/kordex/kordex-agent:latest",
                    operator_image=OP_IMG,
                )


if __name__ == "__main__":
    unittest.main()
