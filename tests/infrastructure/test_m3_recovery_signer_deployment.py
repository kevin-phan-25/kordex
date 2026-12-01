"""Deployment contract checks for the isolated M3 recovery signer."""

from __future__ import annotations

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deployments/helm/kordex-trust-state"


class TestM3RecoverySignerDeployment(unittest.TestCase):
    def test_operational_helm_deployment_has_no_recovery_private_key_mount(self) -> None:
        deployment = (CHART / "templates/deployment.yaml").read_text(encoding="utf-8")
        self.assertNotIn("recoveryAuthorityKeySecretName", deployment)
        self.assertNotIn("recoveryAuthorityKeyKey", deployment)
        self.assertNotIn("recovery-authority-key-file", deployment)
        self.assertNotIn("name: recovery-authority-key", deployment)
        self.assertIn("--recovery-authority-public-key-file=", deployment)
        self.assertIn("--recovery-signer-endpoint=https://", deployment)
        self.assertIn("--recovery-signer-client-key-file=", deployment)

    def test_only_single_signer_deployment_mounts_key_and_requires_durable_audit(self) -> None:
        deployment = (CHART / "templates/recovery-signer-deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("recoverySigner.replicas) 1", deployment)
        self.assertIn("replicas: 1", deployment)
        self.assertIn("type: Recreate", deployment)
        self.assertIn("secrets.recoveryAuthorityKeySecretName", deployment)
        self.assertIn("--recovery-authority-key-file=", deployment)
        self.assertIn('"--probe-listen=:{{ .Values.recoverySigner.probePort }}"', deployment)
        self.assertIn("persistentVolumeClaim:", deployment)
        self.assertIn("auditPersistentVolumeClaimName", deployment)
        self.assertIn("--allowed-client-subjects-json=", deployment)
        self.assertIn("--allowed-namespaces=", deployment)
        self.assertIn("readOnlyRootFilesystem: true", deployment)
        self.assertIn("--initialize-audit-directory=", deployment)
        self.assertIn("runAsUser: 65532", deployment)
        self.assertIn("auditDirectoryName", deployment)
        self.assertIn("path: /livez", deployment)
        self.assertIn("path: /readyz", deployment)
        self.assertIn("probePort", deployment)
        self.assertIn("/var/lib/kordex-recovery-signer/{{ .Values.recoverySigner.auditDirectoryName }}/", deployment)

    def test_signer_network_is_restricted_to_trust_state_client(self) -> None:
        policy = (CHART / "templates/recovery-signer-networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("app.kubernetes.io/name: kordex-recovery-signer", policy)
        self.assertIn("app.kubernetes.io/name: kordex-trust-state", policy)
        self.assertIn("egress: []", policy)
        self.assertIn(".Values.recoverySigner.probePort", policy)
        trust_policy = (CHART / "templates/networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("app.kubernetes.io/name: kordex-recovery-signer", trust_policy)

    def test_compose_separates_signer_material_from_operational_mount(self) -> None:
        compose = yaml.safe_load((ROOT / "deployments/local/compose.trust-services.yaml").read_text(encoding="utf-8"))
        services = compose["services"]
        operational = services["kordex-trust-state"]
        signer = services["kordex-recovery-signer"]
        operational_mounts = "\n".join(operational["volumes"])
        signer_mounts = "\n".join(signer["volumes"])
        operational_args = "\n".join(operational["command"])
        signer_args = "\n".join(signer["command"])
        self.assertIn("KORDEX_TRUST_STATE_FILES_DIR", operational_mounts)
        self.assertNotIn("KORDEX_RECOVERY_SIGNER_FILES_DIR", operational_mounts)
        self.assertNotIn("recovery-authority-key-file", operational_args)
        self.assertIn("KORDEX_RECOVERY_SIGNER_FILES_DIR", signer_mounts)
        self.assertIn("KORDEX_RECOVERY_SIGNER_AUDIT_DIR", signer_mounts)
        self.assertIn("recovery-authority-key-file", signer_args)
        self.assertEqual(signer["entrypoint"], ["/kordex-recovery-signer"])

    def test_image_build_includes_both_independently_invoked_binaries(self) -> None:
        dockerfile = (ROOT / "control-plane/Dockerfile.trust-state").read_text(encoding="utf-8")
        self.assertIn("./cmd/kordex-trust-state", dockerfile)
        self.assertIn("./cmd/kordex-recovery-signer", dockerfile)
        self.assertIn("/out/kordex-recovery-signer /kordex-recovery-signer", dockerfile)

    def test_kustomize_component_keeps_the_signing_key_out_of_operational_pod(self) -> None:
        operational = (ROOT / "deployments/kustomize/components/trust-state/deployment.yaml").read_text(encoding="utf-8")
        signer = (ROOT / "deployments/kustomize/components/trust-state/recovery-signer-deployment.yaml").read_text(encoding="utf-8")
        kustomization = (ROOT / "deployments/kustomize/components/trust-state/kustomization.yaml").read_text(encoding="utf-8")
        self.assertNotIn("recovery-authority-key-file", operational)
        self.assertNotIn("kordex-trust-state-recovery-authority-key", operational)
        self.assertIn("recovery-authority-public-key-file", operational)
        self.assertIn("kordex-trust-state-recovery-authority-key", signer)
        self.assertIn("recovery-authority-key-file", signer)
        self.assertIn("type: Recreate", signer)
        self.assertIn("initialize-signer-audit-directory", signer)
        self.assertIn("/audit/signer-audit.jsonl", signer)
        self.assertIn("path: /livez", signer)
        self.assertIn("path: /readyz", signer)
        for resource in ("recovery-signer-deployment.yaml", "recovery-signer-service.yaml", "recovery-signer-networkpolicy.yaml"):
            self.assertIn(resource, kustomization)

    def test_chart_defaults_do_not_supply_signer_identity_or_durability(self) -> None:
        values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
        self.assertEqual(values["recoverySigner"]["replicas"], 1)
        self.assertEqual(values["recoverySigner"]["allowedClientSubjects"], [])
        self.assertEqual(values["recoverySigner"]["auditPersistentVolumeClaimName"], "")
        self.assertEqual(values["recoverySigner"]["auditDirectoryName"], "audit")
        self.assertEqual(values["recoverySigner"]["probePort"], 8081)
        self.assertEqual(values["secrets"]["recoveryAuthorityKeySecretName"], "")


if __name__ == "__main__":
    unittest.main()
