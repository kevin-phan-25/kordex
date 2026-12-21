from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.check_authentication_contract import ROOT, check


FILES = (
    "deployments/authentication-contract.json",
    "deployments/local/keycloak/kordex-realm.json",
    "deployments/local/compose.oidc.yaml",
    "deployments/helm/kordex-dashboard/values.yaml",
    "deployments/helm/kordex-control-plane/values.yaml",
    "deployments/helm/kordex-dashboard/templates/deployment.yaml",
    "deployments/helm/kordex-control-plane/templates/deployments.yaml",
    "deployments/kustomize/hub/base/settings.yaml",
    "deployments/kustomize/hub/overlays/self-hosted-migration/settings.yaml",
    "control-plane/internal/identity/oidc.go",
    "dashboard/src/lib/auth.ts",
    "dashboard/src/lib/oidc-contract.ts",
    "docs/local-keycloak-oidc.md",
)


class AuthenticationContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for relative in FILES:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def mutate_json(self, relative: str, callback) -> None:
        path = self.root / relative
        data = json.loads(path.read_text(encoding="utf-8"))
        callback(data)
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_repository_matches_contract(self) -> None:
        self.assertEqual([], check(self.root))

    def test_rejects_wrong_application_realm(self) -> None:
        self.mutate_json("deployments/local/keycloak/kordex-realm.json", lambda data: data.update(realm="master"))
        self.assertTrue(any("import realm" in error for error in check(self.root)))

    def test_rejects_wrong_issuer(self) -> None:
        path = self.root / "deployments/local/compose.oidc.yaml"
        path.write_text(path.read_text().replace("/realms/kordex", "/realms/master"), encoding="utf-8")
        self.assertTrue(any("Compose API issuer" in error for error in check(self.root)))

    def test_rejects_wrong_audience(self) -> None:
        path = self.root / "deployments/local/compose.oidc.yaml"
        path.write_text(path.read_text().replace("KORDEX_OIDC_AUDIENCE: kordex-dashboard", "KORDEX_OIDC_AUDIENCE: other"), encoding="utf-8")
        self.assertTrue(any("Compose API audience" in error for error in check(self.root)))

    def test_rejects_wrong_client_redirect(self) -> None:
        def mutate(data):
            data["clients"][0]["redirectUris"] = ["https://wrong.example.test/callback"]
        self.mutate_json("deployments/local/keycloak/kordex-realm.json", mutate)
        self.assertTrue(any("redirect URIs" in error for error in check(self.root)))

    def test_rejects_recovery_acr_without_matching_otp_loa(self) -> None:
        def mutate(data):
            data["attributes"]["acr.loa.map"] = '{"urn:kordex:recovery:mfa":1}'
        self.mutate_json("deployments/local/keycloak/kordex-realm.json", mutate)
        self.assertTrue(any("recovery ACR must map" in error for error in check(self.root)))

    def test_rejects_recovery_flow_without_required_otp(self) -> None:
        def mutate(data):
            flow = next(item for item in data["authenticationFlows"] if item["alias"] == "kordex-loa2-mfa")
            flow["authenticationExecutions"] = [item for item in flow["authenticationExecutions"] if item["authenticator"] != "auth-otp-form"]
        self.mutate_json("deployments/local/keycloak/kordex-realm.json", mutate)
        self.assertTrue(any("must require recent LoA 2 OTP" in error for error in check(self.root)))

    def test_rejects_unregistered_logout_redirect(self) -> None:
        def mutate(data):
            data["clients"][0]["attributes"]["post.logout.redirect.uris"] = "https://wrong.example.test/*"
        self.mutate_json("deployments/local/keycloak/kordex-realm.json", mutate)
        self.assertTrue(any("post-logout redirect" in error for error in check(self.root)))

    def test_rejects_implicit_membership_policy(self) -> None:
        def mutate(data):
            data["identity"]["authenticatedUserAutoMembership"] = True
        self.mutate_json("deployments/authentication-contract.json", mutate)
        self.assertTrue(any("implicit organization membership" in error for error in check(self.root)))

    def test_rejects_mismatched_discovery_endpoint(self) -> None:
        def mutate(data):
            data["bundledKeycloak"]["discovery"]["endpoint"] = "https://issuer.invalid/.well-known/openid-configuration"
        self.mutate_json("deployments/authentication-contract.json", mutate)
        self.assertTrue(any("discovery endpoint" in error for error in check(self.root)))

    def test_rejects_keycloak_role_as_implicit_kordex_role(self) -> None:
        def mutate(data):
            data["identity"]["realmRoleAutomaticallyGrantsKordexRole"] = True
        self.mutate_json("deployments/authentication-contract.json", mutate)
        self.assertTrue(any("realm roles" in error for error in check(self.root)))

    def test_rejects_generic_realm_hardcoding(self) -> None:
        path = self.root / "control-plane/internal/identity/oidc.go"
        path.write_text(path.read_text() + "\n// /realms/kordex\n", encoding="utf-8")
        self.assertTrue(any("must not hardcode" in error for error in check(self.root)))


if __name__ == "__main__":
    unittest.main()
