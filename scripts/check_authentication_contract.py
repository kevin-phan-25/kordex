#!/usr/bin/env python3
"""Check the bundled OIDC profile and deployment templates against its contract."""

from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def check(root: Path = ROOT) -> list[str]:
    errors: list[str] = []

    def read(relative: str) -> str:
        try:
            return (root / relative).read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{relative}: cannot read ({exc.strerror})")
            return ""

    try:
        contract = json.loads(read("deployments/authentication-contract.json"))
        realm = json.loads(read("deployments/local/keycloak/kordex-realm.json"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in authentication contract or realm import: {exc}"]

    bundled = contract.get("bundledKeycloak", {})
    client_contract = bundled.get("client", {})
    client_id = client_contract.get("id")
    issuer = bundled.get("issuer")
    audience = client_contract.get("apiAudience")
    app_realm = bundled.get("applicationRealm")
    identity = contract.get("identity", {})

    if bundled.get("administrativeRealm") != "master":
        errors.append("bundledKeycloak.administrativeRealm must remain master")
    if not app_realm or not issuer or issuer.rstrip("/").split("/")[-2:] != ["realms", app_realm]:
        errors.append("bundled issuer path must identify its configured application realm")
    discovery = bundled.get("discovery", {})
    if discovery.get("endpoint") != f"{issuer.rstrip('/')}/.well-known/openid-configuration":
        errors.append("bundled OIDC discovery endpoint must be derived from the exact issuer")
    if discovery.get("metadataIssuerMustEqualConfiguredIssuer") is not True or discovery.get("jwksUriMustComeFromVerifiedDiscovery") is not True:
        errors.append("OIDC metadata issuer and JWKS must be bound to verified discovery")
    if client_contract.get("flow") != "authorization_code" or client_contract.get("pkce") != "S256":
        errors.append("bundled dashboard must use authorization-code flow with S256 PKCE")
    if client_contract.get("type") != "public" or client_contract.get("implicitFlow") is not False or client_contract.get("passwordGrant") is not False:
        errors.append("bundled dashboard client must remain public with implicit and password grants disabled")
    if audience != client_id:
        errors.append("bundled ID-token audience must equal the dashboard client ID")
    if identity.get("authenticatedUserAutoMembership") is not False:
        errors.append("authenticated users must not receive implicit organization membership")
    if identity.get("principalKey") != ["verified_issuer", "verified_opaque_subject"]:
        errors.append("principal identity must be keyed by verified issuer and opaque subject")
    if identity.get("realmRoleAutomaticallyGrantsKordexRole") is not False:
        errors.append("Keycloak realm roles must not implicitly grant Kordex organization roles")
    if identity.get("campaignCreatorMaySelfApprove") is not False:
        errors.append("campaign creator self-approval must remain prohibited when independent approval applies")
    if contract.get("enterprise", {}).get("communityDependency") is not False:
        errors.append("Enterprise token exchange must not be a Community dependency")

    actual_realm = realm.get("realm")
    if actual_realm != app_realm:
        errors.append(f"Keycloak import realm {actual_realm!r} does not match contract application realm")
    recovery = bundled.get("recoveryStepUp", {})
    recovery_acr = recovery.get("acr")
    recovery_loa = recovery.get("levelOfAuthentication")
    recovery_max_age = recovery.get("maxAgeSeconds")
    try:
        acr_map = json.loads(realm.get("attributes", {}).get("acr.loa.map", "{}"))
    except (TypeError, json.JSONDecodeError):
        acr_map = {}
    if not isinstance(acr_map, dict) or acr_map.get(recovery_acr) != recovery_loa:
        errors.append("bundled Keycloak recovery ACR must map to the contracted LoA")
    if recovery.get("method") != "totp" or recovery_max_age != 300:
        errors.append("bundled recovery step-up must use TOTP with the API's five-minute freshness bound")
    if realm.get("browserFlow") != "kordex-recovery-browser":
        errors.append("bundled Keycloak browser flow must be the recovery-capable flow")
    flows = realm.get("authenticationFlows", [])
    configs = {item.get("alias"): item.get("config", {}) for item in realm.get("authenticatorConfig", []) if isinstance(item, dict)}
    loa_two_config_ids = {
        execution.get("authenticatorConfig")
        for flow in flows if isinstance(flow, dict)
        for execution in flow.get("authenticationExecutions", [])
        if isinstance(execution, dict) and execution.get("authenticator") == "conditional-level-of-authentication"
    }
    has_recent_loa_two = any(
        config_id in configs
        and str(configs[config_id].get("loa-condition-level")) == str(recovery_loa)
        and str(configs[config_id].get("loa-max-age")) == str(recovery_max_age)
        for config_id in loa_two_config_ids
    )
    has_required_otp = any(
        execution.get("authenticator") == "auth-otp-form" and execution.get("requirement") == "REQUIRED"
        for flow in flows if isinstance(flow, dict) and flow.get("alias") == "kordex-loa2-mfa"
        for execution in flow.get("authenticationExecutions", []) if isinstance(execution, dict)
    )
    if not has_recent_loa_two or not has_required_otp:
        errors.append("bundled Keycloak recovery flow must require recent LoA 2 OTP")
    imported_clients = [item for item in realm.get("clients", []) if item.get("clientId") == client_id]
    if len(imported_clients) != 1:
        errors.append(f"Keycloak realm import must define exactly one {client_id!r} client")
    else:
        client = imported_clients[0]
        if client.get("publicClient") is not True or client.get("standardFlowEnabled") is not True:
            errors.append("Keycloak import must enable the public standard authorization-code client")
        if client.get("implicitFlowEnabled") is not False or client.get("directAccessGrantsEnabled") is not False:
            errors.append("Keycloak import must disable implicit and direct-access grants")
        if client.get("attributes", {}).get("pkce.code.challenge.method") != client_contract.get("pkce"):
            errors.append("Keycloak import PKCE method does not match the contract")
        if client.get("redirectUris") != client_contract.get("redirectUris"):
            errors.append("Keycloak import redirect URIs do not match the contract")
        logout_uris = client.get("attributes", {}).get("post.logout.redirect.uris", "").split()
        if logout_uris != client_contract.get("postLogoutRedirectUris"):
            errors.append("Keycloak import post-logout redirect URIs do not match the contract")

    compose = read("deployments/local/compose.oidc.yaml")
    if f"KORDEX_OIDC_ISSUER: {issuer}" not in compose:
        errors.append("bundled Compose API issuer does not match the contract")
    if f"KORDEX_OIDC_AUDIENCE: {audience}" not in compose:
        errors.append("bundled Compose API audience does not match the contract")
    if f"KC_HOSTNAME: {issuer.rsplit('/realms/', 1)[0]}" not in compose:
        errors.append("bundled Keycloak hostname must match the contract issuer origin")

    dashboard_values = read("deployments/helm/kordex-dashboard/values.yaml")
    api_values = read("deployments/helm/kordex-control-plane/values.yaml")
    if "  issuer: \"\"" not in dashboard_values or "  clientID: \"\"" not in dashboard_values:
        errors.append("Helm dashboard issuer and client ID must remain explicit customer inputs")
    if "  issuer: \"\"" not in api_values or "  audience: \"\"" not in api_values:
        errors.append("Helm API issuer and audience must remain explicit customer inputs")
    dashboard_template = read("deployments/helm/kordex-dashboard/templates/deployment.yaml")
    api_template = read("deployments/helm/kordex-control-plane/templates/deployments.yaml")
    for needle in (".Values.oidc.issuer", ".Values.oidc.clientID", ".Values.dashboardURL"):
        if needle not in dashboard_template:
            errors.append(f"Helm dashboard template does not wire {needle}")
    for needle in (".Values.oidc.issuer", ".Values.oidc.audience"):
        if needle not in api_template:
            errors.append(f"Helm control-plane template does not wire {needle}")
    if "NODE_EXTRA_CA_CERTS" not in dashboard_template or "SSL_CERT_FILE" not in api_template:
        errors.append("Helm templates must support an explicit customer CA bundle for OIDC/API TLS")

    kustomize_base = read("deployments/kustomize/hub/base/settings.yaml")
    self_hosted = read("deployments/kustomize/hub/overlays/self-hosted-migration/settings.yaml")
    for label, settings in (("Kustomize base", kustomize_base), ("self-hosted overlay", self_hosted)):
        for placeholder in (
            "oidcIssuer: https://REPLACE_WITH_INTERNAL_OIDC_ISSUER",
            "oidcAudience: REPLACE_WITH_OIDC_CLIENT_ID",
            "oidcClientID: REPLACE_WITH_OIDC_CLIENT_ID",
        ):
            if placeholder not in settings:
                errors.append(f"{label} must expose configurable OIDC value {placeholder.split(':')[0]}")

    api_identity = read("control-plane/internal/identity/oidc.go")
    if "func New(ctx context.Context, issuer, audience string)" not in api_identity:
        errors.append("generic API OIDC verifier must accept a configured issuer and audience")
    if "/realms/kordex" in api_identity:
        errors.append("generic API OIDC verifier must not hardcode the bundled realm")
    dashboard_auth = read("dashboard/src/lib/auth.ts")
    for needle in (
        "env('KORDEX_OIDC_ISSUER')", "env('KORDEX_OIDC_CLIENT_ID')",
        "${appURL()}/api/auth/callback", "pkceAuthorizationParameters",
    ):
        if needle not in dashboard_auth:
            errors.append(f"dashboard OIDC flow is missing configured contract behavior: {needle}")
    cookie_contract = read("dashboard/src/lib/oidc-contract.ts")
    for needle in ("httpOnly: true", "sameSite: 'lax'", "path: '/'", "const secure = url.protocol === 'https:'"):
        if needle not in cookie_contract:
            errors.append(f"dashboard cookie defaults do not enforce the contract: {needle}")

    docs = " ".join(read("docs/local-keycloak-oidc.md").split())
    if "Keycloak authenticates this identity but does not grant Kordex permissions." not in docs:
        errors.append("local OIDC documentation must distinguish authentication from Kordex membership")
    if "Setup never creates an organization" not in docs:
        errors.append("local OIDC documentation must require explicit organization provisioning")
    return errors


def main() -> int:
    errors = check()
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("Authentication contract consistent: bundled profile, strong recovery ACR/OTP, generic OIDC, explicit membership, TLS and deployment wiring")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
