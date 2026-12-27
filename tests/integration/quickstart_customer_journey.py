#!/usr/bin/env python3
"""Exact-source, non-publishing Quickstart journey on one Hub and three managed Kind clusters."""

from __future__ import annotations

import hashlib
import copy
from datetime import datetime, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import pexpect
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit, urlencode, quote
from urllib.request import urlopen

import yaml
from playwright.sync_api import Browser, Page, sync_playwright


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import kordex_quickstart as quickstart  # noqa: E402
from scripts.local_oidc_common import KeycloakAdmin, ensure_recovery_acr_configuration  # noqa: E402
from scripts.quickstart_browser_launcher import (  # noqa: E402
    browser_launcher_script,
    chromium_process_identity,
    free_loopback_port,
    new_browser_isolation_dirs,
    chromium_network_error_code,
    oidc_authorization_request_observation,
    oidc_http_error_category,
    oidc_response_observation,
    safe_browser_route,
    safe_oidc_document_state,
    select_oidc_flow_page,
    nss_ca_trust_evidence,
    utc_timestamp,
)
from tests.integration.keycloak_totp import keycloak_totp  # noqa: E402
from tests.integration.quickstart_recovery_auth import (  # noqa: E402
    classify_authorized_candidate_retirement,
    classify_verified_otp_stepup,
    write_recovery_stepup_diagnostic,
)
from tests.integration.quickstart_network_boundary import PrivateRoute  # noqa: E402
from tests.integration.quickstart_relay_fixture import (  # noqa: E402
    active_old_relay_pod_uids,
    find_helm_owned_relay_deployment,
    is_transient_relay_transport_failure,
    ready_relay_endpoint_observations,
    relay_restart_recovery_state,
    relay_release_selector,
    validate_relay_nodeport_service,
)
from tests.integration.quickstart_restart_matrix import (  # noqa: E402
    classify_cleartext_management_response,
    classify_management_http_failure,
    classify_management_preflight_failure,
    classify_port_forward_error,
    classify_management_request_failure,
    classify_management_probe_exception,
    management_probe_failure_snapshot,
    diagnostic_keycloak_cli_source,
    keycloak_variant,
    LoopbackHTTPSConnection,
    management_https_get,
    management_preflight_gate,
    management_preflight_only,
    management_preflight_result_allows_full_journey,
    is_stale_terminal_runtime_pod,
    restart_components,
    restart_scenario,
    summarize_agroal_metrics,
    summarize_keycloak_health,
    keycloak_database_readiness_is_up,
    is_verified_diagnostic_keycloak_runtime,
    runtime_image_bundle_signature,
    runtime_image_bundle_matches,
)
from tests.integration.quickstart_journey_evidence import (  # noqa: E402
    classify_keycloak_auth_log,
    keycloak_diagnostic_window_end,
    keycloak_diagnostic_window_start,
    run_browser_aware_status_command,
    dashboard_cluster_snapshot_baseline,
    expected_supporting_runtime_images,
    write_cli_oidc_failure_fallback,
    sanitize_auth_dependency_runtime,
    sanitize_connectivity_evidence,
    sanitize_status_evidence,
    summarize_agent_deployment_readiness,
    summarize_dashboard_inventory_observation,
    summarize_dashboard_cluster_freshness,
    summarize_bounded_log_capture,
    summarize_oidc_browser_cookie_state,
    write_partial_journey_evidence,
)
from scripts.kordex_relay_profile import render_relay_manifests  # noqa: E402

SOURCE_SHA = os.environ["GITHUB_SHA"]
OUT = Path(os.environ["RUNNER_TEMP"]) / "kordex-quickstart-e2e"
STATE = OUT / "quickstart-state"
PACKAGE = OUT / "source-free-cli-fixture"
PASSWORD = secrets.token_urlsafe(32) + "Aa1!"
HUB = "kordex-qs-hub"
SPOKES = ("kordex-qs-spoke-a", "kordex-qs-spoke-b", "kordex-qs-spoke-c")
NAMESPACE = "kordex-qs"
RELAY_RELEASE = "kordex-agent-relay"
RELAY_NAMESPACE = "kordex-relay"
RELAY_NODEPORT_SERVICE = "kordex-agent-relay"
IMAGE_REPOSITORIES = {
    "control-plane": "localhost:5000/kordex-control-plane:ci",
    "dashboard": "localhost:5000/kordex-dashboard:ci",
    "agent": "localhost:5000/kordex-agent:ci",
    "agent-relay": "localhost:5000/kordex-agent-relay:ci",
}
QUICKSTART_LOCK = json.loads((ROOT / "scripts/quickstart-images.lock.json").read_text())
IMAGE_BUILD_EVIDENCE = json.loads((Path(os.environ["RUNNER_TEMP"]) / "kordex-quickstart-image-lock.json").read_text())
JOURNEY_EVENTS: list[dict[str, Any]] = []
JOURNEY_STAGE = "initializing"
RESTART_SCENARIO = restart_scenario(os.environ)
RESTART_COMPONENTS = restart_components(RESTART_SCENARIO)
KEYCLOAK_VARIANT = keycloak_variant(os.environ)
MANAGEMENT_PREFLIGHT_ONLY = management_preflight_only(os.environ)
MANAGEMENT_PREFLIGHT_GATE = management_preflight_gate(os.environ)


def checkpoint_journey(stage: str, event: str, details: dict[str, Any] | None = None) -> None:
    """Persist safe progress before assertions so failed runs retain evidence."""
    global JOURNEY_STAGE
    JOURNEY_STAGE = stage
    JOURNEY_EVENTS.append({
        "stage": stage,
        "event": event,
        "observedAt": datetime.now(timezone.utc).isoformat(),
        "details": details or {},
    })
    write_partial_journey_evidence(
        OUT, source_commit=SOURCE_SHA, stage=JOURNEY_STAGE, events=JOURNEY_EVENTS,
    )


def checkpoint_connectivity(stage: str, event: str, result: dict[str, Any]) -> dict[str, Any]:
    evidence = sanitize_connectivity_evidence(
        result, elapsed_seconds=result.get("elapsedSeconds", 0.0),
    )
    checkpoint_journey(stage, event, evidence)
    return evidence


def prepare_ci_recovery_otp_enrollment(state_dir: Path, issuer: str) -> tuple[KeycloakAdmin, str]:
    """Require real browser TOTP enrollment for the disposable Quickstart admin."""
    secret_path = state_dir / "secrets/keycloak-admin-password"
    password = quickstart.read_owner_private_file(secret_path, maximum_bytes=4096).decode("utf-8").strip()
    parsed_issuer = urlsplit(issuer)
    if parsed_issuer.scheme != "https" or not parsed_issuer.hostname or not parsed_issuer.port:
        raise RuntimeError("Quickstart Keycloak issuer is not a verified HTTPS endpoint")
    admin = KeycloakAdmin(
        username="admin", password=password, ca_file=state_dir / "pki/ca.crt",
        base_url=f"https://{parsed_issuer.netloc}",
    )
    ensure_recovery_acr_configuration(admin)
    users = admin.exact_user("kordex-admin")
    if len(users) != 1 or not isinstance(users[0].get("id"), str):
        raise RuntimeError("Quickstart disposable administrator identity could not be verified")
    subject = users[0]["id"]
    _, _, credentials = admin.request("GET", f"/admin/realms/kordex/users/{quote(subject, safe='')}/credentials")
    if not isinstance(credentials, list) or any(item.get("type") == "otp" for item in credentials if isinstance(item, dict)):
        raise RuntimeError("Quickstart disposable administrator already has OTP credentials")
    _, _, user = admin.request("GET", f"/admin/realms/kordex/users/{quote(subject, safe='')}")
    if not isinstance(user, dict) or user.get("id") != subject or user.get("username") != "kordex-admin":
        raise RuntimeError("Quickstart disposable administrator details could not be verified")
    actions = user.get("requiredActions", [])
    if not isinstance(actions, list) or "CONFIGURE_TOTP" in actions:
        raise RuntimeError("Quickstart disposable administrator has invalid required-action state")
    user["requiredActions"] = list(dict.fromkeys([*actions, "CONFIGURE_TOTP"]))
    admin.request("PUT", f"/admin/realms/kordex/users/{quote(subject, safe='')}", user, allowed=(204,))
    return admin, subject


def exercise_existing_keycloak_realm_upgrade(admin: KeycloakAdmin) -> dict[str, bool]:
    """Reconcile a legacy persistent realm without replacing its user or OTP state."""
    _, _, realm = admin.request("GET", "/admin/realms/kordex")
    if not isinstance(realm, dict) or realm.get("realm") != "kordex":
        raise RuntimeError("Existing Keycloak realm could not be verified before upgrade")
    attributes = realm.get("attributes")
    if not isinstance(attributes, dict):
        raise RuntimeError("Existing Keycloak realm attributes are invalid before upgrade")
    raw_mapping = attributes.get("acr.loa.map", "{}")
    try:
        mapping = json.loads(raw_mapping) if isinstance(raw_mapping, str) else raw_mapping
    except json.JSONDecodeError:
        raise RuntimeError("Existing Keycloak ACR mapping is invalid before upgrade") from None
    if not isinstance(mapping, dict):
        raise RuntimeError("Existing Keycloak ACR mapping has an unexpected format")
    mapping = dict(mapping)
    mapping.pop(quickstart.RECOVERY_REQUIRED_ACR, None)
    # Exercise preservation of a non-KORDEX realm attribute as well as the
    # pre-existing ACR mappings. This realm is disposable CI state.
    attributes["kordex.ci.realm-upgrade-preservation"] = "preserved"
    if mapping:
        attributes["acr.loa.map"] = json.dumps(mapping, separators=(",", ":"), sort_keys=True)
    else:
        attributes.pop("acr.loa.map", None)

    # Simulate a realm persisted by the previous KORDEX version. Exercise the
    # same idempotent reconciliation invoked during an existing installation
    # upgrade, then prove unrelated realm configuration was preserved.
    admin.request("PUT", "/admin/realms/kordex", realm, allowed=(204,))
    # Keycloak normalizes its realm representation during PUT. In 26.8.2 this
    # adds defaults for client session idle/max lifetimes and `scimApiEnabled`.
    # Snapshot the persisted legacy realm after that normalization so the
    # comparison below isolates changes made by the actual KORDEX upgrade.
    _, _, persisted_legacy = admin.request("GET", "/admin/realms/kordex")
    persisted_attributes = persisted_legacy.get("attributes") if isinstance(persisted_legacy, dict) else None
    if not isinstance(persisted_attributes, dict):
        raise RuntimeError("Existing Keycloak legacy realm could not be read after persistence")
    legacy_attributes = {key: value for key, value in persisted_attributes.items() if key != "acr.loa.map"}
    persisted_raw_mapping = persisted_attributes.get("acr.loa.map", "{}")
    try:
        persisted_mapping = json.loads(persisted_raw_mapping) if isinstance(persisted_raw_mapping, str) else persisted_raw_mapping
    except json.JSONDecodeError:
        raise RuntimeError("Persisted Keycloak legacy ACR mapping is invalid") from None
    if not isinstance(persisted_mapping, dict):
        raise RuntimeError("Persisted Keycloak legacy ACR mapping has an unexpected format")
    mapping = dict(persisted_mapping)
    if not ensure_recovery_acr_configuration(admin):
        raise RuntimeError("Existing Keycloak realm upgrade did not restore the recovery ACR mapping")
    _, _, upgraded = admin.request("GET", "/admin/realms/kordex")
    if not isinstance(upgraded, dict) or not isinstance(upgraded.get("attributes"), dict):
        raise RuntimeError("Upgraded Keycloak realm could not be verified")
    upgraded_attributes = upgraded["attributes"]
    upgraded_unrelated = {key: value for key, value in upgraded_attributes.items() if key != "acr.loa.map"}
    changed_attribute_names = sorted(
        key for key in set(legacy_attributes) | set(upgraded_unrelated)
        if legacy_attributes.get(key) != upgraded_unrelated.get(key)
    )
    if changed_attribute_names:
        raise RuntimeError(
            "Existing Keycloak realm upgrade changed unrelated attribute names: "
            + ", ".join(changed_attribute_names[:16])
        )
    upgraded_raw_mapping = upgraded_attributes.get("acr.loa.map", "{}")
    try:
        upgraded_mapping = json.loads(upgraded_raw_mapping) if isinstance(upgraded_raw_mapping, str) else upgraded_raw_mapping
    except json.JSONDecodeError:
        raise RuntimeError("Upgraded Keycloak ACR mapping is invalid") from None
    if not isinstance(upgraded_mapping, dict) or upgraded_mapping != {
        **mapping, quickstart.RECOVERY_REQUIRED_ACR: 2,
    }:
        raise RuntimeError("Existing Keycloak realm upgrade did not preserve and add the expected ACR mappings")
    if ensure_recovery_acr_configuration(admin):
        raise RuntimeError("Existing Keycloak realm upgrade reconciliation was not idempotent")
    return {
        "legacyRealmReconciled": True,
        "unrelatedRealmAttributesPreserved": True,
        "existingMappingsPreserved": True,
        "reconciliationIdempotent": True,
    }


def cleanup_ci_recovery_otp_enrollment(admin: KeycloakAdmin, subject: str) -> None:
    user_path = f"/admin/realms/kordex/users/{quote(subject, safe='')}"
    _, _, credentials = admin.request("GET", user_path + "/credentials")
    for item in credentials:
        if isinstance(item, dict) and item.get("type") == "otp" and item.get("userLabel") == "kordex-ci-recovery-stepup":
            credential_id = item.get("id")
            if not isinstance(credential_id, str) or not credential_id:
                raise RuntimeError("Temporary Keycloak OTP credential has no safe cleanup identity")
            admin.request("DELETE", user_path + f"/credentials/{quote(credential_id, safe='')}", allowed=(204,))
    _, _, user = admin.request("GET", user_path)
    if not isinstance(user, dict) or user.get("id") != subject:
        raise RuntimeError("Quickstart disposable administrator could not be verified during OTP cleanup")
    actions = user.get("requiredActions", [])
    if isinstance(actions, list) and "CONFIGURE_TOTP" in actions:
        user["requiredActions"] = [action for action in actions if action != "CONFIGURE_TOTP"]
        admin.request("PUT", user_path, user, allowed=(204,))


class _TLSProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(204)
        self.end_headers()

    def log_message(self, _format: str, *_args: Any) -> None:
        return


class _TLSProbeServer(ThreadingHTTPServer):
    daemon_threads = True


def run(args: list[str], *, timeout: int = 300, check: bool = True,
        input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, text=True, input=input_text, capture_output=True, timeout=timeout, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}): {result.stderr[-2000:]}")
    return result


def auth_dependency_runtime_snapshot(context: str) -> dict[str, Any]:
    """Capture bounded Keycloak/PostgreSQL rollout state without names, IPs, or secret data."""
    try:
        listing = json.loads(run([
            "kubectl", "--context", context, "-n", NAMESPACE,
            "get", "deployments,pods,endpointslices", "-o", "json",
        ], timeout=10).stdout)
        listed_items = listing.get("items", [])
        items = [item for item in listed_items if isinstance(item, dict)] if isinstance(listed_items, list) else []
        resources: dict[str, Any] = {}
        for name, deployment_name, app_label, service_name in (
            ("keycloak", "kordex-keycloak", "kordex-keycloak", "keycloak"),
            ("postgres", "kordex-postgres", "kordex-postgres", "kordex-postgres"),
        ):
            deployment = next((item for item in items if item.get("kind") == "Deployment"
                               and item.get("metadata", {}).get("name") == deployment_name), {})
            pods = [item for item in items if item.get("kind") == "Pod"
                    and item.get("metadata", {}).get("labels", {}).get("app") == app_label]
            endpoints = [item for item in items if item.get("kind") == "EndpointSlice"
                         and item.get("metadata", {}).get("labels", {}).get("kubernetes.io/service-name") == service_name]
            resources[name] = {
                "deployment": deployment,
                "pods": {"items": pods},
                "endpointSlices": {"items": endpoints},
            }
    except subprocess.TimeoutExpired:
        resources = {name: {"queryFailureClass": "timeout"} for name in ("keycloak", "postgres")}
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        resources = {name: {"queryFailureClass": type(exc).__name__} for name in ("keycloak", "postgres")}
    return {
        "capturedAt": utc_timestamp(),
        "resources": sanitize_auth_dependency_runtime(resources),
    }


def keycloak_database_health_snapshot(
    context: str, *, include_negative_controls: bool = False,
) -> dict[str, Any]:
    """Probe bundled Keycloak DB readiness and pool metrics over verified private HTTPS."""
    port = 0
    forward: subprocess.Popen[bytes] | None = None
    forward_stderr = bytearray()
    forward_stderr_thread: threading.Thread | None = None
    failure_snapshot: dict[str, Any] | None = None
    probe_stage = "allocate_loopback_port"

    def drain_forward_stderr(stream: Any) -> None:
        while True:
            chunk = stream.read(1024)
            if not chunk:
                return
            remaining = 8192 - len(forward_stderr)
            if remaining > 0:
                forward_stderr.extend(chunk[:remaining])

    try:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        probe_stage = "launch_port_forward"
        forward = subprocess.Popen(
            ["kubectl", "--context", context, "-n", NAMESPACE, "port-forward",
             "--address=127.0.0.1", "deployment/kordex-keycloak", f"{port}:9000"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        forward_stderr_thread = threading.Thread(
            target=drain_forward_stderr, args=(forward.stderr,), daemon=True,
        )
        forward_stderr_thread.start()
        probe_stage = "await_port_forward_listener"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if forward.poll() is not None:
                failure_snapshot = {
                    "mode": "db-health", "querySucceeded": False,
                    "failureClass": "port_forward_exited",
                }
                return failure_snapshot
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            failure_snapshot = {
                "mode": "db-health", "querySucceeded": False,
                "failureClass": "port_forward_timeout",
            }
            return failure_snapshot

        probe_stage = "create_verified_tls_context"
        tls = ssl.create_default_context(cafile=str(STATE / "pki/ca.crt"))

        def record_probe_stage(stage: str) -> None:
            nonlocal probe_stage
            probe_stage = stage

        probe_stage = "request_readiness"
        health_code, health_body = management_https_get(
            port, tls, "/health/ready", 64 * 1024, on_stage=record_probe_stage,
        )
        if health_code not in {200, 503}:
            return {"mode": "db-health", "querySucceeded": False,
                    "failureClass": classify_management_http_failure("health", health_code), "tlsVerified": True,
                    "healthHttpStatus": health_code}
        if len(health_body) > 64 * 1024:
            return {"mode": "db-health", "querySucceeded": False, "failureClass": "health_response_too_large",
                    "tlsVerified": True, "healthHttpStatus": health_code}
        probe_stage = "parse_readiness"
        try:
            json.loads(health_body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"mode": "db-health", "querySucceeded": False, "failureClass": "invalid_health_json",
                    "tlsVerified": True, "healthHttpStatus": health_code}
        probe_stage = "summarize_readiness"
        try:
            health_summary = summarize_keycloak_health(health_code, health_body)
        except ValueError:
            return {"mode": "db-health", "querySucceeded": False, "failureClass": "invalid_health_response_structure",
                    "tlsVerified": True, "healthHttpStatus": health_code}
        probe_stage = "request_bounded_metrics"
        metrics_code, metrics_body = management_https_get(
            port, tls, "/metrics", 1024 * 1024, on_stage=record_probe_stage,
        )
        if metrics_code != 200:
            return {"mode": "db-health", "querySucceeded": False,
                    "failureClass": classify_management_http_failure("metrics", metrics_code), "tlsVerified": True,
                    "healthHttpStatus": health_code,
                    "healthStatus": health_summary["healthStatus"],
                    "databaseCheckPresent": health_summary["databaseCheckPresent"],
                    "databaseCheckStatus": health_summary["databaseCheckStatus"],
                    "metricsHttpStatus": metrics_code}
        if len(metrics_body) > 1024 * 1024:
            return {"mode": "db-health", "querySucceeded": False, "failureClass": "metrics_response_too_large",
                    "tlsVerified": True, "healthHttpStatus": health_code,
                    "databaseCheckPresent": health_summary["databaseCheckPresent"],
                    "databaseCheckStatus": health_summary["databaseCheckStatus"]}
        probe_stage = "summarize_pool_metrics"
        try:
            metric_totals = summarize_agroal_metrics(metrics_body)
        except ValueError:
            return {"mode": "db-health", "querySucceeded": False,
                    "failureClass": "invalid_pool_metrics_response", "tlsVerified": True,
                    "healthHttpStatus": health_code,
                    "databaseCheckPresent": health_summary["databaseCheckPresent"],
                    "databaseCheckStatus": health_summary["databaseCheckStatus"],
                    "metricsHttpStatus": metrics_code}
        expected_metrics_present = set(metric_totals) == {
            "availableCount", "activeCount", "awaitingCount",
        }
        if not health_summary["databaseCheckPresent"]:
            return {"mode": "db-health", "querySucceeded": False,
                    "failureClass": "database_health_check_missing", "tlsVerified": True,
                    **health_summary, "metricsHttpStatus": metrics_code,
                    "agroalMetricsPresent": expected_metrics_present,
                    "agroalPoolMetrics": metric_totals}
        if not expected_metrics_present:
            return {"mode": "db-health", "querySucceeded": False,
                    "failureClass": "database_pool_metrics_missing", "tlsVerified": True,
                    **health_summary, "metricsHttpStatus": metrics_code,
                    "agroalMetricsPresent": False, "agroalPoolMetrics": metric_totals}
        snapshot = {
            "mode": "db-health",
            "querySucceeded": True,
            "capturedAt": utc_timestamp(),
            "managementBindAddress": "127.0.0.1",
            "managementConnectAddress": "127.0.0.1",
            "managementTlsServerName": "keycloak.localhost",
            "managementPortForwardLocalPort": port,
            "managementPortForwardTarget": 9000,
            "tlsVerified": True,
            **health_summary,
            "metricsHttpStatus": metrics_code,
            "agroalMetricsPresent": expected_metrics_present,
            "agroalPoolMetrics": metric_totals,
        }
        if include_negative_controls:
            # Keep the same private port-forward alive while checking that the
            # HTTPS listener rejects cleartext; otherwise a closed local port
            # would produce a false negative-control result.
            probe_stage = "run_negative_controls"
            snapshot["negativeControls"] = keycloak_management_negative_controls(port)
        failure_snapshot = snapshot
        return snapshot
    except ssl.SSLCertVerificationError:
        failure_snapshot = {"mode": "db-health", "querySucceeded": False,
                            "failureClass": "tls_certificate_validation_failed",
                            "tlsVerified": False}
        return failure_snapshot
    except URLError as exc:
        failure_class = classify_management_request_failure(exc)
        failure_snapshot = {
            "mode": "db-health", "querySucceeded": False, "failureClass": failure_class,
            "managementConnectAddress": "127.0.0.1", "tlsServerName": "keycloak.localhost",
        }
        if failure_class in {"tls_certificate_validation_failed", "tls_protocol_or_handshake_failed"}:
            failure_snapshot["tlsVerified"] = False
        return failure_snapshot
    except ssl.SSLError:
        failure_snapshot = {"mode": "db-health", "querySucceeded": False,
                            "failureClass": "tls_protocol_or_handshake_failed", "tlsVerified": False,
                            "managementConnectAddress": "127.0.0.1", "tlsServerName": "keycloak.localhost"}
        return failure_snapshot
    except subprocess.TimeoutExpired:
        failure_snapshot = {"mode": "db-health", "querySucceeded": False,
                            "failureClass": "management_request_timeout"}
        return failure_snapshot
    except (OSError, ValueError, http.client.HTTPException) as exc:
        failure_snapshot = {"mode": "db-health", "querySucceeded": False,
                            "failureClass": classify_management_request_failure(exc),
                            "managementConnectAddress": "127.0.0.1", "tlsServerName": "keycloak.localhost"}
        return failure_snapshot
    except Exception as exc:
        # Keep the exception payload private while making the failing probe
        # boundary actionable in the retained sanitized artifact.
        failure_snapshot = management_probe_failure_snapshot(exc, probe_stage)
        return failure_snapshot
    finally:
        if failure_snapshot is not None:
            failure_snapshot.setdefault("probeStage", probe_stage)
        probe_stage = "cleanup_port_forward"
        process = forward
        if process is not None:
            process_state = "alive" if process.poll() is None else "exited"
            if process_state == "alive":
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
            if forward_stderr_thread is not None:
                forward_stderr_thread.join(timeout=2)
                if not forward_stderr_thread.is_alive() and process.stderr is not None:
                    process.stderr.close()
            if failure_snapshot is not None:
                failure_snapshot.setdefault("managementConnectAddress", "127.0.0.1")
                failure_snapshot.setdefault("managementTlsServerName", "keycloak.localhost")
                failure_snapshot["portForwardProcessState"] = process_state
                failure_snapshot["portForwardErrorClass"] = classify_port_forward_error(
                    forward_stderr.decode("utf-8", errors="replace"),
                )


def keycloak_management_negative_controls(port: int) -> dict[str, Any]:
    """Verify the private probe rejects cleartext and an unavailable loopback endpoint."""
    direct = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        direct.request("GET", "/health/ready", headers={"Host": f"keycloak.localhost:{port}"})
        response = direct.getresponse()
        category = classify_cleartext_management_response(response.status)
        protocol = {"rejected": category == "cleartext_http_rejected",
                    "failureClass": category, "httpStatus": response.status}
    except (OSError, http.client.HTTPException) as exc:
        failure_class = classify_management_request_failure(exc)
        protocol = {
            "rejected": failure_class in {
                "http_protocol_mismatch", "http_protocol_error", "tcp_connection_reset",
                "tls_protocol_or_handshake_failed",
            },
            "failureClass": failure_class,
        }
    finally:
        direct.close()

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        closed_port = listener.getsockname()[1]
    tls = ssl.create_default_context(cafile=str(STATE / "pki/ca.crt"))
    unavailable_client = LoopbackHTTPSConnection("keycloak.localhost", port=closed_port, timeout=3, context=tls)
    try:
        unavailable_client.request("GET", "/health/ready")
        response = unavailable_client.getresponse()
        unavailable = {"rejected": False, "failureClass": "unexpected_http_response",
                       "httpStatus": response.status}
    except (OSError, http.client.HTTPException) as exc:
        failure_class = classify_management_request_failure(exc)
        unavailable = {"rejected": failure_class == "tcp_connection_refused",
                       "failureClass": failure_class}
    finally:
        unavailable_client.close()
    return {"cleartextProtocol": protocol, "unavailableEndpoint": unavailable}


def record_keycloak_database_health(boundary: str) -> dict[str, Any]:
    snapshot = keycloak_database_health_snapshot(f"kind-{HUB}")
    snapshot["restartBoundary"] = boundary
    checkpoint_journey("keycloak_database_health", "private_management_probe", snapshot)
    if (snapshot.get("querySucceeded") is not True
            or snapshot.get("databaseCheckPresent") is not True
            or snapshot.get("databaseCheckStatus") not in {"UP", "DOWN"}
            or snapshot.get("healthStatus") not in {"UP", "DOWN"}
            or snapshot.get("agroalMetricsPresent") is not True
            or snapshot.get("tlsVerified") is not True):
        raise RuntimeError(
            "Bundled Keycloak did not provide verified database readiness and pool metrics "
            f"(restartBoundary={boundary}, failureClass={snapshot.get('failureClass', 'required_check_missing')})"
        )
    if (boundary == "before_selected_restarts"
            and (snapshot.get("healthStatus") != "UP" or snapshot.get("databaseCheckStatus") != "UP")):
        raise RuntimeError(
            "Keycloak and its database pool were not ready before the selected restart experiment "
            f"(healthStatus={snapshot.get('healthStatus')}, databaseCheckStatus={snapshot.get('databaseCheckStatus')})"
        )
    return snapshot


def wait_for_keycloak_database_readiness(
    *, boundary: str, timeout_seconds: float = 180.0, poll_interval_seconds: float = 2.0,
) -> dict[str, Any]:
    """Wait on verified Keycloak DB readiness; never retries an authorization request."""
    started = time.monotonic()
    deadline = started + timeout_seconds
    attempts = 0
    last_snapshot: dict[str, Any] = {}
    previous_state: tuple[object, ...] | None = None
    transitions: list[dict[str, Any]] = []
    while True:
        attempts += 1
        last_snapshot = keycloak_database_health_snapshot(f"kind-{HUB}")
        state = (
            last_snapshot.get("querySucceeded"), last_snapshot.get("failureClass"),
            last_snapshot.get("healthHttpStatus"), last_snapshot.get("healthStatus"),
            last_snapshot.get("databaseCheckPresent"), last_snapshot.get("databaseCheckStatus"),
            last_snapshot.get("metricsHttpStatus"), last_snapshot.get("agroalMetricsPresent"),
            last_snapshot.get("tlsVerified"),
        )
        if state != previous_state:
            transition = {
                **last_snapshot,
                "restartBoundary": boundary,
                "attempt": attempts,
                "elapsedSeconds": round(time.monotonic() - started, 3),
            }
            transitions.append(transition)
            checkpoint_journey("keycloak_database_health", "database_readiness_transition", transition)
            previous_state = state
        if keycloak_database_readiness_is_up(last_snapshot):
            return {
                "result": "ready",
                "attempts": attempts,
                "elapsedSeconds": round(time.monotonic() - started, 3),
                "timeoutSeconds": timeout_seconds,
                "pollIntervalSeconds": poll_interval_seconds,
                "transitions": transitions,
                "finalSnapshot": last_snapshot,
            }
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_interval_seconds, remaining))

    if (last_snapshot.get("querySucceeded") is True
            and (last_snapshot.get("healthStatus") == "DOWN"
                 or last_snapshot.get("databaseCheckStatus") == "DOWN")):
        failure_class = "keycloak_database_readiness_timeout"
    elif (last_snapshot.get("querySucceeded") is True
          and last_snapshot.get("healthStatus") == "UP"
          and last_snapshot.get("databaseCheckStatus") == "UP"):
        failure_class = "keycloak_required_readiness_evidence_missing"
    else:
        failure_class = "keycloak_management_probe_unavailable"
    failure = {
        "result": "timeout",
        "failureClass": failure_class,
        "attempts": attempts,
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "timeoutSeconds": timeout_seconds,
        "pollIntervalSeconds": poll_interval_seconds,
        "transitions": transitions,
        "finalSnapshot": last_snapshot,
    }
    checkpoint_journey("keycloak_database_health", "database_readiness_timeout", failure)
    raise RuntimeError(
        "Keycloak database readiness did not satisfy the verified HTTPS health and pool contract "
        f"(failureClass={failure_class}, attempts={attempts})"
    )


def discover_relay_deployment(context: str) -> dict[str, Any]:
    selector = relay_release_selector(RELAY_RELEASE)
    selector_text = ",".join(f"{key}={value}" for key, value in selector.items())
    deployments = json.loads(run([
        "kubectl", "--context", context, "-n", RELAY_NAMESPACE, "get", "deployments",
        "-l", selector_text, "-o", "json",
    ]).stdout)
    releases = json.loads(run([
        "helm", "list", "--kube-context", context, "--all-namespaces",
        "--filter", f"^{RELAY_RELEASE}$", "--output", "json",
    ]).stdout)
    release_manifest = run([
        "helm", "get", "manifest", RELAY_RELEASE, "--kube-context", context, "--namespace", RELAY_NAMESPACE,
    ]).stdout
    manifest_objects = [item for item in yaml.safe_load_all(release_manifest) if isinstance(item, dict)]
    return find_helm_owned_relay_deployment(
        deployments, releases, manifest_objects,
        release_name=RELAY_RELEASE, namespace=RELAY_NAMESPACE,
    )


def verify_relay_nodeport_service(
    context: str, deployment: dict[str, Any], *, require_ready: bool = True,
    query_timeout: int = 15,
) -> dict[str, Any]:
    service = json.loads(run([
        "kubectl", "--context", context, "-n", RELAY_NAMESPACE, "get", "service",
        RELAY_NODEPORT_SERVICE, "-o", "json",
    ], timeout=query_timeout).stdout)
    service_name = validate_relay_nodeport_service(
        service, deployment, namespace=RELAY_NAMESPACE, release_name=RELAY_RELEASE,
    )
    slices = json.loads(run([
        "kubectl", "--context", context, "-n", RELAY_NAMESPACE, "get", "endpointslices",
        "-l", f"kubernetes.io/service-name={service_name}", "-o", "json",
    ], timeout=query_timeout).stdout)
    endpoint_observations = ready_relay_endpoint_observations(slices, service_name)
    if require_ready and not endpoint_observations:
        raise RuntimeError("relay NodePort Service has no Ready HTTPS EndpointSlice targets")
    return {"serviceName": service_name, "readyEndpoints": len(endpoint_observations),
            "endpoints": endpoint_observations}


def relay_runtime_snapshot(
    context: str, deployment: dict[str, Any], *, require_ready_service: bool = True,
    query_timeout: int = 15, include_service: bool = True,
) -> dict[str, Any]:
    """Collect restart evidence without reading Pod environment or Secret data."""
    selector = deployment.get("spec", {}).get("selector", {}).get("matchLabels", {})
    selector_text = ",".join(f"{key}={value}" for key, value in sorted(selector.items()))
    listing = json.loads(run([
        "kubectl", "--context", context, "-n", RELAY_NAMESPACE, "get", "pods",
        "-l", selector_text, "-o", "json",
    ], timeout=query_timeout).stdout)
    pods = []
    for pod in listing.get("items", []):
        metadata = pod.get("metadata", {})
        status = pod.get("status", {})
        statuses = status.get("containerStatuses", [])
        ready_statuses = [
            {"name": item.get("name"), "ready": item.get("ready") is True,
             "restartCount": item.get("restartCount"),
             "terminated": isinstance(item.get("state", {}).get("terminated"), dict),
             "terminatedExitCode": item.get("state", {}).get("terminated", {}).get("exitCode"),
             "imageDigest": (re.findall(r"sha256:[0-9a-f]{64}", item.get("imageID", "")) or [None])[-1]}
            for item in statuses if isinstance(item, dict)
        ]
        pods.append({
            "name": metadata.get("name"), "uid": metadata.get("uid"),
            "podIP": status.get("podIP"),
            "createdAt": metadata.get("creationTimestamp"),
            "deletionTimestamp": metadata.get("deletionTimestamp"),
            "phase": status.get("phase"),
            "ready": bool(ready_statuses) and all(item["ready"] for item in ready_statuses),
            "containers": ready_statuses,
        })
    deployment_status = deployment.get("status", {})
    if include_service:
        service = verify_relay_nodeport_service(
            context, deployment, require_ready=require_ready_service, query_timeout=query_timeout,
        )
    else:
        slices = json.loads(run([
            "kubectl", "--context", context, "-n", RELAY_NAMESPACE, "get", "endpointslices",
            "-l", f"kubernetes.io/service-name={RELAY_NODEPORT_SERVICE}", "-o", "json",
        ], timeout=query_timeout).stdout)
        endpoints = ready_relay_endpoint_observations(slices, RELAY_NODEPORT_SERVICE)
        service = {"serviceName": RELAY_NODEPORT_SERVICE, "readyEndpoints": len(endpoints), "endpoints": endpoints}
    return {
        "deployment": {
            "name": deployment.get("metadata", {}).get("name"),
            "generation": deployment.get("metadata", {}).get("generation"),
            "observedGeneration": deployment_status.get("observedGeneration"),
            "replicas": deployment.get("spec", {}).get("replicas"),
            "readyReplicas": deployment_status.get("readyReplicas", 0),
            "updatedReplicas": deployment_status.get("updatedReplicas", 0),
            "terminationGracePeriodSeconds": deployment.get("spec", {}).get(
                "template", {}).get("spec", {}).get("terminationGracePeriodSeconds", 30),
        },
        "pods": pods,
        "service": service,
    }


def copy_cli_fixture() -> Path:
    """Exercise the source-free CLI layout without claiming a signed release bundle."""
    for relative in (
        "scripts/kordex", "scripts/kordex-quickstart", "scripts/kordex_quickstart.py",
        "scripts/quickstart-images.lock.json",
    ):
        source = ROOT / relative
        destination = PACKAGE / relative.replace("scripts/", "tools/", 1) if relative.startswith("scripts/kordex") else PACKAGE / relative
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        destination.chmod(0o755)
    for component in ("kordex-control-plane", "kordex-dashboard", "kordex-agent"):
        shutil.copytree(ROOT / "deployments/helm" / component, PACKAGE / "deployments/helm" / component)
    if KEYCLOAK_VARIANT == "db-health":
        diagnostic_image = os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_IMAGE", "")
        locked_keycloak = QUICKSTART_LOCK["images"]["keycloak"]["reference"]
        if os.environ.get("KORDEX_QS_KEYCLOAK_BASE_IMAGE") != locked_keycloak:
            raise RuntimeError("The Keycloak diagnostics variant was not built from the exact locked base image")
        if not re.fullmatch(r"localhost:5000/kordex-keycloak-diagnostic:[A-Za-z0-9_.-]+", diagnostic_image):
            raise RuntimeError("The database-health diagnostic image is missing or not a local test image")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_CONFIG", "")):
            raise RuntimeError("The Keycloak diagnostic image has no verified OCI config digest")
        cli_source = PACKAGE / "tools/kordex_quickstart.py"
        source = cli_source.read_text(encoding="utf-8")
        try:
            diagnostic_source = diagnostic_keycloak_cli_source(source, diagnostic_image)
        except ValueError as exc:
            raise RuntimeError("The installed Quickstart diagnostic Keycloak configuration is invalid") from exc
        cli_source.write_text(diagnostic_source, encoding="utf-8")
    from scripts.community_rc_release import _copy_customer_diagnostic_tools
    _copy_customer_diagnostic_tools(ROOT, PACKAGE / "tools")
    return PACKAGE / "tools/kordex"


def cli_artifact_identity(tools: Path) -> dict[str, Any]:
    files = (tools, tools.with_name("kordex-quickstart"), tools.with_name("kordex_quickstart.py"))
    names = ("launcher", "quickstart-wrapper", "python-implementation")
    records = {}
    for name, path in zip(names, files, strict=True):
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("Source-free CLI package is missing a regular executable or implementation file")
        records[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "kind": "source-free Python CLI package",
        "keycloakVariant": KEYCLOAK_VARIANT,
        "keycloakBaseImage": QUICKSTART_LOCK["images"]["keycloak"]["reference"],
        "keycloakDiagnosticImage": (os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_IMAGE")
                                    if KEYCLOAK_VARIANT == "db-health" else None),
        "keycloakDiagnosticConfigDigest": (os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_CONFIG")
                                            if KEYCLOAK_VARIANT == "db-health" else None),
        "filesSha256": records,
    }


class OIDCBrowser:
    def __init__(self, state_dir: Path):
        self.state_dir = state_dir
        self.launcher = OUT / "launch-browser"
        self.profile, self.browser_home = new_browser_isolation_dirs(OUT)
        self.nss_db = self.browser_home / ".pki/nssdb"
        self.chrome = os.environ["PLAYWRIGHT_CHROMIUM"]
        self.debugging_port = free_loopback_port()
        self.pending_browser_url = OUT / "browser-pending-url"
        self.launcher.write_text(
            browser_launcher_script(
                self.chrome, self.nss_db, self.profile, state_dir / "pki/ca.crt", self.pending_browser_url,
                debugging_port=self.debugging_port,
            ),
            encoding="utf-8",
        )
        self.launcher.chmod(0o700)
        self.env = os.environ.copy()
        self.env.update({"HOME": str(self.browser_home), "BROWSER": str(self.launcher), "KORDEX_QA_BROWSER": "1"})
        self.pw = sync_playwright().start()
        self.node_ca_bundle: Path | None = None
        self.browser: Browser | None = None
        self.login_count = 0
        self.keycloak_diagnostic_context_start: datetime | None = None

    def set_keycloak_diagnostic_context(self, started_at: datetime) -> None:
        """Retain only a timestamp boundary for later sanitized restart diagnostics."""
        self.keycloak_diagnostic_context_start = started_at.astimezone(timezone.utc)

    def runtime_identity(self) -> dict[str, Any]:
        try:
            browser = self._connect()
            ca_file = self.state_dir / "pki/ca.crt"
            ca_der = ssl.PEM_cert_to_DER_cert(ca_file.read_text(encoding="ascii"))
            trust = nss_ca_trust_evidence(
                self.nss_db, ca_file, nickname="KORDEX Quickstart ephemeral CA",
            )
            process = chromium_process_identity(
                expected_executable=self.chrome, profile=self.profile, expected_home=self.browser_home,
                port=self.debugging_port,
            )
            return {
                **process,
                "browserVersion": browser.version,
                "caSha256": hashlib.sha256(ca_der).hexdigest(),
                "caPresentAsTrustedInAttachedNssDatabase": trust.get("verified") is True,
                "nssTrustEvidence": trust,
                "nssDatabasePathSha256": hashlib.sha256(str(self.nss_db.resolve()).encode()).hexdigest(),
                "tlsVerificationEnabled": os.environ.get("NODE_TLS_REJECT_UNAUTHORIZED") != "0",
                "processAndProfileVerified": process.get("verified") is True
                and process.get("homeMatches") is True,
                "tlsBypassFlagsAbsent": process.get("tlsBypassFlagsAbsent") is True,
                "trustVerified": trust.get("verified") is True,
            }
        except Exception as exc:
            return {"verified": False, "captureFailureClass": type(exc).__name__}

    def _prepare_node_ca_bundle(self, ca_cert: Path) -> None:
        """Prepare a protected bundle for the isolated async Playwright worker."""
        if os.environ.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
            raise RuntimeError("Playwright API TLS verification is disabled by the environment")
        if ca_cert.is_symlink() or not ca_cert.is_file() or ca_cert.stat().st_size > 65536:
            raise RuntimeError("Generated Quickstart CA is missing or unsafe for API-client trust setup")
        ca_bytes = ca_cert.read_bytes()
        if b"-----BEGIN CERTIFICATE-----" not in ca_bytes or b"-----END CERTIFICATE-----" not in ca_bytes:
            raise RuntimeError("Generated Quickstart CA is not a PEM certificate")
        try:
            ssl.create_default_context(cafile=str(ca_cert))
        except (OSError, ssl.SSLError):
            raise RuntimeError("Generated Quickstart CA could not be loaded for TLS verification") from None

        # Node reads NODE_EXTRA_CA_CERTS only when its process starts. The sync
        # browser controller started before Quickstart generated this CA, so API
        # requests run in a separate async worker with this startup environment.
        bundle_parts: list[bytes] = []
        existing_bundle = os.environ.get("NODE_EXTRA_CA_CERTS")
        if existing_bundle:
            existing_path = Path(existing_bundle)
            if existing_path.is_symlink() or not existing_path.is_file() or existing_path.stat().st_size > 1024 * 1024:
                raise RuntimeError("Existing Node extra-CA configuration cannot be safely preserved")
            bundle_parts.append(existing_path.read_bytes())
        bundle_parts.append(ca_bytes)
        fd, bundle_name = tempfile.mkstemp(prefix="playwright-extra-ca-", suffix=".pem", dir=OUT)
        self.node_ca_bundle = Path(bundle_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as bundle_file:
                bundle_file.write(b"\n".join(bundle_parts))
        except Exception:
            self.node_ca_bundle.unlink(missing_ok=True)
            self.node_ca_bundle = None
            raise

    @staticmethod
    def _unrelated_ca_server() -> tuple[_TLSProbeServer, threading.Thread, Path, str]:
        fixture_dir = Path(tempfile.mkdtemp(prefix="unrelated-ca-", dir=OUT))
        ca_key = fixture_dir / "ca.key"
        ca_crt = fixture_dir / "ca.crt"
        leaf_key = fixture_dir / "server.key"
        leaf_csr = fixture_dir / "server.csr"
        leaf_crt = fixture_dir / "server.crt"
        extensions = fixture_dir / "server.ext"
        commands = [
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
             "-out", str(ca_crt), "-days", "2", "-subj", "/CN=KORDEX unrelated test CA",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(leaf_key),
             "-out", str(leaf_csr), "-subj", "/CN=127.0.0.1"],
        ]
        for command in commands:
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
        extensions.write_text(
            "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
            encoding="ascii",
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(leaf_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
             "-CAcreateserial", "-out", str(leaf_crt), "-days", "2", "-extfile", str(extensions)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(leaf_crt), str(leaf_key))
        server = _TLSProbeServer(("127.0.0.1", 0), _TLSProbeHandler)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"https://127.0.0.1:{server.server_address[1]}/trust-probe"
        return server, thread, fixture_dir, url

    def verify_api_client_ca_trust(self, dashboard_url: str) -> dict[str, Any]:
        if self.node_ca_bundle is None:
            raise RuntimeError("Playwright API CA bundle was not prepared")
        server, thread, fixture_dir, unrelated_url = self._unrelated_ca_server()
        try:
            return self._run_api_client({
                "action": "verify-ca",
                "trustedUrl": dashboard_url + "/api/session",
                "unrelatedCaUrl": unrelated_url,
            })
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            shutil.rmtree(fixture_dir, ignore_errors=True)

    def _run_api_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.node_ca_bundle is None or not self.node_ca_bundle.is_file():
            raise RuntimeError("Playwright API CA bundle is unavailable")
        env = os.environ.copy()
        env["NODE_EXTRA_CA_CERTS"] = str(self.node_ca_bundle)
        if env.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
            raise RuntimeError("Playwright API TLS verification is disabled by the environment")
        result = subprocess.run(
            [sys.executable, str(ROOT / "tests/integration/quickstart_api_request_client.py")],
            input=json.dumps(payload), text=True, capture_output=True, env=env, timeout=45, check=False,
        )
        try:
            response = json.loads(result.stdout)
        except json.JSONDecodeError:
            raise RuntimeError("Isolated asynchronous Playwright API client returned no structured result") from None
        if result.returncode != 0 or response.get("result") != "PASS":
            reason = response.get("error", "api_client_failed")
            raise RuntimeError(f"Isolated asynchronous Playwright API client failed ({reason})")
        return response

    def api_get_with_browser_state(self, page: Page, url: str) -> int:
        cookies = [cookie for cookie in page.context.cookies(url) if cookie.get("name") == "__Host-kordex_session"]
        response = self._run_api_client({
            "action": "get", "url": url,
            "storageState": {"cookies": cookies, "origins": []},
        })
        return int(response["status"])

    @staticmethod
    def _dashboard_api(page: Page, path: str, method: str = "GET", body: dict[str, Any] | None = None,
                       organization_id: str | None = None) -> dict[str, Any]:
        return page.evaluate("""async ({path, method, body, organizationID}) => {
          const headers = {}
          if (body !== null) headers['content-type'] = 'application/json'
          if (organizationID) headers['x-kordex-expected-organization'] = organizationID
          const response = await fetch(path, {
            method, headers, cache: 'no-store',
            ...(body === null ? {} : {body: JSON.stringify(body)}),
          })
          const payload = await response.json().catch(() => ({}))
          return {status: response.status, payload}
        }""", {"path": path, "method": method, "body": body, "organizationID": organization_id})

    def verify_real_recovery_stepup(self, dashboard_url: str, issuer: str, cluster_id: str,
                                    organization_id: str, state_dir: Path) -> dict[str, Any]:
        """Exercise the imported Keycloak OTP flow and Management API with a disposable CI identity."""
        admin: KeycloakAdmin | None = None
        subject = ""
        page: Page | None = None
        otp_seed = ""
        auth_requests: list[str] = []
        route_history: list[str] = []
        failure_stage = "prepare-disposable-identity"
        stages = {
            "passwordAuthentication": "not-started",
            "otpEnrollment": "not-started",
            "otpVerification": "not-started",
            "recoveryStepUp": "not-started",
            "oauthCallback": "not-started",
            "signedRecoveryAcr": "not-started",
            "authenticationFreshness": "not-started",
            "managementApiAuthorization": "not-started",
            "existingKeycloakUpgrade": "not-started",
        }
        oidc_contract = {
            "requiredRecoveryAcr": False,
            "promptLogin": False,
            "maxAgeZero": False,
            "essentialSignedAcr": False,
        }
        provider_error_present = False
        existing_upgrade: dict[str, bool] = {}
        management_api_outcome: dict[str, int | str | bool | None] = {
            "clusterPreflightStatus": None,
            "ordinarySessionStatus": None,
            "ordinarySessionError": None,
            "freshSessionStatus": None,
            "freshSessionError": None,
            "retiredCandidates": None,
            "authorizationResult": "not-tested",
        }
        try:
            admin, subject = prepare_ci_recovery_otp_enrollment(state_dir, issuer)
            failure_stage = "ordinary-session-and-negative-api-check"
            page = self._page(new=True)
            # A newly opened Playwright page starts at about:blank. Relative
            # same-origin API requests from there have no base URL, even
            # though the persistent browser context already has the ordinary
            # Dashboard session cookie. Put the page on the Dashboard origin
            # before probing session state or exercising the API.
            page.goto(dashboard_url.rstrip("/") + "/overview", wait_until="domcontentloaded", timeout=30000)
            before = self._dashboard_api(page, "/api/session")
            if before.get("status") != 200 or before.get("payload", {}).get("recoveryVerification", {}).get("status") != "required":
                raise RuntimeError("Ordinary Quickstart login was not distinguished from recovery step-up")
            stages["passwordAuthentication"] = "ordinary-session-present-awaiting-step-up"
            cookies_before = page.context.cookies(dashboard_url)
            session_before = next((cookie.get("value") for cookie in cookies_before
                                   if cookie.get("name") == "__Host-kordex_session"), None)
            if not session_before:
                raise RuntimeError("Ordinary authenticated Dashboard session cookie was not established")

            retirement_path = f"/api/kordex/clusters/{cluster_id}/registration-recovery-candidates/retire"
            retirement_body = {"reason": "Disposable integration verification of recovery assurance enforcement."}
            cluster_preflight = self._dashboard_api(
                page, "/api/kordex/dashboard/clusters?limit=500", organization_id=organization_id,
            )
            management_api_outcome["clusterPreflightStatus"] = cluster_preflight.get("status")
            cluster_items = cluster_preflight.get("payload", {}).get("items", [])
            cluster_confirmed = isinstance(cluster_items, list) and any(
                isinstance(item, dict) and item.get("id") == cluster_id for item in cluster_items
            )
            if cluster_preflight.get("status") != 200 or not cluster_confirmed:
                raise RuntimeError("Management API could not confirm the disposable cluster before recovery authorization testing")
            ordinary = self._dashboard_api(page, retirement_path, "POST", retirement_body, organization_id)
            ordinary_code = ordinary.get("payload", {}).get("error")
            management_api_outcome["ordinarySessionStatus"] = ordinary.get("status")
            management_api_outcome["ordinarySessionError"] = ordinary_code if ordinary_code in {
                "recovery_acr_missing", "recovery_acr_mismatch", "recovery_auth_time_stale",
            } else ("other" if ordinary_code else None)
            if ordinary.get("status") != 403 or ordinary_code not in {
                    "recovery_acr_missing", "recovery_acr_mismatch", "recovery_auth_time_stale"}:
                raise RuntimeError("Management API did not reject recovery candidate retirement without recovery MFA")
            stages["managementApiAuthorization"] = "ordinary-session-rejected"

            failure_stage = "recovery-step-up-browser-flow"
            auth_endpoint = issuer.rstrip("/") + "/protocol/openid-connect/auth"
            page.on("request", lambda request: auth_requests.append(request.url)
                    if request.url.startswith(auth_endpoint + "?") else None)
            page.on("framenavigated", lambda frame: route_history.append(safe_browser_route(frame.url))
                    if frame == page.main_frame and len(route_history) < 40 else None)
            return_to = f"/recovery/identity?clusterId={cluster_id}"
            login_url = dashboard_url.rstrip("/") + "/api/auth/login?" + urlencode({
                "step_up": "1", "return_to": return_to,
            })
            try:
                page.goto(login_url, wait_until="domcontentloaded", timeout=30000)
            except Exception as exc:
                raise RuntimeError(f"Recovery step-up navigation failed ({type(exc).__name__})") from None
            stages["recoveryStepUp"] = "requested"

            deadline = time.monotonic() + 90
            password_submitted = False
            otp_submitted = False
            otp_enrollment_submitted = False
            enrollment_code_submitted = False
            otp_seed = ""
            while time.monotonic() < deadline:
                current_url = page.url
                current = urlsplit(current_url)
                if current.scheme in {"http", "https"} and current.netloc == urlsplit(dashboard_url).netloc \
                        and current.path == "/recovery/identity":
                    break
                username = page.locator("#username")
                password = page.locator("#password")
                if password.count() and password.is_visible() and not password_submitted:
                    stages["passwordAuthentication"] = "provider-form-seen"
                    if username.count() and username.is_visible():
                        username.fill("kordex-admin")
                    password.fill(PASSWORD)
                    page.locator("#kc-login").click()
                    password_submitted = True
                    stages["passwordAuthentication"] = "credentials-submitted"
                    continue
                totp_secret = page.locator("#totpSecret")
                if totp_secret.count() and not otp_enrollment_submitted:
                    stages["otpEnrollment"] = "provider-enrollment-form-seen"
                    # This is the disposable CI user's real Keycloak enrollment
                    # page. Keep its generated secret in process memory only;
                    # never place it in logs or journey evidence.
                    otp_seed = totp_secret.input_value()
                    try:
                        # Keycloak 26.8's hidden `totpSecret` value is raw ASCII.
                        # The separately displayed `totpSecretEncoded` is Base32.
                        keycloak_totp(otp_seed, timestamp=0)
                    except Exception:
                        raise RuntimeError("Keycloak rendered an invalid disposable OTP enrollment secret") from None
                    code_field = page.locator("#totp, input[name='totp']")
                    code_field.first.fill(keycloak_totp(otp_seed))
                    enrollment_code_submitted = True
                    label_field = page.locator("#userLabel, input[name='userLabel']")
                    if label_field.count() and label_field.first.is_visible():
                        label_field.first.fill("kordex-ci-recovery-stepup")
                    save = page.locator("#saveTOTPBtn")
                    if save.count():
                        save.click()
                    else:
                        page.locator("#kc-totp-settings-form").locator("button[type='submit'], input[type='submit']").first.click()
                    otp_enrollment_submitted = True
                    stages["otpEnrollment"] = "real-totp-code-submitted"
                    existing_upgrade = exercise_existing_keycloak_realm_upgrade(admin)
                    stages["existingKeycloakUpgrade"] = "existing-realm-reconciled-without-resetting-user-state"
                    continue
                otp = page.locator("#otp, input[name='otp']")
                if otp.count() and otp.first.is_visible() and not otp_submitted:
                    if not otp_enrollment_submitted:
                        raise RuntimeError("Keycloak requested OTP before the disposable account enrolled its factor")
                    # The TOTP seed is recovered only from this page's in-memory
                    # enrollment form and is not persisted or returned.
                    if not otp_seed:
                        raise RuntimeError("Disposable OTP seed was unavailable for the live Keycloak challenge")
                    stages["otpVerification"] = "separate-otp-challenge-seen"
                    otp.first.fill(keycloak_totp(otp_seed))
                    page.locator("#kc-login").click()
                    otp_submitted = True
                    stages["otpVerification"] = "separate-otp-code-submitted"
                    continue
                if current.path == "/login" and current.netloc == urlsplit(dashboard_url).netloc:
                    stages["oauthCallback"] = "returned-to-dashboard-login"
                    raise RuntimeError("Recovery step-up callback returned the Dashboard to login")
                error_locator = page.locator("#input-error, #kc-error-message, [role='alert']")
                provider_error_present = provider_error_present or bool(
                    error_locator.count() and error_locator.first.is_visible()
                )
                time.sleep(0.1)
            else:
                raise RuntimeError("Recovery step-up did not return to the guided recovery page")

            stages["oauthCallback"] = "guided-recovery-route-reached"
            if not password_submitted or not otp_enrollment_submitted or not enrollment_code_submitted or len(auth_requests) != 1:
                raise RuntimeError("Quickstart did not complete one real password, OTP enrollment, and recovery step-up request")
            requested = parse_qs(urlsplit(auth_requests[0]).query)
            oidc_contract["requiredRecoveryAcr"] = requested.get("acr_values") == [quickstart.RECOVERY_REQUIRED_ACR]
            oidc_contract["promptLogin"] = requested.get("prompt") == ["login"]
            oidc_contract["maxAgeZero"] = requested.get("max_age") == ["0"]
            if (requested.get("acr_values") != [quickstart.RECOVERY_REQUIRED_ACR]
                    or requested.get("prompt") != ["login"] or requested.get("max_age") != ["0"]):
                raise RuntimeError("Dashboard OIDC request did not require the configured fresh recovery ACR")
            try:
                claims = json.loads(requested.get("claims", [""])[0])
            except json.JSONDecodeError:
                raise RuntimeError("Dashboard OIDC request did not require a signed ID-token ACR claim") from None
            oidc_contract["essentialSignedAcr"] = claims == {
                "id_token": {"acr": {"essential": True, "values": [quickstart.RECOVERY_REQUIRED_ACR]}}
            }
            if claims != {"id_token": {"acr": {"essential": True, "values": [quickstart.RECOVERY_REQUIRED_ACR]}}}:
                raise RuntimeError("Dashboard OIDC request did not mark the recovery ACR as essential")

            failure_stage = "oauth-callback-and-signed-session-validation"
            after = self._dashboard_api(page, "/api/session")
            verification = after.get("payload", {}).get("recoveryVerification", {})
            cookies_after = page.context.cookies(dashboard_url)
            session_after = next((cookie.get("value") for cookie in cookies_after
                                  if cookie.get("name") == "__Host-kordex_session"), None)
            if (after.get("status") != 200 or verification.get("status") != "active"
                    or not verification.get("expiresAt") or not session_after or session_after == session_before):
                raise RuntimeError("Fresh Keycloak OTP authentication did not replace the Dashboard session with active recovery assurance")
            stages["signedRecoveryAcr"] = "management-api-session-validation-passed"
            stages["authenticationFreshness"] = "active-with-expiry-and-session-rotation-verified"

            failure_stage = "management-api-authorized-operation"
            strong = self._dashboard_api(page, retirement_path, "POST", retirement_body, organization_id)
            strong_payload = strong.get("payload", {})
            strong_error = strong_payload.get("error")
            strong_count = strong_payload.get("retiredCandidates")
            management_api_outcome["freshSessionStatus"] = strong.get("status")
            management_api_outcome["freshSessionError"] = strong_error if strong_error == "not_found" else (
                "other" if strong_error else None
            )
            management_api_outcome["retiredCandidates"] = strong_count if type(strong_count) is int else None
            authorization_result = classify_authorized_candidate_retirement(
                cluster_preflight_status=int(management_api_outcome["clusterPreflightStatus"] or 0),
                response_status=int(strong.get("status") or 0),
                error_code=strong_error if isinstance(strong_error, str) else None,
                retired_candidates=strong_count,
            )
            if not authorization_result:
                raise RuntimeError("Management API rejected fresh signed Keycloak recovery assurance")
            management_api_outcome["authorizationResult"] = authorization_result
            stages["managementApiAuthorization"] = "ordinary-rejected-fresh-assurance-accepted"
            otp_evidence = classify_verified_otp_stepup(
                password_submitted=password_submitted,
                enrollment_submitted=otp_enrollment_submitted,
                enrollment_code_submitted=enrollment_code_submitted,
                otp_challenge_submitted=otp_submitted,
                signed_recovery_acr_active=stages["signedRecoveryAcr"] == "management-api-session-validation-passed",
                authentication_fresh=stages["authenticationFreshness"] == "active-with-expiry-and-session-rotation-verified",
                management_api_authorized=stages["managementApiAuthorization"] == "ordinary-rejected-fresh-assurance-accepted",
            )
            if not otp_evidence:
                stages["otpVerification"] = "unproven"
                raise RuntimeError("Keycloak did not bind a verified OTP interaction to the fresh recovery authorization")
            stages["otpVerification"] = otp_evidence
            existing_upgrade["existingOtpFactorVerifiedAfterUpgrade"] = bool(otp_evidence)
            return {
                "result": "PASS", "provider": "Quickstart Keycloak", "managementAPI": "fresh recovery ACR accepted",
                "ordinarySessionRejected": True, "requiredAcrRequested": True,
                "essentialSignedClaimRequested": True, "freshAuthTimeAccepted": True,
                "sessionVerification": "active", "authenticationStages": stages,
                "managementApiOutcome": management_api_outcome,
                "existingInstallationUpgrade": existing_upgrade,
                "otpChallenge": stages["otpVerification"],
                "otpValueRecorded": False, "tokenOrCookieRecorded": False,
            }
        except Exception as exc:
            write_recovery_stepup_diagnostic(
                output_path=OUT / "recovery-stepup-diagnostic.json",
                source_commit=SOURCE_SHA,
                stages=stages,
                failure_stage=failure_stage,
                exception_type=type(exc).__name__,
                route=safe_browser_route(page.url) if page else "not-opened",
                auth_request_count=len(auth_requests),
                oidc_contract=oidc_contract,
                provider_error_present=provider_error_present,
                route_history=route_history,
                management_api_outcome=management_api_outcome,
            )
            raise
        finally:
            otp_seed = ""
            if admin and subject:
                cleanup_ci_recovery_otp_enrollment(admin, subject)

    def _connect(self) -> Browser:
        if self.browser:
            return self.browser
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                self.browser = self.pw.chromium.connect_over_cdp(
                    f"http://127.0.0.1:{self.debugging_port}", timeout=3000,
                )
                return self.browser
            except Exception:
                time.sleep(0.25)
        raise RuntimeError("The Quickstart-launched Chromium browser did not expose its local test-control port")

    def _page(self, *, new: bool = False) -> Page:
        browser = self._connect()
        if not browser.contexts:
            raise RuntimeError("The real browser has no persistent context")
        context = browser.contexts[0]
        if new:
            return context.new_page()
        pages = context.pages
        if not pages:
            return context.new_page()
        return pages[-1]

    def complete_pkce(self, timeout: int = 120) -> None:
        browser = self._connect()
        browser_identity = self.runtime_identity()
        if (browser_identity.get("processAndProfileVerified") is not True
                or browser_identity.get("trustVerified") is not True
                or browser_identity.get("tlsBypassFlagsAbsent") is not True
                or browser_identity.get("tlsVerificationEnabled") is not True):
            checkpoint_journey("keycloak_auth_timeline", "browser_trust_preflight_failed", browser_identity)
            raise RuntimeError("The browser performing CLI authorization failed its isolated CA trust preflight")
        context = browser.contexts[0]
        initial_pages = list(context.pages)
        issuer_url = quickstart.QUICKSTART_OIDC_ISSUER
        issuer = urlsplit(issuer_url)
        initial_callback_pages = set()
        for candidate in initial_pages:
            try:
                parsed = urlsplit(candidate.url)
            except Exception:
                continue
            if parsed.hostname == "127.0.0.1" and parsed.path == "/callback":
                initial_callback_pages.add(id(candidate))
        deadline = time.monotonic() + timeout
        login_submitted = False
        provider_form_seen = False
        interaction_error = "none"
        navigation_routes: list[str] = []
        network_failures: list[dict[str, str]] = []
        authorization_responses: list[dict[str, Any]] = []
        authorization_request: dict[str, Any] | None = None
        browser_cookie_state_before_authorization: dict[str, Any] = {
            "available": False, "issuerCookieCount": None,
        }
        authorization_started_at: datetime | None = None
        tracked_pages: set[int] = set()
        listeners: list[tuple[Any, str, Any]] = []

        def browser_cookie_state() -> dict[str, Any]:
            try:
                return summarize_oidc_browser_cookie_state(context.cookies(issuer_url))
            except Exception as exc:
                return {"available": False, "captureFailureClass": type(exc).__name__}

        def attach_page(candidate: Page) -> None:
            if id(candidate) in tracked_pages:
                return
            tracked_pages.add(id(candidate))

            def record_navigation(frame: Any) -> None:
                if frame == candidate.main_frame and len(navigation_routes) < 20:
                    route = safe_browser_route(frame.url)
                    if not navigation_routes or navigation_routes[-1] != route:
                        navigation_routes.append(route)

            def record_request_failure(request: Any) -> None:
                if len(network_failures) < 20:
                    observation = {
                        "route": safe_browser_route(request.url),
                        "chromiumErrorCode": chromium_network_error_code(request.failure),
                    }
                    network_failures.append(observation)
                    checkpoint_journey(
                        "keycloak_auth_timeline", "cli_oidc_authorization_request_failed", observation,
                    )

            def record_response(response: Any) -> None:
                if len(authorization_responses) >= 20:
                    return
                try:
                    response_body = response.text() if response.status >= 400 else None
                    observation = oidc_response_observation(
                        response.url, issuer_url, response.status,
                        response.headers.get("content-type", ""),
                        observed_at=utc_timestamp(), headers=dict(response.headers),
                        response_body=response_body,
                    )
                except Exception:
                    return
                if observation is not None:
                    if response.status >= 400:
                        try:
                            observation["errorCategory"] = oidc_http_error_category(
                                response.status, response_body or "",
                            )
                        except Exception as exc:
                            observation["errorCategory"] = f"body_unavailable_{type(exc).__name__}"
                    authorization_responses.append(observation)
                    # Persist the bounded observation as it happens. If the
                    # callback never arrives, this retains the HTTP category
                    # and validated correlation identifiers in journey.json.
                    checkpoint_journey(
                        "keycloak_auth_timeline", "cli_oidc_authorization_response", observation,
                    )

            for event, handler in (
                ("framenavigated", record_navigation),
                ("requestfailed", record_request_failure),
                ("response", record_response),
            ):
                candidate.on(event, handler)
                listeners.append((candidate, event, handler))

        def current_page() -> Page | None:
            try:
                pages = list(context.pages)
            except Exception:
                return None
            for candidate in pages:
                attach_page(candidate)
            # A completed callback page from an earlier CLI invocation remains
            # open in this persistent browser. Ignore it until this command
            # reaches its own provider page or callback.
            return select_oidc_flow_page(
                pages, ignore_callback_page_ids=initial_callback_pages,
            )  # type: ignore[return-value]

        def endpoint_probe() -> dict[str, Any]:
            issuer = urlsplit(quickstart.QUICKSTART_OIDC_ISSUER)
            host = issuer.hostname or "unknown"
            port = issuer.port or (443 if issuer.scheme == "https" else 80)
            probe: dict[str, Any] = {"scheme": issuer.scheme, "host": host, "port": port}
            try:
                probe["dnsAddresses"] = sorted({item[4][0] for item in socket.getaddrinfo(
                    host, port, type=socket.SOCK_STREAM,
                )})
            except OSError as exc:
                probe["dnsErrorType"] = type(exc).__name__
            try:
                with socket.create_connection((host, port), timeout=2):
                    probe["tcp"] = "connected"
                if issuer.scheme == "https":
                    ca_cert = self.state_dir / "pki/ca.crt"
                    context = ssl.create_default_context(cafile=str(ca_cert))
                    with socket.create_connection((host, port), timeout=2) as raw:
                        with context.wrap_socket(raw, server_hostname=host):
                            probe["tlsVerified"] = True
                    request = f"{quickstart.QUICKSTART_OIDC_ISSUER.rstrip('/')}/.well-known/openid-configuration"
                    with urlopen(request, context=context, timeout=3) as response:
                        probe["discoveryStatus"] = response.status
            except ssl.SSLCertVerificationError:
                probe["tlsVerified"] = False
                probe["tlsErrorType"] = "CERTIFICATE_VERIFY_FAILED"
            except (OSError, URLError) as exc:
                reason = getattr(exc, "reason", exc)
                probe["endpointErrorType"] = type(reason).__name__
                probe["endpointErrno"] = getattr(reason, "errno", None)

            # Probe the callback port without connecting: the single-use PKCE
            # callback server would consume a diagnostic TCP connection.
            listener = None
            try:
                for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
                    if not table.is_file():
                        continue
                    for line in table.read_text(encoding="ascii").splitlines()[1:]:
                        fields = line.split()
                        if (len(fields) > 3 and fields[1].upper() == "0100007F:223D"
                                and fields[3] == "0A"):
                            listener = True
                            break
                    if listener:
                        break
                probe["callbackPortListener"] = bool(listener)
            except OSError:
                probe["callbackPortListener"] = "unknown"
            return probe

        def fail(reason: str) -> None:
            nonlocal interaction_error
            page = current_page()
            current_url = ""
            try:
                current_url = page.url if page is not None else ""
            except Exception as exc:
                interaction_error = type(exc).__name__
            current = urlsplit(current_url)
            query_error = parse_qs(current.query).get("error", [""])[0]
            safe_errors = {"access_denied", "login_required", "interaction_required", "temporarily_unavailable", "server_error"}
            page_routes = []
            try:
                current_pages = list(context.pages)
            except Exception:
                current_pages = []
            for candidate in current_pages:
                try:
                    page_routes.append(safe_browser_route(candidate.url))
                except Exception:
                    page_routes.append("unavailable")
            try:
                page_closed = page.is_closed() if page is not None else True
            except Exception:
                page_closed = True
            browser_closed = not browser.is_connected()
            keycloak_log_observation: dict[str, Any]
            log_query_started_at = datetime.now(timezone.utc)
            if authorization_started_at is None:
                keycloak_log_observation = {
                    "querySucceeded": False, "relevantLineCount": 0,
                    "errorCategories": [], "queryFailureClass": "authorization_start_unavailable",
                }
            else:
                diagnostic_window_start, diagnostic_window_reason = keycloak_diagnostic_window_start(
                    authorization_started_at, self.keycloak_diagnostic_context_start,
                )
                log_window_end, log_window_end_reason = keycloak_diagnostic_window_end(
                    authorization_responses, datetime.now(timezone.utc),
                )
                keycloak_log_output = ""
                log_query_succeeded = False
                try:
                    keycloak_logs = subprocess.run(
                        ["kubectl", "--context", f"kind-{HUB}", "-n", NAMESPACE, "logs",
                         "deployment/kordex-keycloak", "--since-time=" + diagnostic_window_start.isoformat(
                             timespec="microseconds").replace("+00:00", "Z"),
                         "--timestamps=true", "--limit-bytes=10485760"],
                        text=True, capture_output=True, timeout=10, check=False,
                    )
                    log_query_finished_at = datetime.now(timezone.utc)
                    keycloak_log_output = keycloak_logs.stdout or ""
                    log_query_succeeded = keycloak_logs.returncode == 0
                    response_correlations = [
                        {
                            "responseIndex": index,
                            **{key: response[key] for key in ("requestId", "correlationId", "traceId")
                               if isinstance(response.get(key), str)},
                        }
                        for index, response in enumerate(authorization_responses)
                        if isinstance(response.get("status"), int) and response["status"] >= 400
                    ]
                    keycloak_log_observation = classify_keycloak_auth_log(
                        keycloak_log_output, query_succeeded=log_query_succeeded,
                        window_start=diagnostic_window_start, window_end=log_window_end,
                        response_correlations=response_correlations,
                    )
                    keycloak_log_observation["logQueryStartedAt"] = log_query_started_at.isoformat().replace("+00:00", "Z")
                    keycloak_log_observation["logQueryFinishedAt"] = log_query_finished_at.isoformat().replace("+00:00", "Z")
                    if keycloak_logs.returncode != 0:
                        keycloak_log_observation["queryFailureClass"] = "kubectl_error"
                except subprocess.TimeoutExpired:
                    keycloak_log_observation = {
                        "querySucceeded": False, "relevantLineCount": 0,
                        "errorCategories": [], "queryFailureClass": "timeout",
                        "logQueryStartedAt": log_query_started_at.isoformat().replace("+00:00", "Z"),
                    }
                except OSError as exc:
                    keycloak_log_observation = {
                        "querySucceeded": False, "relevantLineCount": 0,
                        "errorCategories": [],
                        "queryFailureClass": "FileNotFoundError" if isinstance(exc, FileNotFoundError) else "Other",
                        "logQueryStartedAt": log_query_started_at.isoformat().replace("+00:00", "Z"),
                    }
                keycloak_log_observation.update(summarize_bounded_log_capture(
                    keycloak_log_output,
                    output_limit_bytes=10 * 1024 * 1024,
                    query_succeeded=log_query_succeeded,
                ))
                keycloak_log_observation["windowStartAt"] = diagnostic_window_start.isoformat().replace("+00:00", "Z")
                keycloak_log_observation["windowEndAt"] = log_window_end.isoformat().replace("+00:00", "Z")
                keycloak_log_observation["windowStartReason"] = diagnostic_window_reason
                keycloak_log_observation["windowEndReason"] = log_window_end_reason
                keycloak_log_observation["authorizationStartedAt"] = authorization_started_at.isoformat().replace("+00:00", "Z")
                if self.keycloak_diagnostic_context_start is not None:
                    keycloak_log_observation["contextStartAt"] = self.keycloak_diagnostic_context_start.isoformat().replace("+00:00", "Z")
            document_state: dict[str, Any] = {"capture": "unavailable"}
            cookie_state_at_failure = browser_cookie_state()
            if page is not None and not page_closed:
                try:
                    observed = page.evaluate("""() => {
                      const body = document.body;
                      const text = body ? (body.innerText || '') : '';
                      const exists = selector => Boolean(document.querySelector(selector));
                      return {
                        readyState: document.readyState,
                        bodyPresent: Boolean(body),
                        bodyTextLength: text.length,
                        formPresent: exists('form'),
                        usernameFieldPresent: exists('#username, input[name="username"]'),
                        passwordFieldPresent: exists('#password, input[name="password"]'),
                        otpFieldPresent: exists('#otp, input[name="otp"], input[autocomplete="one-time-code"]'),
                        errorMessagePresent: exists('#input-error, .alert-error, [role="alert"]'),
                        signInTextPresent: /sign in|log in|authenticate/i.test(text),
                        temporaryFailureTextPresent: /temporarily unavailable|try again later/i.test(text),
                        serverErrorTextPresent: /server error|internal server error/i.test(text)
                      };
                    }""")
                    document_state = safe_oidc_document_state(observed)
                except Exception as exc:
                    document_state = {"capture": type(exc).__name__}
            diagnostic = {
                "schemaVersion": 1,
                "result": "FAIL",
                "stage": "cli-oidc-pkce-callback",
                "sourceCommit": SOURCE_SHA,
                "reason": reason,
                "route": safe_browser_route(current_url),
                "oauthErrorCategory": query_error if query_error in safe_errors else ("other" if query_error else "none"),
                "providerFormSeen": provider_form_seen,
                "credentialsSubmitted": login_submitted,
                "browserInteractionErrorType": interaction_error,
                "browserClosed": browser_closed,
                "pageClosed": page_closed,
                "browserCookieStateBeforeAuthorization": browser_cookie_state_before_authorization,
                "browserCookieStateAtFailure": cookie_state_at_failure,
                "pageCount": len(page_routes),
                "pageRoutes": page_routes[:20],
                "navigationRoutes": navigation_routes,
                "chromiumNetworkFailures": network_failures,
                "authorizationRequest": authorization_request,
                "browserIdentity": browser_identity,
                "authorizationStartedAt": authorization_started_at.isoformat().replace("+00:00", "Z")
                if authorization_started_at is not None else None,
                "authorizationResponses": authorization_responses,
                "documentState": document_state,
                "oidcEndpointProbe": endpoint_probe(),
                "keycloakAuthLogObservation": keycloak_log_observation,
            }
            (OUT / "cli-oidc-failure.json").write_text(
                json.dumps(diagnostic, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            raise RuntimeError(
                "Real browser OIDC/PKCE flow did not reach the loopback callback "
                f"(reason={reason}, route={diagnostic['route']}, providerFormSeen={provider_form_seen}, "
                f"credentialsSubmitted={login_submitted}, browserClosed={browser_closed}, "
                f"pageClosed={page_closed}, interactionError={interaction_error}, "
                f"networkErrors={','.join(item['chromiumErrorCode'] for item in network_failures) or 'none'})"
            )

        # The CLI supplied this URL to BROWSER. Navigate only after this test
        # controller has attached listeners, so Chromium failures during the
        # first request are captured just like later redirects.
        pending_deadline = time.monotonic() + 10
        authorization_url = ""
        while time.monotonic() < pending_deadline:
            try:
                if self.pending_browser_url.is_file() and not self.pending_browser_url.is_symlink():
                    metadata = self.pending_browser_url.stat()
                    if metadata.st_size > 16384 or metadata.st_mode & 0o077:
                        raise RuntimeError("Staged Quickstart browser navigation file is unsafe")
                    authorization_url = self.pending_browser_url.read_text(encoding="utf-8")
                    self.pending_browser_url.unlink()
                    break
            except RuntimeError:
                raise
            except OSError:
                pass
            time.sleep(0.05)
        authorization = urlsplit(authorization_url)
        expected_path = f"{issuer.path.rstrip('/')}/protocol/openid-connect/auth"
        if (authorization.scheme != "https" or authorization.hostname != issuer.hostname
                or authorization.port != issuer.port or authorization.path != expected_path
                or authorization.username is not None or authorization.password is not None
                or not authorization.query or not context.pages):
            raise RuntimeError("CLI did not provide a valid Quickstart OIDC authorization navigation")
        authorization_request = oidc_authorization_request_observation(authorization_url, issuer_url)
        if authorization_request is None:
            raise RuntimeError("CLI OIDC navigation could not be safely summarized")
        if authorization_request.get("noncePresent") is not True:
            raise RuntimeError("CLI OIDC authorization request did not include a fresh nonce")

        browser_cookie_state_before_authorization = browser_cookie_state()

        page = context.new_page()
        attach_page(page)
        authorization_started_at = datetime.now(timezone.utc)
        checkpoint_journey("keycloak_auth_timeline", "cli_oidc_authorization_started", {
            "authorizationStartedAt": authorization_started_at.isoformat().replace("+00:00", "Z"),
            "authorizationRequest": authorization_request,
            "browserIdentity": browser_identity,
            "browserCookieStateBeforeAuthorization": browser_cookie_state_before_authorization,
            "browserConnected": browser.is_connected(),
            "pageCount": len(context.pages),
        })
        try:
            page.goto(authorization_url, wait_until="commit", timeout=30000)
        except Exception as exc:
            interaction_error = type(exc).__name__

        try:
            while time.monotonic() < deadline:
                if not browser.is_connected():
                    fail("browser_disconnected")
                page = current_page()
                if page is None or page.is_closed():
                    time.sleep(0.2)
                    continue
                try:
                    url = page.url
                except Exception as exc:
                    interaction_error = type(exc).__name__
                    fail("browser_target_unavailable")
                if url.startswith("http://127.0.0.1:8765/callback"):
                    cookie_state_at_callback = browser_cookie_state()
                    checkpoint_journey("keycloak_auth_timeline", "cli_oidc_callback_received", {
                        "authorizationStartedAt": authorization_started_at.isoformat().replace("+00:00", "Z")
                        if authorization_started_at is not None else None,
                        "callbackReceivedAt": utc_timestamp(),
                        "elapsedSeconds": round(timeout - max(0.0, deadline - time.monotonic()), 3),
                        "providerFormSeen": provider_form_seen,
                        "credentialsSubmitted": login_submitted,
                        "browserCookieStateBeforeAuthorization": browser_cookie_state_before_authorization,
                        "browserCookieStateAtCallback": cookie_state_at_callback,
                        "authorizationResponses": authorization_responses,
                        "browserIdentity": browser_identity,
                    })
                    return
                try:
                    title = page.title() if url else ""
                except Exception as exc:
                    interaction_error = type(exc).__name__
                    fail("browser_target_unavailable")
                if "chrome-error://" in url or "ERR_CERT" in title:
                    fail("browser_certificate_or_navigation_error")
                try:
                    if "keycloak.localhost" in url and page.locator("#username").is_visible(timeout=500):
                        provider_form_seen = True
                        if not login_submitted:
                            page.locator("#username").fill("kordex-admin")
                            page.locator("#password").fill(PASSWORD)
                            page.locator("#kc-login").click()
                            login_submitted = True
                            self.login_count += 1
                    if page.locator("body").inner_text(timeout=300).find("Sign-in failed") >= 0:
                        fail("provider_rejected_test_identity")
                except Exception as exc:
                    if isinstance(exc, RuntimeError):
                        raise
                    interaction_error = type(exc).__name__
                time.sleep(0.2)
            fail("callback_timeout")
        finally:
            for target, event, handler in listeners:
                try:
                    target.remove_listener(event, handler)
                except Exception:
                    pass

    def run_cli(self, command: list[str], *, setup_admin: bool = False, timeout: int = 1800) -> tuple[dict[str, Any], float]:
        output_buffer = io.StringIO()
        child = pexpect.spawn(str(command[0]), command[1:], cwd=str(PACKAGE), env=self.env,
                              encoding="utf-8", timeout=1, echo=False)
        child.logfile_read = output_buffer
        started = time.monotonic()
        admin_prompted = False
        while child.isalive():
            index = child.expect([
                "Choose the initial KORDEX administrator password",
                "Confirm the initial KORDEX administrator password",
                "Waiting for browser sign-in on 127.0.0.1:8765",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ], timeout=1)
            if index == 0:
                if not setup_admin or admin_prompted:
                    child.close(force=True)
                    raise RuntimeError("Quickstart unexpectedly requested initial administrator setup")
                child.sendline(PASSWORD)
                admin_prompted = True
            elif index == 1:
                child.sendline(PASSWORD)
            elif index == 2:
                self.complete_pkce()
            elif index == 3:
                break
            elif time.monotonic() - started > timeout:
                child.close(force=True)
                raise TimeoutError(f"Quickstart command timed out: {Path(command[0]).name} {command[1]}")
        output = output_buffer.getvalue()
        child.close()
        if child.exitstatus != 0:
            raise RuntimeError(f"Quickstart command failed ({child.exitstatus}): {output[-2000:]}")
        try:
            start = output.rfind("\n{")
            payload = json.loads(output[start + 1:] if start >= 0 else output)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Quickstart command returned no machine-readable result: {output[-1000:]}") from exc
        return payload, round(time.monotonic() - started, 2)

    def run_status_snapshot(self, command: list[str], *, timeout: int = 180) -> tuple[
        dict[str, Any], float, int | None, bool, dict[str, Any]
    ]:
        """Run status through the same browser-aware OIDC path as other CLI calls."""
        return run_browser_aware_status_command(
            command,
            cwd=PACKAGE,
            env=self.env,
            on_browser_signin=lambda remaining: self.complete_pkce(timeout=remaining),
            timeout=float(timeout),
        )

    def dashboard_login(self, dashboard_url: str, oidc_issuer: str, ca_cert: Path) -> dict[str, Any]:
        started = time.monotonic()
        self._prepare_node_ca_bundle(ca_cert)
        api_ca_trust = self.verify_api_client_ca_trust(dashboard_url)
        page = self._page(new=True)
        page.goto(dashboard_url, wait_until="domcontentloaded", timeout=30000)
        if "/login" not in page.url:
            page.goto(dashboard_url + "/login", wait_until="domcontentloaded", timeout=30000)
        deadline = time.monotonic() + 120
        submitted = False
        provider_form_seen = False
        interaction_error = ""
        navigation_routes: list[str] = []
        network_failures: list[dict[str, str]] = []

        def record_navigation(frame: Any) -> None:
            if frame == page.main_frame and len(navigation_routes) < 20:
                route = safe_browser_route(frame.url)
                if not navigation_routes or navigation_routes[-1] != route:
                    navigation_routes.append(route)

        def record_request_failure(request: Any) -> None:
            if len(network_failures) >= 20:
                return
            network_failures.append({
                "route": safe_browser_route(request.url),
                "chromiumErrorCode": chromium_network_error_code(request.failure),
            })

        page.on("framenavigated", record_navigation)
        page.on("requestfailed", record_request_failure)
        navigation_routes.append(safe_browser_route(page.url))
        page.get_by_role("link", name="Continue with organization SSO").click()
        while time.monotonic() < deadline:
            if page.url.startswith(dashboard_url + "/overview"):
                break
            if "keycloak.localhost" in page.url:
                try:
                    if not submitted and page.locator("#username").is_visible(timeout=500):
                        provider_form_seen = True
                        page.locator("#username").fill("kordex-admin")
                        page.locator("#password").fill(PASSWORD)
                        page.locator("#kc-login").click()
                        submitted = True
                        self.login_count += 1
                except Exception as exc:
                    interaction_error = type(exc).__name__
            time.sleep(0.2)
        if not page.url.startswith(dashboard_url + "/overview"):
            current = urlsplit(page.url)
            query_error = parse_qs(current.query).get("error", [""])[0]
            safe_errors = {
                "access_denied", "organization_access_denied", "api_auth_rejected", "api_unavailable",
                "identity_mismatch", "oidc_response_rejected", "transaction_cookie_missing",
                "token_response_invalid", "provider_returned_error", "session_creation_failed",
                "session_expired", "configuration", "oidc_unavailable", "session_revocation_failed",
                "provider_logout_unavailable", "invalid_return_path",
            }
            issuer = urlsplit(oidc_issuer)
            endpoint_probe: dict[str, Any] = {"scheme": issuer.scheme, "host": issuer.hostname or "unknown", "port": issuer.port}
            try:
                addresses = sorted({item[4][0] for item in socket.getaddrinfo(
                    issuer.hostname, issuer.port or 443, type=socket.SOCK_STREAM,
                )})
                endpoint_probe["dnsAddresses"] = addresses
            except OSError as exc:
                addresses = []
                endpoint_probe["dnsErrorType"] = type(exc).__name__
            try:
                with socket.create_connection((issuer.hostname, issuer.port or 443), timeout=2):
                    endpoint_probe["tcp"] = "connected"
                context = ssl.create_default_context(cafile=str(ca_cert))
                with socket.create_connection((issuer.hostname, issuer.port or 443), timeout=2) as raw:
                    with context.wrap_socket(raw, server_hostname=issuer.hostname):
                        endpoint_probe["tlsVerified"] = True
                request = f"{oidc_issuer.rstrip('/')}/.well-known/openid-configuration"
                with urlopen(request, context=context, timeout=3) as response:
                    endpoint_probe["discoveryStatus"] = response.status
            except ssl.SSLCertVerificationError as exc:
                endpoint_probe["tlsVerified"] = False
                endpoint_probe["tlsErrorType"] = "CERTIFICATE_VERIFY_FAILED"
            except (OSError, URLError) as exc:
                reason = getattr(exc, "reason", exc)
                endpoint_probe["endpointErrorType"] = type(reason).__name__
                endpoint_probe["endpointErrno"] = getattr(reason, "errno", None)
            diagnostic = {
                "schemaVersion": 1,
                "result": "FAIL",
                "stage": "dashboard-oidc-login",
                "sourceCommit": SOURCE_SHA,
                "route": safe_browser_route(page.url),
                "dashboardErrorCategory": query_error if query_error in safe_errors else ("other" if query_error else "none"),
                "keycloakUsernameFormSeen": provider_form_seen,
                "credentialsSubmitted": submitted,
                "browserInteractionErrorType": interaction_error or "none",
                "navigationRoutes": navigation_routes,
                "chromiumNetworkFailures": network_failures,
                "oidcEndpointProbe": endpoint_probe,
            }
            (OUT / "dashboard-login-failure.json").write_text(
                json.dumps(diagnostic, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            raise RuntimeError(
                "Real dashboard OIDC login did not return to the authenticated Overview "
                f"(route={diagnostic['route']}, category={diagnostic['dashboardErrorCategory']}, "
                f"providerFormSeen={provider_form_seen}, credentialsSubmitted={submitted}, "
                f"interactionError={diagnostic['browserInteractionErrorType']}, "
                f"networkErrors={','.join(item['chromiumErrorCode'] for item in network_failures) or 'none'})"
            )
        session_status = self.api_get_with_browser_state(page, dashboard_url + "/api/session")
        if session_status != 200:
            raise RuntimeError(f"Dashboard browser session was not established (HTTP {session_status})")
        return {"result": "PASS", "sessionStatus": session_status, "authenticatedRoute": "/overview",
                "loginFormSubmitted": submitted, "apiClientCaTrust": api_ca_trust,
                "elapsedSeconds": round(time.monotonic() - started, 2),
                "sessionCookie": "HTTP-only session established; value not recorded"}

    def capture_fleet_dashboard(self, dashboard_url: str, clusters: tuple[str, ...]) -> dict[str, Any]:
        page = self._page(new=True)
        page.goto(dashboard_url + "/fleet?tab=clusters", wait_until="domcontentloaded", timeout=30000)
        for name in clusters:
            page.get_by_text(name, exact=True).wait_for(timeout=60000)
        session_status = self.api_get_with_browser_state(page, dashboard_url + "/api/session")
        if session_status != 200:
            raise RuntimeError("Dashboard lost its authenticated session before fleet verification")
        page.screenshot(path=str(OUT / "dashboard-authenticated.png"), full_page=True)
        return {"result": "PASS", "clustersVisible": list(clusters), "sessionStatus": session_status,
                "screenshot": "dashboard-authenticated.png"}

    def dashboard_logout(self, dashboard_url: str) -> dict[str, Any]:
        page = self._page(new=True)
        page.goto(dashboard_url + "/overview", wait_until="domcontentloaded", timeout=30000)
        page.get_by_role("button", name="Sign out").click()
        page.wait_for_url(
            re.compile(r".*/realms/kordex/protocol/openid-connect/logout(?:\?.*)?$"),
            timeout=30000,
        )
        # KORDEX deliberately omits id_token_hint from the browser logout URL.
        # Keycloak therefore requires the user to confirm RP-initiated logout;
        # complete that real provider interaction instead of assuming an
        # automatic redirect.
        page.get_by_text("Do you want to log out?", exact=True).wait_for(state="visible", timeout=15000)
        page.get_by_role("button", name="Logout", exact=True).click()
        page.wait_for_url(re.compile(r".*/login(?:\?.*)?$"), timeout=90000)
        session_status = self.api_get_with_browser_state(page, dashboard_url + "/api/session")
        if session_status != 401:
            raise RuntimeError(f"Dashboard logout left the local session active (HTTP {session_status})")
        return {"result": "PASS", "providerLogoutConfirmed": True,
                "loginRouteRestored": True, "sessionStatusAfterLogout": session_status,
                "sessionCookie": "cleared; value not recorded"}

    def close(self) -> None:
        try:
            if self.browser:
                self.browser.close()
        finally:
            try:
                self.pw.stop()
            finally:
                if self.node_ca_bundle is not None:
                    self.node_ca_bundle.unlink(missing_ok=True)


def context_uid(context: str) -> str:
    return run(["kubectl", "--context", context, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"]).stdout.strip()


def cluster_network_ranges(context: str) -> dict[str, Any]:
    """Read the live Pod and Service ranges without assuming clusters route to one another."""
    nodes = json.loads(run(["kubectl", "--context", context, "get", "nodes", "-o", "json"]).stdout)
    pod_cidrs = sorted({
        cidr
        for node in nodes.get("items", [])
        for cidr in (node.get("spec", {}).get("podCIDRs") or [node.get("spec", {}).get("podCIDR")])
        if isinstance(cidr, str) and cidr
    })
    if not pod_cidrs:
        raise RuntimeError(f"Could not observe the live node Pod CIDR in {context}")
    api_servers = json.loads(run([
        "kubectl", "--context", context, "-n", "kube-system", "get", "pods",
        "-l", "component=kube-apiserver", "-o", "json",
    ]).stdout).get("items", [])
    service_ranges = {
        arg.split("=", 1)[1]
        for pod in api_servers
        for container in pod.get("spec", {}).get("containers", [])
        for arg in container.get("command", [])
        if isinstance(arg, str) and arg.startswith("--service-cluster-ip-range=")
    }
    if len(service_ranges) != 1:
        raise RuntimeError(f"Could not verify one live Kubernetes Service CIDR in {context}")
    return {"podCIDRs": pod_cidrs, "serviceCIDR": next(iter(service_ranges))}


def collect_bootstrap_job_status(context: str, namespace: str, job_name: str) -> dict[str, Any]:
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", job_name):
        raise RuntimeError("Quickstart did not report a valid audited bootstrap Job name")
    job = json.loads(run([
        "kubectl", "--context", context, "-n", namespace, "get", "job", job_name, "-o", "json",
    ]).stdout)
    status = job.get("status", {})
    complete = any(
        condition.get("type") == "Complete" and condition.get("status") == "True"
        for condition in status.get("conditions", [])
    )
    failed_condition = any(
        condition.get("type") == "Failed" and condition.get("status") == "True"
        for condition in status.get("conditions", [])
    )
    succeeded = int(status.get("succeeded", 0) or 0)
    failed = int(status.get("failed", 0) or 0)
    if not complete or failed_condition or succeeded != 1:
        raise RuntimeError(
            f"Audited bootstrap Job is not successfully complete (complete={complete}, "
            f"failedCondition={failed_condition}, succeeded={succeeded}, failedAttempts={failed})"
        )
    return {"result": "PASS", "jobName": job_name, "complete": complete,
            "failedCondition": failed_condition, "succeeded": succeeded, "failedAttempts": failed}


def collect_runtime_images(context: str, cluster: str, namespace: str) -> list[dict[str, Any]]:
    payload = json.loads(run(["kubectl", "--context", context, "-n", namespace, "get", "pods", "-o", "json"]).stdout)
    records: list[dict[str, Any]] = []
    kind_nodes = set(run(["kind", "get", "nodes", "--name", cluster]).stdout.split())
    node_payload = json.loads(run(["kubectl", "--context", context, "get", "nodes", "-o", "json"]).stdout)
    k8s_nodes = {
        str(node.get("metadata", {}).get("name", "")): {
            "uid": str(node.get("metadata", {}).get("uid", "")),
            "architecture": str(node.get("status", {}).get("nodeInfo", {}).get("architecture", "")).lower(),
        }
        for node in node_payload.get("items", [])
    }
    cri_images_by_node: dict[str, dict[str, Any]] = {}
    for pod in payload.get("items", []):
        status = pod.get("status", {})
        metadata = pod.get("metadata", {})
        pod_uid = metadata.get("uid", "")
        owner_refs = metadata.get("ownerReferences", [])
        owner = next((ref for ref in owner_refs if ref.get("controller")), owner_refs[0] if owner_refs else {})
        if is_stale_terminal_runtime_pod(owner.get("kind"), status.get("phase")):
            continue
        for kind in ("initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses"):
            for item in status.get(kind, []):
                cid = str(item.get("containerID", ""))
                node = str(pod.get("spec", {}).get("nodeName", ""))
                node_identity = k8s_nodes.get(node, {})
                if (not cid.startswith("containerd://") or node not in kind_nodes
                        or not node_identity.get("uid")
                        or node_identity.get("architecture") not in {"amd64", "arm64"}):
                    raise RuntimeError(f"Kubernetes runtime identity is incomplete for Pod {pod_uid}")
                state = item.get("state", {})
                state_name = next((name for name, value in state.items() if value), "unknown")
                terminated = state.get("terminated", {}) or {}
                status_record = {
                    "podOwnerKind": str(owner.get("kind", "")),
                    "phase": str(status.get("phase", "")),
                    "containerType": "initContainer" if kind == "initContainerStatuses" else kind,
                    "containerState": state_name,
                    "containerExitCode": terminated.get("exitCode"),
                }
                if not quickstart._is_collectable_runtime_image_container(status_record):
                    raise RuntimeError(
                        "KORDEX container is not running, a successful init container, or a successful completed Job: "
                        f"{pod_uid}/{item.get('name')} (ownerKind={status_record['podOwnerKind'] or 'unknown'}, "
                        f"podPhase={status_record['phase'] or 'unknown'}, state={state_name}, "
                        f"exitCode={terminated.get('exitCode', 'unknown')})"
                    )
                declared_image = quickstart._declared_pod_container_image(pod, kind, str(item.get("name", "")))
                runtime = json.loads(run(["docker", "exec", node, "crictl", "inspect", cid.split("//", 1)[1]]).stdout)
                runtime_status = runtime.get("status", {})
                labels = runtime_status.get("labels", {}) or {}
                if str(runtime_status.get("id", "")).lower() != cid.split("//", 1)[1].lower():
                    raise RuntimeError(f"CRI container ID differs from Kubernetes for {pod_uid}")
                if (labels.get("io.kubernetes.pod.uid") != pod_uid
                        or labels.get("io.kubernetes.pod.name") != metadata.get("name")
                        or labels.get("io.kubernetes.pod.namespace") != metadata.get("namespace")
                        or labels.get("io.kubernetes.container.name") != item.get("name")):
                    raise RuntimeError(f"CRI labels do not bind the live container to Pod {pod_uid}")
                image_ref = str(runtime_status.get("imageRef", ""))
                image_id = str(item.get("imageID", ""))
                if not quickstart._image_ids_refer_to_same_digest(image_ref, image_id):
                    raise RuntimeError(f"Kubernetes and CRI image identity differs for {pod_uid}/{item.get('name')}")
                if node not in cri_images_by_node:
                    cri_images_by_node[node] = json.loads(
                        run(["docker", "exec", node, "crictl", "images", "--output=json"]).stdout
                    )
                cri_image_id = quickstart._resolve_cri_image_id(
                    cri_images_by_node[node], runtime_image_ref=image_ref, pod_image_id=image_id,
                )
                image_spec = json.loads(run([
                    "docker", "exec", node, "crictl", "inspecti", "--output", "json", cri_image_id,
                ]).stdout)
                parsed_image = quickstart.parse_crictl_inspecti_output(json.dumps(image_spec))
                if quickstart._normalize_sha256_digest(parsed_image.get("imageConfigDigest", "")) != cri_image_id:
                    raise RuntimeError(f"CRI image config digest differs from its node-local image ID for {pod_uid}/{item.get('name')}")
                if (parsed_image.get("imageOS") != "linux"
                        or parsed_image.get("imageArchitecture") != node_identity["architecture"]):
                    raise RuntimeError(
                        f"CRI image platform does not match the Kubernetes node for {pod_uid}/{item.get('name')} "
                        f"(image={parsed_image.get('imageOS')}/{parsed_image.get('imageArchitecture')}, "
                        f"node=linux/{node_identity['architecture']})"
                    )
                if not quickstart._cri_image_metadata_matches_refs(
                    parsed_image, runtime_image_ref=image_ref, pod_image_id=image_id,
                ):
                    raise RuntimeError(f"CRI image metadata does not retain the immutable image identity for {pod_uid}/{item.get('name')}")
                labels_config = image_spec.get("info", {}).get("imageSpec", {}).get("config", {}).get("Labels", {}) or {}
                records.append({"clusterUid": context_uid(context), "podUid": pod_uid,
                                "node": node, "nodeUid": node_identity["uid"],
                                "nodeArchitecture": node_identity["architecture"],
                                "container": item.get("name"), "containerId": cid,
                                "podOwnerKind": status_record["podOwnerKind"],
                                "podOwnerName": str(owner.get("name", "")),
                                "podPhase": status_record["phase"],
                                "containerType": status_record["containerType"],
                                "containerState": state_name,
                                "containerExitCode": terminated.get("exitCode"),
                                "declaredImage": declared_image, "imageRef": image_ref,
                                "kubernetesImageID": image_id,
                                "criImageID": cri_image_id,
                                "imageDigest": re.findall(r"sha256:[0-9a-f]{64}", image_ref)[-1],
                                "imageConfigDigest": parsed_image.get("imageConfigDigest", ""),
                                "imageOS": parsed_image.get("imageOS", ""),
                                "imageArchitecture": parsed_image.get("imageArchitecture", ""),
                                "repoDigests": parsed_image.get("repoDigests", []),
                                "sourceRevision": labels_config.get("org.opencontainers.image.revision", "")})
    if not records:
        raise RuntimeError(f"No live KORDEX container runtime identities found in {namespace}")
    return records


def collect_journey_runtime_images(contexts: dict[str, str]) -> dict[str, list[dict[str, Any]]]:
    """Bind partial and completed journey evidence to the actual running OCI images."""
    return {
        HUB: (collect_runtime_images(contexts[HUB], HUB, NAMESPACE)
              + collect_runtime_images(contexts[HUB], HUB, RELAY_NAMESPACE)),
        **{spoke: collect_runtime_images(contexts[spoke], spoke, "kordex-system") for spoke in SPOKES},
    }


def get_spoke_agent_deployment(context: str) -> dict[str, Any]:
    """Find the one Agent Deployment by its pod-template labels, not Helm's generated name."""
    listing = json.loads(run([
        "kubectl", "--context", context, "-n", "kordex-system", "get", "deployments", "-o", "json",
    ]).stdout)
    candidates = []
    for item in listing.get("items", []):
        labels = item.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {})
        if (labels.get("app.kubernetes.io/instance") == "kordex-agent"
                and labels.get("app.kubernetes.io/name") == "kordex-agent"):
            candidates.append(item)
    if len(candidates) != 1:
        raise RuntimeError(f"Expected one KORDEX Agent Deployment in {context}, found {len(candidates)}")
    return candidates[0]


def collect_agent_deployment_readiness(context: str, deployment: dict[str, Any]) -> dict[str, Any]:
    """Capture sanitized Deployment and selected Pod readiness at the assertion boundary."""
    spec = deployment.get("spec")
    selector = spec.get("selector", {}).get("matchLabels", {}) if isinstance(spec, dict) else {}
    if (not isinstance(selector, dict) or not selector
            or any(not isinstance(key, str) or not isinstance(value, str)
                   or "," in key or "," in value for key, value in selector.items())):
        return summarize_agent_deployment_readiness(deployment, {}, pod_query_succeeded=False)
    label_selector = ",".join(f"{key}={selector[key]}" for key in sorted(selector))
    try:
        result = run([
            "kubectl", "--context", context, "-n", "kordex-system", "get", "pods",
            "-l", label_selector, "-o", "json",
        ], timeout=15, check=False)
        if result.returncode != 0:
            return summarize_agent_deployment_readiness(deployment, {}, pod_query_succeeded=False)
        pods_document = json.loads(result.stdout)
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return summarize_agent_deployment_readiness(deployment, {}, pod_query_succeeded=False)
    return summarize_agent_deployment_readiness(deployment, pods_document, pod_query_succeeded=True)


def kind_control_plane_node(cluster_name: str) -> str:
    nodes = run(["kind", "get", "nodes", "--name", cluster_name]).stdout.splitlines()
    if len(nodes) != 1:
        raise RuntimeError(f"Expected one control-plane node container for {cluster_name}")
    return nodes[0]


def install_routed_private_relay(
    *, context: str, deployment: dict[str, Any], cluster_id: str, route: PrivateRoute,
    route_evidence: dict[str, str], state_dir: Path,
) -> dict[str, Any]:
    """Install the existing mTLS relay and move one Agent onto the routed path."""
    relay_started = time.monotonic()
    direct_endpoint = f"https://{route_evidence['hubNodeAddress']}:31444"
    agent_env = deployment.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [{}])[0].get("env", [])
    configured_endpoint = next((item.get("value", "") for item in agent_env
                                if item.get("name") == "KORDEX_CONTROL_PLANE_URL"), "")
    if configured_endpoint != direct_endpoint:
        raise RuntimeError("The isolated spoke was not first enrolled through its verified private route")
    relay_hostname = "relay.kordex.test"
    server_key = state_dir / "pki" / "relay-server.key"
    server_cert = state_dir / "pki" / "relay-server.crt"
    client_key = state_dir / "pki" / "relay-client.key"
    client_cert = state_dir / "pki" / "relay-client.crt"
    client_identity = f"spiffe://kordex.test/kordex/clusters/{cluster_id}"

    def issue_certificate(name: str, key_path: Path, cert_path: Path, san: str, usage: str) -> None:
        ext_path = state_dir / "pki" / f"{name}.ext"
        csr_path = state_dir / "pki" / f"{name}.csr"
        ext_path.write_text(
            f"subjectAltName={san}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
            f"extendedKeyUsage={usage}\n", encoding="utf-8",
        )
        os.chmod(ext_path, 0o600)
        run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key_path),
             "-out", str(csr_path), "-subj", f"/CN={name}"])
        os.chmod(key_path, 0o600)
        run(["openssl", "x509", "-req", "-in", str(csr_path), "-CA", str(state_dir / "pki/ca.crt"),
             "-CAkey", str(state_dir / "pki/ca.key"), "-CAcreateserial", "-out", str(cert_path),
             "-days", "7", "-extfile", str(ext_path)])
        os.chmod(cert_path, 0o600)
        csr_path.unlink(missing_ok=True)
        ext_path.unlink(missing_ok=True)

    issue_certificate("relay-server", server_key, server_cert, f"DNS:{relay_hostname}", "serverAuth")
    issue_certificate("relay-client", client_key, client_cert, f"URI:{client_identity}", "clientAuth")
    protected = (server_key, server_cert, client_key, client_cert)
    if any(path.is_symlink() or path.stat().st_mode & 0o077 for path in protected):
        raise RuntimeError("Private relay test credentials are not stored owner-only")

    hub_context = f"kind-{HUB}"
    relay_namespace = RELAY_NAMESPACE
    server_secret = "kordex-relay-server-tls"
    ca_secret = "kordex-relay-client-ca"
    client_secret = "kordex-agent-relay-mtls"
    ca_path = state_dir / "pki" / "ca.crt"
    # Create the namespace before applying its private-key Secrets.
    run(["kubectl", "--context", hub_context, "create", "namespace", relay_namespace])
    server_yaml = run([
        "kubectl", "--context", hub_context, "-n", relay_namespace, "create", "secret", "tls", server_secret,
        "--cert", str(server_cert), "--key", str(server_key), "--dry-run=client", "-o", "yaml",
    ]).stdout
    run(["kubectl", "--context", hub_context, "apply", "-f", "-"], input_text=server_yaml)
    ca_yaml = run([
        "kubectl", "--context", hub_context, "-n", relay_namespace, "create", "secret", "generic", ca_secret,
        "--from-file", f"ca.crt={ca_path}", "--dry-run=client", "-o", "yaml",
    ]).stdout
    run(["kubectl", "--context", hub_context, "apply", "-f", "-"], input_text=ca_yaml)
    client_yaml = run([
        "kubectl", "--context", context, "-n", "kordex-system", "create", "secret", "tls", client_secret,
        "--cert", str(client_cert), "--key", str(client_key), "--dry-run=client", "-o", "yaml",
    ]).stdout
    run(["kubectl", "--context", context, "apply", "-f", "-"], input_text=client_yaml)
    client_ca_yaml = run([
        "kubectl", "--context", context, "-n", "kordex-system", "create", "secret", "generic",
        "kordex-agent-relay-ca", "--from-file", f"ca.crt={ca_path}", "--dry-run=client", "-o", "yaml",
    ]).stdout
    run(["kubectl", "--context", context, "apply", "-f", "-"], input_text=client_ca_yaml)

    api_service = json.loads(run([
        "kubectl", "--context", hub_context, "-n", NAMESPACE, "get", "service", "kordex-api", "-o", "json",
    ]).stdout)
    api_port = next((int(port["port"]) for port in api_service.get("spec", {}).get("ports", [])
                     if int(port.get("port", 0)) == 8080), 0)
    if api_port != 8080:
        raise RuntimeError("The Hub API Service is not on its expected internal HTTP port")
    api_deployment = json.loads(run([
        "kubectl", "--context", hub_context, "-n", NAMESPACE, "get", "deployment", "kordex-api", "-o", "json",
    ]).stdout)
    api_selector = api_deployment.get("spec", {}).get("selector", {}).get("matchLabels", {})
    if not api_selector or api_selector.get("app.kubernetes.io/component") != "api":
        raise RuntimeError("The relay upstream selector did not identify the existing Hub API workload")

    build = IMAGE_BUILD_EVIDENCE.get("agent-relay", {})
    image = IMAGE_REPOSITORIES["agent-relay"]
    if (build.get("repository") != image or build.get("sourceCommit") != SOURCE_SHA
            or not str(build.get("manifestDigest", "")).startswith("sha256:")):
        raise RuntimeError("Exact-source relay image evidence is incomplete")
    repository = image.rsplit(":", 1)[0]
    cluster_mapping = json.dumps([{"identity": client_identity, "clusterId": cluster_id, "enabled": True}],
                                 separators=(",", ":"), sort_keys=True)
    allowed_source = str(route.private_subnet)
    helm_base = ["helm", "upgrade", "--install", RELAY_RELEASE,
                 str(ROOT / "deployments/helm/kordex-agent-relay"), "--kube-context", hub_context,
                 "--namespace", relay_namespace, "--wait", "--timeout", "180s",
                 "--set", f"image.repository={repository}", "--set", f"image.digest={build['manifestDigest']}",
                 "--set", "image.requireDigest=true", "--set", "api.upstream=http://kordex-api.kordex-qs.svc.cluster.local:8080",
                 "--set", f"api.namespace={NAMESPACE}", "--set-json", f"api.podSelector={json.dumps(api_selector, separators=(',', ':'))}",
                 "--set", f"api.port={api_port}", "--set", f"tls.serverName={relay_hostname}",
                 "--set", f"tls.serverSecretName={server_secret}", "--set", f"tls.clientCASecretName={ca_secret}",
                 "--set-json", f"clientMappings={cluster_mapping}",
                 "--set-json", f"networkPolicy.allowedCIDRs={json.dumps([allowed_source])}",
                 "--set", "replicas=1"]
    run(helm_base, timeout=240)
    service_manifest = render_relay_manifests(
        "nodeport", relay_hostname, [allowed_source], namespace=relay_namespace,
        release_name=RELAY_RELEASE, service_name=RELAY_NODEPORT_SERVICE, node_port=32443,
    )
    run(["kubectl", "--context", hub_context, "apply", "-f", "-"], input_text=service_manifest)
    relay_deployment = discover_relay_deployment(hub_context)
    run(["kubectl", "--context", hub_context, "-n", relay_namespace, "rollout", "status",
         f"deployment/{relay_deployment['metadata']['name']}", "--timeout=180s"], timeout=220)
    service_evidence = verify_relay_nodeport_service(hub_context, relay_deployment)

    # The isolated managed cluster uses its cluster-local DNS to resolve the
    # private relay name. No laptop /etc/hosts override is involved.
    dns = json.loads(run(["kubectl", "--context", context, "-n", "kube-system", "get",
                          "configmap", "coredns", "-o", "json"]).stdout)
    corefile = dns.get("data", {}).get("Corefile", "")
    marker = "    kubernetes cluster.local"
    if marker not in corefile or relay_hostname in corefile:
        raise RuntimeError("The isolated spoke CoreDNS configuration is not in the expected baseline state")
    corefile = corefile.replace(marker,
        f"    hosts {{\n        {route_evidence['hubNodeAddress']} {relay_hostname}\n        fallthrough\n    }}\n{marker}", 1)
    dns["data"]["Corefile"] = corefile
    run(["kubectl", "--context", context, "apply", "-f", "-"], input_text=json.dumps(dns))
    run(["kubectl", "--context", context, "-n", "kube-system", "rollout", "restart", "deployment/coredns"])
    run(["kubectl", "--context", context, "-n", "kube-system", "rollout", "status",
         "deployment/coredns", "--timeout=120s"], timeout=150)

    relay_endpoint = f"https://{relay_hostname}:32443"
    route.restrict_to_port(32443)
    run(["helm", "upgrade", "--install", "kordex-agent", str(ROOT / "deployments/helm/kordex-agent"),
         "--kube-context", context, "--namespace", "kordex-system", "--reuse-values", "--wait", "--timeout", "180s",
         "--set", f"controlPlaneURL={relay_endpoint}", "--set", "caSecretName=",
         "--set", "mtls.enabled=true", "--set", f"mtls.clientCertificateSecretName={client_secret}",
         "--set", "mtls.serverCASecretName=kordex-agent-relay-ca", "--set", f"mtls.serverName={relay_hostname}"], timeout=240)
    run(["kubectl", "--context", context, "-n", "kordex-system", "rollout", "status",
         f"deployment/{deployment['metadata']['name']}", "--timeout=180s"], timeout=220)
    updated_deployment = get_spoke_agent_deployment(context)
    updated_env = updated_deployment.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [{}])[0].get("env", [])
    updated_values = {item.get("name"): item.get("value", "") for item in updated_env}
    if (updated_values.get("KORDEX_CONTROL_PLANE_URL") != relay_endpoint
            or updated_values.get("KORDEX_MTLS_ENABLED") != "true"):
        raise RuntimeError("The enrolled Agent Deployment did not apply its verified private relay settings")
    maintenance_enabled = updated_values.get("KORDEX_ENABLE_MAINTENANCE") == "true"
    if maintenance_enabled:
        raise RuntimeError("The isolated relay profile unexpectedly enabled maintenance")
    return {
        "result": "PASS", "profile": "private mTLS Agent relay over an isolated routed network",
        "initialEnrollmentEndpoint": direct_endpoint,
        "endpoint": relay_endpoint, "serverName": relay_hostname,
        "helmRelease": RELAY_RELEASE, "deploymentName": relay_deployment["metadata"]["name"],
        "service": service_evidence,
        "clusterSpecificIdentityMapping": True, "maintenanceEnabled": maintenance_enabled,
        "relayImage": build, "servicePort": 443, "nodePort": 32443,
        "networkPolicyAllowedSourceCIDR": allowed_source,
        "privateRouterAllowedPorts": {"initialEnrollment": 31444, "agentRelayAfterEnrollment": 32443,
                                       "allOtherSpokeToHubTCPPorts": "DROP"},
        "hubUpstream": "internal Hub API Service only", "route": route_evidence,
        "credentialsStoredOwnerOnly": True,
        "elapsedSeconds": round(time.monotonic() - relay_started, 2),
    }


def run_agent_connectivity_check(context: str, deployment: dict[str, Any], allowed_cidr: str,
                                 *, endpoint: str | None = None, client_secret: str | None = None,
                                 timeout_seconds: float = 45) -> dict[str, Any]:
    """Run the real checker in the Agent Pod, cloning it only for negative overrides."""
    check_started = time.monotonic()
    check_args = ["/kordex-agent", "connectivity-check", "--allowed-cidr", allowed_cidr]
    if endpoint is None and client_secret is None:
        try:
            result = run(["kubectl", "--context", context, "-n", "kordex-system", "exec",
                          f"deployment/{deployment['metadata']['name']}", "--", *check_args],
                         check=False, timeout=max(1, int(timeout_seconds)))
        except subprocess.TimeoutExpired:
            return {"status": "connectivity_check_timeout", "apiResponse": "not_reached",
                    "processExitCode": None,
                    "elapsedSeconds": round(time.monotonic() - check_started, 3)}
        try:
            evidence = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"status": "invalid_result", "apiResponse": "not_reached",
                    "processExitCode": result.returncode,
                    "elapsedSeconds": round(time.monotonic() - check_started, 3)}
        evidence["processExitCode"] = result.returncode
        evidence["elapsedSeconds"] = round(time.monotonic() - check_started, 3)
        return evidence

    template = copy.deepcopy(deployment.get("spec", {}).get("template", {}).get("spec", {}))
    containers = template.get("containers", [])
    if len(containers) != 1:
        raise RuntimeError("Agent connectivity fixture did not find one Agent container")
    container = containers[0]
    env = container.get("env", [])
    if endpoint:
        entry = next((item for item in env if item.get("name") == "KORDEX_CONTROL_PLANE_URL"), None)
        if not entry:
            raise RuntimeError("Agent endpoint is absent from its installed Deployment")
        entry["value"] = endpoint
    container["command"] = check_args
    container.pop("args", None)
    container["name"] = "connectivity-check"
    pod_name = f"kordex-connectivity-check-{secrets.token_hex(4)}"
    template["restartPolicy"] = "Never"
    template["automountServiceAccountToken"] = False
    if client_secret:
        template.setdefault("volumes", []).append({"name": "negative-mtls", "secret": {"secretName": client_secret}})
        container.setdefault("volumeMounts", []).append({
            "name": "negative-mtls", "mountPath": "/var/run/kordex/negative-mtls", "readOnly": True,
        })
        for item in env:
            if item.get("name") == "KORDEX_MTLS_CLIENT_CERT_FILE":
                item["value"] = "/var/run/kordex/negative-mtls/tls.crt"
            elif item.get("name") == "KORDEX_MTLS_CLIENT_KEY_FILE":
                item["value"] = "/var/run/kordex/negative-mtls/tls.key"
    pod = {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": pod_name, "namespace": "kordex-system",
                        "labels": {"app.kubernetes.io/name": "kordex-connectivity-check"}},
           "spec": template}
    run(["kubectl", "--context", context, "apply", "-f", "-"], input_text=json.dumps(pod))
    try:
        deadline = time.monotonic() + 60
        pod_state: dict[str, Any] = {}
        while time.monotonic() < deadline:
            pod_state = json.loads(run(["kubectl", "--context", context, "-n", "kordex-system", "get",
                                        "pod", pod_name, "-o", "json"]).stdout)
            phase = pod_state.get("status", {}).get("phase")
            if phase in {"Succeeded", "Failed"}:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Agent connectivity check did not finish within 60 seconds")
        logs = run(["kubectl", "--context", context, "-n", "kordex-system", "logs", f"pod/{pod_name}"]).stdout
        try:
            result = json.loads(logs)
        except json.JSONDecodeError:
            result = {"status": "invalid_result", "apiResponse": "not_reached"}
        terminated = pod_state.get("status", {}).get("containerStatuses", [{}])[0].get("state", {}).get("terminated", {})
        result["processExitCode"] = terminated.get("exitCode")
        result["elapsedSeconds"] = round(time.monotonic() - check_started, 3)
        return result
    finally:
        run(["kubectl", "--context", context, "-n", "kordex-system", "delete", "pod", pod_name,
             "--ignore-not-found=true", "--wait=true", "--timeout=30s"], check=False, timeout=40)


def run_bounded_relay_connectivity_check(
    *, context: str, agent_deployment: dict[str, Any], relay_deployment: dict[str, Any],
    allowed_cidr: str, evidence_stage: str, expected_status: str, expected_exit_code: int,
    deadline_seconds: int = 30,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check real Agent-to-relay auth, retrying only a DNS-verified pre-TLS TCP failure."""
    started = time.monotonic()
    deadline = started + deadline_seconds
    attempts: list[dict[str, Any]] = []
    final_result: dict[str, Any] = {}
    for attempt in range(1, 7):
        remaining = deadline - time.monotonic()
        # Reserve time to capture fresh Pod and EndpointSlice state after the request.
        if remaining <= 6:
            break
        attempt_started = time.monotonic()
        result = run_agent_connectivity_check(
            context, agent_deployment, allowed_cidr,
            timeout_seconds=min(8, remaining - 6),
        )
        result_evidence = sanitize_connectivity_evidence(
            result, elapsed_seconds=result.get("elapsedSeconds", 0.0),
        )
        remaining = deadline - time.monotonic()
        query_timeout = max(1, min(3, int(remaining / 2)))
        relay_state = relay_runtime_snapshot(
            f"kind-{HUB}", relay_deployment,
            require_ready_service=False, query_timeout=query_timeout, include_service=False,
        )
        ready_pods = [pod for pod in relay_state["pods"] if pod.get("ready") is True]
        endpoint_names = {endpoint.get("targetName") for endpoint in relay_state["service"].get("endpoints", [])}
        endpoint_ready = (
            len(ready_pods) == 1
            and ready_pods[0].get("name") in endpoint_names
            and relay_state["service"].get("readyEndpoints") == 1
        )
        attempt_evidence = {
            "attempt": attempt,
            "connectivity": result_evidence,
            "relayReadyEndpointServing": endpoint_ready,
            "relayRuntime": relay_state,
            "attemptElapsedSeconds": round(time.monotonic() - attempt_started, 3),
        }
        attempts.append(attempt_evidence)
        checkpoint_journey(evidence_stage, "authenticated_connectivity_attempt", attempt_evidence)
        final_result = result

        if (result.get("status") == expected_status and result.get("processExitCode") == expected_exit_code
                and endpoint_ready):
            break
        if not is_transient_relay_transport_failure(result) or not endpoint_ready:
            break
        remaining = deadline - time.monotonic()
        if attempt < 6 and remaining > 0:
            time.sleep(min(1.0, remaining))

    elapsed = round(time.monotonic() - started, 3)
    accepted = (final_result.get("status") == expected_status
                and final_result.get("processExitCode") == expected_exit_code
                and bool(attempts) and attempts[-1].get("relayReadyEndpointServing") is True)
    summary = {
        "expectedStatus": expected_status,
        "expectedProcessExitCode": expected_exit_code,
        "expectedOutcomeObserved": accepted,
        "attemptCount": len(attempts),
        "deadlineSeconds": deadline_seconds,
        "elapsedSeconds": elapsed,
        "attempts": attempts,
        "finalConnectivity": sanitize_connectivity_evidence(
            final_result, elapsed_seconds=final_result.get("elapsedSeconds", 0.0),
        ),
    }
    checkpoint_journey(evidence_stage, "bounded_connectivity_result", {
        key: value for key, value in summary.items() if key != "attempts"
    })
    return final_result, summary


def create_private_client_identity(state_dir: Path, identity: str) -> tuple[Path, Path]:
    """Create a CA-valid client certificate for the negative relay mapping case."""
    key = state_dir / "pki" / "relay-unmapped-client.key"
    cert = state_dir / "pki" / "relay-unmapped-client.crt"
    csr = state_dir / "pki" / "relay-unmapped-client.csr"
    ext = state_dir / "pki" / "relay-unmapped-client.ext"
    ext.write_text(
        f"subjectAltName=URI:{identity}\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n", encoding="utf-8",
    )
    os.chmod(ext, 0o600)
    run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(csr), "-subj", "/CN=unmapped relay test identity"])
    os.chmod(key, 0o600)
    run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(state_dir / "pki/ca.crt"),
         "-CAkey", str(state_dir / "pki/ca.key"), "-CAcreateserial", "-out", str(cert), "-days", "7",
         "-extfile", str(ext)])
    os.chmod(cert, 0o600)
    csr.unlink(missing_ok=True)
    ext.unlink(missing_ok=True)
    return cert, key


def set_relay_mapping(identity: str, cluster_id: str, enabled: bool) -> dict[str, Any]:
    mapping = json.dumps([{"identity": identity, "clusterId": cluster_id, "enabled": enabled}],
                         separators=(",", ":"), sort_keys=True)
    run(["helm", "upgrade", "--install", RELAY_RELEASE,
         str(ROOT / "deployments/helm/kordex-agent-relay"), "--kube-context", f"kind-{HUB}",
         "--namespace", RELAY_NAMESPACE, "--reuse-values", "--wait", "--timeout", "180s",
         "--set-json", f"clientMappings={mapping}"], timeout=240)
    hub_context = f"kind-{HUB}"
    deployment = discover_relay_deployment(hub_context)
    run(["kubectl", "--context", hub_context, "-n", RELAY_NAMESPACE, "rollout", "status",
         f"deployment/{deployment['metadata']['name']}", "--timeout=180s"], timeout=220)
    verify_relay_nodeport_service(hub_context, deployment)
    return deployment


def main() -> int:
    OUT.mkdir(mode=0o700, parents=True, exist_ok=False)
    checkpoint_journey("environment_setup", "journey_started", {
        "sourceCommit": SOURCE_SHA, "restartScenario": RESTART_SCENARIO,
        "selectedRestartComponents": list(RESTART_COMPONENTS),
        "keycloakVariant": KEYCLOAK_VARIANT,
        "managementPreflightGateRequired": MANAGEMENT_PREFLIGHT_GATE,
    })
    STATE.mkdir(mode=0o700, parents=True)
    tools = copy_cli_fixture()
    cli_identity = cli_artifact_identity(tools)
    checkpoint_journey("environment_setup", "source_free_cli_identity", cli_identity)
    contexts = {HUB: f"kind-{HUB}"}
    if not MANAGEMENT_PREFLIGHT_ONLY:
        contexts.update({name: f"kind-{name}" for name in SPOKES})
    uids = {name: context_uid(contexts[name]) for name in contexts}
    if len(set(uids.values())) != len(contexts):
        raise RuntimeError("Hub and managed Kind clusters do not have distinct Kubernetes identities")
    network_ranges: dict[str, Any] = {}
    if not MANAGEMENT_PREFLIGHT_ONLY:
        network_ranges = {spoke: cluster_network_ranges(contexts[spoke]) for spoke in SPOKES}
        if (len({tuple(value["podCIDRs"]) for value in network_ranges.values()}) != 1
                or len({value["serviceCIDR"] for value in network_ranges.values()}) != 1):
            raise RuntimeError("Independent managed clusters did not exercise overlapping Pod and Service CIDRs")

    # Wrong target must fail before namespace, state, or credentials are written.
    if not MANAGEMENT_PREFLIGHT_ONLY:
        wrong = run([str(tools), "install", "--context", contexts[HUB], "--expected-kube-system-uid", uids[SPOKES[0]],
                     "--namespace", "kordex-wrong-target", "--state-dir", str(OUT / "wrong-target-state")], check=False)
        if wrong.returncode == 0 or "Target cluster UID mismatch" not in (wrong.stderr + wrong.stdout):
            raise RuntimeError("Wrong-context installation was not rejected with the immutable cluster UID check")
        if run(["kubectl", "--context", contexts[HUB], "get", "namespace", "kordex-wrong-target"], check=False).returncode == 0:
            raise RuntimeError("Wrong-context rejection created resources in the target cluster")

    browser = OIDCBrowser(STATE)
    try:
        install_cmd = [str(tools), "install", "--profile", "quickstart", "--context", contexts[HUB],
                       "--expected-kube-system-uid", uids[HUB], "--namespace", NAMESPACE, "--state-dir", str(STATE),
                       "--cp-image-repo", "localhost:5000/kordex-control-plane", "--cp-image-tag", "ci",
                       "--dash-image-repo", "localhost:5000/kordex-dashboard", "--dash-image-tag", "ci"]
        install, install_elapsed = browser.run_cli(install_cmd, setup_admin=True)
        if install.get("maintenanceEnabled") is not False or install.get("manualCredentialsHandled") != 1:
            raise RuntimeError("Quickstart did not finish guided admin setup in observe-only mode")
        if install_elapsed >= 600 or install.get("elapsedSeconds", install_elapsed) >= 600:
            raise RuntimeError(f"Quickstart Hub installation exceeded the 10-minute target: {install_elapsed}s")
        if not all(install.get(field) for field in ("orgId", "siteId", "fleetId")):
            raise RuntimeError("Quickstart did not create or verify its default organization, site, and fleet")
        checkpoint_journey("keycloak_auth_timeline", "post_install_runtime_state", {
            "installerCompleted": True,
            "oidcDiscoverySucceeded": True,
            **auth_dependency_runtime_snapshot(contexts[HUB]),
        })
        secret_dir = STATE / "secrets"
        pki_dir = STATE / "pki"
        private_files = [path for path in secret_dir.iterdir() if path.is_file()]
        private_files.extend(path for path in pki_dir.glob("*.key") if path.is_file())
        protected_directories = (STATE, secret_dir, pki_dir)
        if (not private_files
                or any(path.is_symlink() or path.stat().st_mode & 0o077 for path in private_files)
                or any(path.is_symlink() or path.stat().st_mode & 0o077 for path in protected_directories)):
            raise RuntimeError("Quickstart generated credential or signing material without owner-only permissions")
        database_roles = run([
            "kubectl", "--context", contexts[HUB], "-n", NAMESPACE, "exec", "deploy/kordex-postgres", "--",
            "psql", "-U", "postgres", "-d", "postgres", "-At", "-c",
            "SELECT rolname FROM pg_roles WHERE rolname IN ('kordex_migrator','kordex_runtime','kordex_keycloak') ORDER BY rolname",
        ]).stdout.splitlines()
        if database_roles != ["kordex_keycloak", "kordex_migrator", "kordex_runtime"]:
            raise RuntimeError("Quickstart did not initialize its isolated PostgreSQL roles automatically")
        grants = run([
            "kubectl", "--context", contexts[HUB], "-n", NAMESPACE, "exec", "deploy/kordex-postgres", "--",
            "psql", "-U", "postgres", "-d", "kordex", "-At", "-c",
            "SELECT has_database_privilege('kordex_runtime','kordex','CONNECT') AND has_schema_privilege('kordex_runtime','public','USAGE')",
        ]).stdout.strip()
        if grants != "t":
            raise RuntimeError("Quickstart did not initialize the restricted runtime database grants automatically")
        if MANAGEMENT_PREFLIGHT_ONLY or MANAGEMENT_PREFLIGHT_GATE:
            runtime: list[dict[str, Any]] = []
            runtime_identity_failure: str | None = None
            try:
                runtime = collect_runtime_images(contexts[HUB], HUB, NAMESPACE)
            except Exception:
                # Persist a bounded category rather than a command error that
                # could contain private runtime details.
                runtime_identity_failure = "runtime_image_identity_unavailable"
            diagnostic_keycloak = [item for item in runtime if item.get("container") == "keycloak"]
            expected_config = os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_CONFIG", "")
            runtime_image_verified = False
            if runtime_identity_failure is None and len(diagnostic_keycloak) == 1:
                keycloak_record = diagnostic_keycloak[0]
                try:
                    if KEYCLOAK_VARIANT == "db-health":
                        runtime_image_verified = (
                            bool(expected_config)
                            and is_verified_diagnostic_keycloak_runtime(
                                keycloak_record,
                                expected_image=os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_IMAGE", ""),
                                expected_config_digest=expected_config,
                                expected_source_revision=SOURCE_SHA,
                            )
                            and os.environ.get("KORDEX_QS_KEYCLOAK_BASE_IMAGE")
                            == QUICKSTART_LOCK["images"]["keycloak"]["reference"]
                        )
                    else:
                        quickstart.verify_quickstart_supporting_image_runtime(
                            QUICKSTART_LOCK["images"]["keycloak"],
                            declared_image=keycloak_record["declaredImage"],
                            node_architecture=keycloak_record["nodeArchitecture"],
                            runtime_image_ref=keycloak_record["imageRef"],
                            kubernetes_image_id=keycloak_record["kubernetesImageID"],
                            image_config_digest=keycloak_record["imageConfigDigest"],
                            repo_digests=keycloak_record["repoDigests"],
                        )
                        runtime_image_verified = True
                except (KeyError, TypeError, ValueError, RuntimeError):
                    runtime_image_verified = False
            if runtime_identity_failure is None and not runtime_image_verified:
                runtime_identity_failure = "runtime_image_identity_mismatch"
            try:
                snapshot = keycloak_database_health_snapshot(
                    contexts[HUB], include_negative_controls=True,
                )
            except Exception as exc:
                snapshot = {
                    "mode": "db-health", "querySucceeded": False,
                    "failureClass": classify_management_probe_exception(exc),
                }
            controls = snapshot.pop("negativeControls", None) if snapshot.get("querySucceeded") is True else None
            if not isinstance(controls, dict):
                controls = {
                    "cleartextProtocol": {
                        "rejected": False, "failureClass": "not_run_after_endpoint_failure",
                    },
                    "unavailableEndpoint": {
                        "rejected": False, "failureClass": "not_run_after_endpoint_failure",
                    },
                }
            failure_class = runtime_identity_failure or classify_management_preflight_failure(
                runtime_image_verified=runtime_image_verified, snapshot=snapshot, controls=controls,
            )
            preflight_evidence = {
                "result": "PASS" if failure_class is None else "FAIL",
                "failureClass": failure_class or "none",
                "sourceCommit": SOURCE_SHA,
                "installedCli": cli_identity,
                "runningHubImages": runtime,
                "expectedDiagnosticImageConfigDigest": expected_config or None,
                "keycloakImageVerified": runtime_image_verified,
                "managementConfiguration": {
                    "scheme": "https (inherited from the main Keycloak TLS listener)",
                    "port": 9000,
                    "relativePath": "/",
                    "access": "direct IPv4 loopback to the private kubectl port-forward",
                    "tlsServerName": "keycloak.localhost",
                    "tlsVerification": "Quickstart CA and keycloak.localhost SAN",
                    "ambientProxyBypass": "explicit for the loopback port-forward only",
                },
                "healthAndMetrics": snapshot,
                "negativeControls": controls,
                "scope": (
                    "management-only preflight; no managed spokes or restart sequence"
                    if MANAGEMENT_PREFLIGHT_ONLY else
                    "required management preflight before continuing the full diagnostic customer journey"
                ),
                "fullJourneyContinuesAfterPass": MANAGEMENT_PREFLIGHT_GATE,
            }
            checkpoint_journey("keycloak_management_preflight", "management_endpoint_checked", preflight_evidence)
            preflight_path = OUT / "keycloak-management-preflight.json"
            preflight_path.write_text(json.dumps(preflight_evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            (OUT / "SHA256SUMS").write_text(
                f"{hashlib.sha256(preflight_path.read_bytes()).hexdigest()}  {preflight_path.name}\n",
                encoding="ascii",
            )
            print(json.dumps({"result": preflight_evidence["result"],
                              "sourceCommit": SOURCE_SHA, "evidence": str(preflight_path),
                              "failureClass": preflight_evidence["failureClass"]}, sort_keys=True))
            if not management_preflight_result_allows_full_journey(preflight_evidence.get("result")):
                raise RuntimeError(
                    "Focused Keycloak management preflight failed "
                    f"(failureClass={preflight_evidence['failureClass']})"
                )
            if MANAGEMENT_PREFLIGHT_ONLY:
                return 0
            checkpoint_journey("keycloak_management_preflight", "gate_passed_before_full_customer_journey", {
                "sourceCommit": SOURCE_SHA,
                "keycloakVariant": KEYCLOAK_VARIANT,
                "preflightResult": "PASS",
            })
        dashboard = browser.dashboard_login(
            install["dashboardUrl"], install["oidcIssuer"], STATE / "pki/ca.crt",
        )
        checkpoint_journey("keycloak_auth_timeline", "dashboard_oidc_completed", {
            "result": dashboard.get("result"),
            "elapsedSeconds": dashboard.get("elapsedSeconds"),
            "sessionStatus": dashboard.get("sessionStatus"),
            "loginFormSubmitted": dashboard.get("loginFormSubmitted"),
        })

        private_cidr_text = os.environ.get("KORDEX_QS_PRIVATE_CIDR", "")
        try:
            private_cidr = ipaddress.ip_network(private_cidr_text, strict=True)
        except ValueError:
            raise RuntimeError("Quickstart isolated-spoke private network was not provisioned") from None
        if not isinstance(private_cidr, ipaddress.IPv4Network) or not private_cidr.is_private:
            raise RuntimeError("Quickstart isolated-spoke route is not a private IPv4 network")
        route = PrivateRoute("kordex-qs-spoke-c-net", private_cidr)
        route_evidence = route.establish(
            kind_control_plane_node(HUB), kind_control_plane_node(SPOKES[2]), str(install["hubIp"]),
        )
        # Keep the normal KORDEX connect workflow; only the customer-provided
        # endpoint changes for the separately routed third cluster.
        state_path = STATE / "quickstart-state.json"
        private_state = json.loads(quickstart.read_owner_private_file(state_path, maximum_bytes=65536).decode("utf-8"))
        private_state["spokeApiUrl"] = f"https://{route_evidence['hubNodeAddress']}:31444"
        quickstart.write_private_json(state_path, private_state)

        spokes: list[dict[str, Any]] = []
        connect_elapsed: dict[str, float] = {}
        for index, spoke in enumerate(SPOKES, start=1):
            result, elapsed = browser.run_cli([
                str(tools), "connect", "--profile", "observer", "--context", contexts[spoke],
                "--expected-spoke-kube-system-uid", uids[spoke], "--cluster-name", f"quickstart-spoke-{index}",
                "--state-dir", str(STATE), "--agent-image-repo", "localhost:5000/kordex-agent", "--agent-image-tag", "ci",
            ])
            if result.get("connected") is not True or result.get("spokeClusterUid") != uids[spoke]:
                raise RuntimeError(f"Spoke {index} did not enroll and report fresh authenticated inventory")
            if result.get("manualTokenCopy") is not False or elapsed >= 300:
                raise RuntimeError(f"Spoke {index} exceeded the enrollment target or required a copied token")
            deployment = get_spoke_agent_deployment(contexts[spoke])
            ready_replicas = deployment.get("status", {}).get("readyReplicas", 0)
            desired_replicas = deployment.get("spec", {}).get("replicas", 0)
            if desired_replicas != 1 or ready_replicas != 1:
                raise RuntimeError(f"Spoke {index} Agent Deployment is not Ready 1/1")
            result["agentReadiness"] = {"readyReplicas": ready_replicas, "desiredReplicas": desired_replicas}
            result["agentDeploymentName"] = deployment["metadata"]["name"]
            spokes.append(result)
            connect_elapsed[spoke] = elapsed

        private_relay = install_routed_private_relay(
            context=contexts[SPOKES[2]], deployment=get_spoke_agent_deployment(contexts[SPOKES[2]]),
            cluster_id=spokes[2]["clusterId"], route=route, route_evidence=route_evidence, state_dir=STATE,
        )
        spoke_c_deployment = get_spoke_agent_deployment(contexts[SPOKES[2]])
        approved_relay_cidr = f"{route_evidence['hubNodeAddress']}/32"
        relay_check = run_agent_connectivity_check(contexts[SPOKES[2]], spoke_c_deployment, approved_relay_cidr)
        checkpoint_connectivity("relay_initial_authentication", "connectivity_check", relay_check)
        if (relay_check.get("status") != "verified" or relay_check.get("processExitCode") != 0
                or relay_check.get("privateDNSVerified") is not True
                or relay_check.get("relayReachable") is not True or relay_check.get("tlsIdentityVerified") is not True
                or relay_check.get("clientCertificateAccepted") is not True
                or relay_check.get("clusterIdentityMatches") is not True or relay_check.get("agentIdentityMatches") is not True):
            raise RuntimeError("The managed Agent did not verify DNS, private routing, TLS, mTLS, and its signed identity through the relay")
        private_relay["agentConnectivityCheck"] = relay_check

        direct_api_check = run_agent_connectivity_check(
            contexts[SPOKES[2]], spoke_c_deployment, approved_relay_cidr,
            endpoint="https://relay.kordex.test:31444",
        )
        checkpoint_connectivity("direct_api_denial", "connectivity_check", direct_api_check)
        if direct_api_check.get("status") != "relay_unreachable" or direct_api_check.get("processExitCode") != 1:
            raise RuntimeError("The isolated spoke could still reach the Hub API NodePort outside the Agent relay")
        private_relay["directManagementApiDenied"] = direct_api_check

        wrong_identity = f"spiffe://kordex.test/kordex/clusters/{secrets.token_hex(16)}"
        wrong_cert, wrong_key = create_private_client_identity(STATE, wrong_identity)
        wrong_secret = "kordex-agent-relay-unmapped-test"
        wrong_secret_yaml = run([
            "kubectl", "--context", contexts[SPOKES[2]], "-n", "kordex-system", "create", "secret", "tls",
            wrong_secret, "--cert", str(wrong_cert), "--key", str(wrong_key), "--dry-run=client", "-o", "yaml",
        ]).stdout
        run(["kubectl", "--context", contexts[SPOKES[2]], "apply", "-f", "-"], input_text=wrong_secret_yaml)
        try:
            wrong_identity_check = run_agent_connectivity_check(
                contexts[SPOKES[2]], spoke_c_deployment, approved_relay_cidr, client_secret=wrong_secret,
            )
        finally:
            run(["kubectl", "--context", contexts[SPOKES[2]], "-n", "kordex-system", "delete", "secret",
                 wrong_secret, "--ignore-not-found=true"])
        checkpoint_connectivity("wrong_cluster_identity", "connectivity_check", wrong_identity_check)
        if (wrong_identity_check.get("status") != "relay_authorization_rejected"
                or wrong_identity_check.get("processExitCode") != 1
                or wrong_identity_check.get("clientCertificateAccepted") is not True):
            raise RuntimeError("The relay accepted a CA-valid but cluster-unmapped client certificate")
        private_relay["wrongClusterCertificateRejected"] = wrong_identity_check

        route_interruption_at = datetime.now(timezone.utc)
        checkpoint_journey("private_route_interruption", "route_blocking_started", {
            "observedAt": route_interruption_at.isoformat(),
        })
        route.block_forwarding()
        try:
            route_outage_check = run_agent_connectivity_check(
                contexts[SPOKES[2]], spoke_c_deployment, approved_relay_cidr,
            )
        finally:
            route.restrict_to_port(32443)
        checkpoint_connectivity("private_route_interruption", "route_failure_observed", route_outage_check)
        if route_outage_check.get("status") != "relay_unreachable" or route_outage_check.get("processExitCode") != 1:
            raise RuntimeError("The Agent connectivity check did not identify the routed network interruption")
        recovered_check = run_agent_connectivity_check(
            contexts[SPOKES[2]], spoke_c_deployment, approved_relay_cidr,
        )
        checkpoint_connectivity("private_route_interruption", "route_restored_authenticated", recovered_check)
        if recovered_check.get("status") != "verified" or recovered_check.get("processExitCode") != 0:
            raise RuntimeError("The isolated Agent did not reconnect after the private route was restored")
        private_relay["privateRouteInterruption"] = {
            "failedBoundary": route_outage_check.get("status"),
            "automaticReconnectCheck": recovered_check,
        }

        relay_deployment = discover_relay_deployment(f"kind-{HUB}")
        relay_deployment_name = relay_deployment["metadata"]["name"]
        relay_before_restart = relay_runtime_snapshot(f"kind-{HUB}", relay_deployment)
        old_pod_uids = {pod.get("uid") for pod in relay_before_restart["pods"] if pod.get("uid")}
        checkpoint_journey("relay_restart", "before_restart", relay_before_restart)
        relay_restart_requested_at = datetime.now(timezone.utc)
        run(["kubectl", "--context", f"kind-{HUB}", "-n", RELAY_NAMESPACE, "rollout", "restart",
             f"deployment/{relay_deployment_name}"])
        run(["kubectl", "--context", f"kind-{HUB}", "-n", RELAY_NAMESPACE, "rollout", "status",
             f"deployment/{relay_deployment_name}", "--timeout=180s"], timeout=220)
        # rollout status confirms the new ReplicaSet is ready, but Kubernetes
        # can still be terminating the previous Pod. Bound the follow-up by
        # that Pod's configured grace period plus a small EndpointSlice/API
        # propagation allowance; do not treat deletionTimestamp as termination.
        configured_grace = relay_before_restart["deployment"].get("terminationGracePeriodSeconds")
        if type(configured_grace) is not int or configured_grace < 0:
            raise RuntimeError("Relay Deployment has no valid termination grace period")
        relay_convergence_deadline = time.monotonic() + configured_grace + 5
        relay_after_restart: dict[str, Any] | None = None
        relay_after_snapshot: dict[str, Any] | None = None
        relay_restart_state: dict[str, Any] = {"accepted": False}
        relay_convergence_attempt = 0
        while True:
            relay_convergence_attempt += 1
            relay_after_restart = discover_relay_deployment(f"kind-{HUB}")
            relay_after_snapshot = relay_runtime_snapshot(
                f"kind-{HUB}", relay_after_restart, require_ready_service=False,
            )
            relay_restart_state = relay_restart_recovery_state(relay_after_snapshot, old_pod_uids)
            old_pod_uids_active = active_old_relay_pod_uids(old_pod_uids, relay_after_snapshot["pods"])
            relay_after_snapshot["restart"] = {
                "requestedAt": relay_restart_requested_at.isoformat(),
                "attempt": relay_convergence_attempt,
                "oldPodTerminated": not old_pod_uids_active,
                "oldPodUIDsStillActive": old_pod_uids_active,
                **relay_restart_state,
            }
            checkpoint_journey("relay_restart", "replacement_endpoint_convergence_attempt", relay_after_snapshot)
            if relay_restart_state["accepted"]:
                break
            remaining = relay_convergence_deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(1.0, remaining))
        assert relay_after_restart is not None and relay_after_snapshot is not None
        checkpoint_journey("relay_restart", "replacement_ready_and_routed", relay_after_snapshot)
        if not relay_restart_state["accepted"]:
            raise RuntimeError(
                "Relay restart did not terminate the prior process and route the Ready endpoint to the replacement Pod"
            )
        spoke_c_deployment = get_spoke_agent_deployment(contexts[SPOKES[2]])
        post_relay_restart, reconnect_summary = run_bounded_relay_connectivity_check(
            context=contexts[SPOKES[2]], agent_deployment=spoke_c_deployment,
            relay_deployment=relay_after_restart, allowed_cidr=approved_relay_cidr,
            evidence_stage="relay_restart", expected_status="verified", expected_exit_code=0,
        )
        if not reconnect_summary["expectedOutcomeObserved"]:
            raise RuntimeError("The Agent did not authenticate after a relay restart")
        private_relay["relayRestartReconnect"] = {
            **reconnect_summary,
        }

        relay_identity = f"spiffe://kordex.test/kordex/clusters/{spokes[2]['clusterId']}"
        disabled_relay_deployment = set_relay_mapping(
            relay_identity, spokes[2]["clusterId"], False,
        )
        revoked_mapping_check: dict[str, Any] = {}
        revoked_mapping_summary: dict[str, Any] = {}
        try:
            revoked_mapping_check, revoked_mapping_summary = run_bounded_relay_connectivity_check(
                context=contexts[SPOKES[2]],
                agent_deployment=get_spoke_agent_deployment(contexts[SPOKES[2]]),
                relay_deployment=disabled_relay_deployment, allowed_cidr=approved_relay_cidr,
                evidence_stage="relay_mapping_revocation",
                expected_status="relay_authorization_rejected", expected_exit_code=1,
            )
        finally:
            restored_relay_deployment = set_relay_mapping(
                relay_identity, spokes[2]["clusterId"], True,
            )
        checkpoint_journey("relay_mapping_revocation", "disabled_identity_result", {
            "expectedOutcomeObserved": revoked_mapping_summary.get("expectedOutcomeObserved") is True,
            "attemptCount": revoked_mapping_summary.get("attemptCount", 0),
            "finalConnectivity": sanitize_connectivity_evidence(
                revoked_mapping_check, elapsed_seconds=revoked_mapping_check.get("elapsedSeconds", 0.0),
            ),
        })
        if (revoked_mapping_check.get("status") != "relay_authorization_rejected"
                or revoked_mapping_check.get("processExitCode") != 1
                or revoked_mapping_summary.get("expectedOutcomeObserved") is not True
                or revoked_mapping_check.get("privateDNSVerified") is not True
                or revoked_mapping_check.get("relayReachable") is not True
                or revoked_mapping_check.get("tlsIdentityVerified") is not True
                or revoked_mapping_check.get("clientCertificateAccepted") is not True
                or revoked_mapping_check.get("apiResponse") != "relay_authorization_rejected"):
            raise RuntimeError("The relay did not reject an explicitly disabled cluster mapping")
        final_relay_check, restored_mapping_summary = run_bounded_relay_connectivity_check(
            context=contexts[SPOKES[2]], agent_deployment=get_spoke_agent_deployment(contexts[SPOKES[2]]),
            relay_deployment=restored_relay_deployment, allowed_cidr=approved_relay_cidr,
            evidence_stage="relay_mapping_restore", expected_status="verified", expected_exit_code=0,
        )
        if (final_relay_check.get("status") != "verified" or final_relay_check.get("processExitCode") != 0
                or restored_mapping_summary.get("expectedOutcomeObserved") is not True):
            raise RuntimeError("The Agent did not reconnect after its approved relay mapping was restored")
        private_relay["mappingRevocationAndRestore"] = {
            "revokedMappingRejected": revoked_mapping_summary,
            "restoredMappingAccepted": restored_mapping_summary,
        }

        inventory_page = browser._page(new=True)
        inventory_page.goto(install["dashboardUrl"] + "/overview", wait_until="domcontentloaded", timeout=30000)
        fresh_inventory_deadline = time.monotonic() + 120
        inventory_poll_started = time.monotonic()
        inventory_poll_attempts = 0
        inventory_observation: dict[str, Any] = {}
        inventory_path = "/api/kordex/dashboard/clusters?limit=500"
        while time.monotonic() < fresh_inventory_deadline:
            inventory_poll_attempts += 1
            response = browser._dashboard_api(
                inventory_page, inventory_path, organization_id=install["orgId"],
            )
            inventory_observation = summarize_dashboard_inventory_observation(
                response.get("status"), response.get("payload"),
                cluster_name="quickstart-spoke-3", baseline=route_interruption_at,
            )
            if inventory_observation.get("failedBoundary") is not None:
                break
            if (inventory_observation.get("connected") is True
                    and inventory_observation.get("observationAdvancedAfterBaseline") is True):
                break
            time.sleep(min(2.0, max(0.0, fresh_inventory_deadline - time.monotonic())))
        fresh_inventory_evidence = {
            **inventory_observation,
            "clusterName": "quickstart-spoke-3",
            "routeInterruptionAt": route_interruption_at.isoformat(),
            "pollAttempts": inventory_poll_attempts,
            "deadlineSeconds": 120,
            "elapsedSeconds": round(time.monotonic() - inventory_poll_started, 3),
        }
        checkpoint_journey("fresh_inventory_recovery", "dashboard_inventory_observed", fresh_inventory_evidence)
        if (fresh_inventory_evidence.get("failedBoundary") is not None
                or fresh_inventory_evidence.get("connected") is not True
                or fresh_inventory_evidence.get("observationAdvancedAfterBaseline") is not True):
            raise RuntimeError(
                "Authenticated Dashboard inventory did not advance after the routed interruption "
                f"(failedBoundary={fresh_inventory_evidence.get('failedBoundary') or 'inventory_stale_or_disconnected'})"
            )
        private_relay["freshInventoryAfterRecovery"] = fresh_inventory_evidence

        recovery_stepup = browser.verify_real_recovery_stepup(
            install["dashboardUrl"], install["oidcIssuer"], spokes[0]["clusterId"],
            install["orgId"], STATE,
        )
        checkpoint_journey("keycloak_auth_timeline", "recovery_stepup_completed", {
            "result": recovery_stepup.get("result"),
            "sessionVerification": recovery_stepup.get("sessionVerification"),
            "requiredAcrRequested": recovery_stepup.get("requiredAcrRequested"),
            "freshAuthTimeAccepted": recovery_stepup.get("freshAuthTimeAccepted"),
        })

        first_inventory_seconds = install_elapsed + sum(connect_elapsed.values())
        if first_inventory_seconds >= 900:
            raise RuntimeError(f"Three-cluster first useful inventory exceeded 15 minutes: {first_inventory_seconds}s")

        status, status_elapsed = browser.run_cli([str(tools), "status", "--state-dir", str(STATE)])
        cluster_rows = status.get("clusters", [])
        if len(cluster_rows) != len(SPOKES) or any(row.get("connected") is not True for row in cluster_rows):
            raise RuntimeError("Quickstart status did not show all three managed clusters connected and fresh")
        status_by_name = {row.get("name"): row for row in cluster_rows}
        expected_names = {f"quickstart-spoke-{index}" for index in range(1, len(SPOKES) + 1)}
        if (set(status_by_name) != expected_names
                or any(status_by_name[item["clusterName"]]["id"] != item["clusterId"] for item in spokes)
                or len({item["spokeClusterUid"] for item in spokes}) != len(SPOKES)):
            raise RuntimeError("Status did not preserve three independently identified managed clusters")
        status_ids = {row.get("id") for row in cluster_rows}

        doctor = run([str(tools), "doctor", "--offline", "--output", "json"], timeout=120)
        doctor_json = json.loads(doctor.stdout)
        if doctor_json.get("readOnly") is not True:
            raise RuntimeError("Doctor was not read-only")

        # A repeated install is idempotent; verify the same organization and three registrations remain.
        repeated, repeated_elapsed = browser.run_cli(install_cmd)
        if repeated.get("orgId") != install.get("orgId"):
            raise RuntimeError("Repeated install changed the bootstrapped organization")
        repeated_status, _ = browser.run_cli([str(tools), "status", "--state-dir", str(STATE)])
        if {row.get("id") for row in repeated_status.get("clusters", [])} != status_ids:
            raise RuntimeError("Repeated install changed or duplicated managed-cluster registrations")

        def verify_auth_boundary(
            boundary: str, *, freshness_baseline: datetime | None = None,
            freshness_cluster_ids: set[str] | None = None,
            enforce: bool = True,
            require_connected: bool = True,
            require_current: bool = True,
        ) -> tuple[dict[str, Any], float]:
            """Run one installed-state CLI PKCE check; preserve the first outcome without retry."""
            result, elapsed, exit_code, timed_out, lifecycle = browser.run_status_snapshot(
                [str(tools), "status", "--state-dir", str(STATE)],
            )
            browser_failure = lifecycle.get("browserAuthFailureClass")
            if isinstance(browser_failure, str):
                try:
                    write_cli_oidc_failure_fallback(
                        OUT, source_commit=SOURCE_SHA, failure_class=browser_failure,
                    )
                except OSError:
                    checkpoint_journey("keycloak_auth_timeline", "cli_oidc_failure_artifact_write_failed", {
                        "failureClass": "evidence_write_error",
                    })
            evidence = sanitize_status_evidence(
                result, expected_cluster_ids=status_ids, elapsed_seconds=elapsed,
                process_exit_code=exit_code, timed_out=timed_out,
                command_lifecycle=lifecycle, freshness_baseline=freshness_baseline,
                freshness_cluster_ids=freshness_cluster_ids,
                freshness_max_age_seconds=90,
            )
            evidence["restartScenario"] = RESTART_SCENARIO
            evidence["restartBoundary"] = boundary
            evidence["restartsApplied"] = bool(RESTART_COMPONENTS)
            evidence["authenticationCommandSucceeded"] = (
                exit_code == 0 and not timed_out and evidence["statusPayloadValid"]
                and evidence.get("commandLifecycle", {}).get("browserAuthFailureClass") is None
                and evidence.get("commandLifecycle", {}).get("unexpectedCredentialPrompt") is not True
            )
            checkpoint_journey("hub_agent_restart", "authentication_recheck_boundary", evidence)
            boundary_passed = not (exit_code != 0 or timed_out or evidence["clusterCount"] != len(SPOKES)
                    or not evidence["clusterIdsMatchExpected"] or not evidence["allIdentityValid"]
                    or (require_connected and not evidence["allConnected"])
                    or (require_current and not evidence["allInventoryCurrent"])
                    or (require_current and not evidence["allHeartbeatsCurrent"])
                    or (freshness_baseline is not None and not evidence["inventoryAdvancedAfterBaseline"])
                    or (freshness_baseline is not None and not evidence["heartbeatAdvancedAfterBaseline"]))
            evidence["boundaryPassed"] = boundary_passed
            checkpoint_journey("hub_agent_restart", "authentication_recheck_boundary_result", {
                "restartBoundary": boundary, "boundaryPassed": boundary_passed,
                "failedBoundary": evidence.get("failedBoundary"),
            })
            if not boundary_passed and enforce:
                failed_boundary = evidence.get("failedBoundary") or "post_restart_authentication"
                raise RuntimeError(
                    "Installed-state CLI authentication boundary failed "
                    f"(restartBoundary={boundary}, failedBoundary={failed_boundary})"
                )
            return evidence, elapsed

        postgres_pvc_before = json.loads(run([
            "kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
            "get", "pvc", "kordex-postgres-data", "-o", "json",
        ]).stdout)["metadata"]["uid"]

        def postgres_pod_readiness() -> dict[str, Any]:
            deployment = json.loads(run([
                "kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
                "get", "deployment", "kordex-postgres", "-o", "json",
            ]).stdout)
            match_labels = deployment.get("spec", {}).get("selector", {}).get("matchLabels", {})
            if not isinstance(match_labels, dict) or not match_labels:
                raise RuntimeError("PostgreSQL Deployment has no verifiable Pod selector")
            selector = ",".join(f"{key}={value}" for key, value in sorted(match_labels.items()))
            pods = json.loads(run([
                "kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
                "get", "pods", "-l", selector, "-o", "json",
            ]).stdout).get("items", [])
            pod_rows = []
            for pod in pods:
                metadata = pod.get("metadata", {})
                status = pod.get("status", {})
                container_statuses = status.get("containerStatuses", [])
                pod_rows.append({
                    "podUid": metadata.get("uid") if isinstance(metadata.get("uid"), str) else None,
                    "terminating": isinstance(metadata.get("deletionTimestamp"), str),
                    "podPhase": status.get("phase") if status.get("phase") in {"Pending", "Running", "Succeeded", "Failed", "Unknown"} else "Unknown",
                    "containersReady": (bool(container_statuses)
                                         and all(item.get("ready") is True for item in container_statuses)),
                    "restartCount": sum(item.get("restartCount", 0) for item in container_statuses
                                         if type(item.get("restartCount")) is int and item.get("restartCount", 0) >= 0),
                })
            active_pods = [row for row in pod_rows if row["terminating"] is False]
            desired = deployment.get("spec", {}).get("replicas", 1)
            status = deployment.get("status", {})
            generation = deployment.get("metadata", {}).get("generation")
            observed_generation = status.get("observedGeneration")
            ready_replicas = status.get("readyReplicas")
            ready = (type(desired) is int and desired > 0
                     and type(generation) is int and type(observed_generation) is int
                     and observed_generation >= generation
                     and type(ready_replicas) is int and ready_replicas == desired
                     and len(active_pods) == desired
                     and all(row["podPhase"] == "Running" and row["containersReady"] and row["podUid"]
                             for row in active_pods))
            return {
                "deploymentReady": ready,
                "desiredReplicas": desired if type(desired) is int and desired >= 0 else None,
                "observedGeneration": observed_generation if type(observed_generation) is int else None,
                "generation": generation if type(generation) is int else None,
                "readyPodUIDs": sorted(row["podUid"] for row in active_pods if row["podUid"]),
                "pods": sorted(pod_rows, key=lambda row: row.get("podUid") or ""),
            }

        postgres_pods_before = postgres_pod_readiness()
        if postgres_pods_before.get("deploymentReady") is not True:
            raise RuntimeError("PostgreSQL was not Ready before the restart experiment")
        hub_agent_restart_started = datetime.now(timezone.utc)
        if RESTART_COMPONENTS:
            browser.set_keycloak_diagnostic_context(hub_agent_restart_started)
        checkpoint_journey("hub_agent_restart", "restart_experiment_started", {
            "expectedClusterCount": len(status_ids),
            "postgresPersistentVolumePresent": True,
            "authRestartScenario": RESTART_SCENARIO,
            "selectedRestartComponents": list(RESTART_COMPONENTS),
        })
        runtime_before_restarts = collect_journey_runtime_images(contexts)
        checkpoint_journey("hub_agent_restart", "runtime_identities_before_selected_restarts",
                           runtime_before_restarts)
        runtime_bundle = runtime_image_bundle_signature(runtime_before_restarts)
        if KEYCLOAK_VARIANT == "db-health":
            expected_config = os.environ["KORDEX_QS_KEYCLOAK_DIAGNOSTIC_CONFIG"]
            diagnostic_keycloak = [
                record for record in runtime_before_restarts[HUB]
                if record.get("container") == "keycloak"
            ]
            if (len(diagnostic_keycloak) != 1
                    or diagnostic_keycloak[0].get("imageConfigDigest") != expected_config):
                raise RuntimeError("The running Keycloak Pod did not use the exact diagnostic image build")
        record_keycloak_database_health("before_selected_restarts")
        control_auth: dict[str, Any] | None = None
        if RESTART_SCENARIO == "postgres-readiness-comparison":
            control_auth, control_elapsed = verify_auth_boundary("control_no_restart")
            checkpoint_journey("keycloak_auth_timeline", "no_restart_control_authentication", {
                "result": "PASS", "elapsedSeconds": control_elapsed,
                "boundaryPassed": control_auth.get("boundaryPassed") is True,
            })
        selected = set(RESTART_COMPONENTS)
        if "postgres" in selected:
            postgres_restart_requested_at = datetime.now(timezone.utc)
            checkpoint_journey("hub_agent_restart", "postgres_restart_requested", {
                "restartRequestedAt": postgres_restart_requested_at.isoformat(),
            })
            run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
                 "rollout", "restart", "deployment/kordex-postgres"])
            run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE, "rollout", "status",
                 "deployment/kordex-postgres", "--timeout=180s"], timeout=240)
            postgres_rollout_ready_at = datetime.now(timezone.utc)
        else:
            checkpoint_journey("hub_agent_restart", "restart_component_not_selected", {"component": "postgres"})
        postgres_pvc_after = json.loads(run([
            "kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
            "get", "pvc", "kordex-postgres-data", "-o", "json",
        ]).stdout)["metadata"]["uid"]
        if postgres_pvc_after != postgres_pvc_before:
            raise RuntimeError("Hub database restart did not preserve the PostgreSQL persistent volume")
        if "postgres" in selected:
            postgres_pods_after = postgres_pod_readiness()
            old_postgres_pod_uids = set(postgres_pods_before["readyPodUIDs"])
            new_postgres_pod_uids = set(postgres_pods_after["readyPodUIDs"])
            if (postgres_pods_after.get("deploymentReady") is not True
                    or not old_postgres_pod_uids
                    or old_postgres_pod_uids.intersection(new_postgres_pod_uids)):
                raise RuntimeError("PostgreSQL restart did not produce a distinct Ready Pod identity")
        else:
            postgres_pods_after = postgres_pods_before
        checkpoint_journey("hub_agent_restart", "database_restart_ready", {
            "restartRequested": "postgres" in selected,
            "persistentVolumePreserved": postgres_pvc_after == postgres_pvc_before,
            "restartRequestedAt": postgres_restart_requested_at.isoformat() if "postgres" in selected else None,
            "rolloutReadyAt": postgres_rollout_ready_at.isoformat() if "postgres" in selected else None,
            "podsBefore": postgres_pods_before,
            "podsAfter": postgres_pods_after,
        })
        checkpoint_journey("keycloak_auth_timeline", "runtime_state_after_postgres_stage",
                           auth_dependency_runtime_snapshot(contexts[HUB]))
        if "postgres" in selected:
            if RESTART_SCENARIO == "postgres-readiness-comparison":
                first_postgres_health = keycloak_database_health_snapshot(f"kind-{HUB}")
                first_postgres_health["restartBoundary"] = "postgres_ready_before_immediate_auth"
                checkpoint_journey("keycloak_database_health", "immediate_postgres_readiness_observed",
                                   first_postgres_health)
            else:
                record_keycloak_database_health("postgres_ready")
            runtime_after_postgres = collect_journey_runtime_images(contexts)
            checkpoint_journey("hub_agent_restart", "runtime_identities_after_postgres_restart",
                               runtime_after_postgres)
            if not runtime_image_bundle_matches(runtime_bundle, runtime_after_postgres):
                raise RuntimeError("Runtime image bundle changed during the PostgreSQL restart experiment")
        if "postgres" in selected and RESTART_SCENARIO == "postgres-readiness-comparison":
            postgres_auth, postgres_auth_elapsed = verify_auth_boundary("postgres_restart_immediate", enforce=False)
            first_failure = None if postgres_auth.get("boundaryPassed") is True else {
                "boundary": "postgres_restart_immediate",
                "failedBoundary": postgres_auth.get("failedBoundary") or "post_restart_authentication",
                "processExitCode": postgres_auth.get("processExitCode"),
                "elapsedSeconds": postgres_auth_elapsed,
            }
            checkpoint_journey("keycloak_auth_timeline", "postgres_restart_immediate_authentication", {
                "result": "PASS" if first_failure is None else "FAIL",
                "elapsedSeconds": postgres_auth_elapsed,
                "failedBoundary": first_failure.get("failedBoundary") if first_failure else None,
                "browserAuthFlowCompleted": postgres_auth.get("commandLifecycle", {}).get("browserAuthFlowCompleted"),
            })
            second_restart_started_at = datetime.now(timezone.utc)
            second_postgres_pods_before = postgres_pod_readiness()
            if second_postgres_pods_before.get("deploymentReady") is not True:
                raise RuntimeError("PostgreSQL was not Ready before the readiness-control restart")
            run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
                 "rollout", "restart", "deployment/kordex-postgres"])
            run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE, "rollout", "status",
                 "deployment/kordex-postgres", "--timeout=180s"], timeout=240)
            second_postgres_rollout_ready_at = datetime.now(timezone.utc)
            second_pvc_uid = json.loads(run([
                "kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
                "get", "pvc", "kordex-postgres-data", "-o", "json",
            ]).stdout)["metadata"]["uid"]
            if second_pvc_uid != postgres_pvc_before:
                raise RuntimeError("Second PostgreSQL readiness-control restart changed its persistent volume")
            second_postgres_pods_after = postgres_pod_readiness()
            second_old_uids = set(second_postgres_pods_before["readyPodUIDs"])
            second_new_uids = set(second_postgres_pods_after["readyPodUIDs"])
            if (second_postgres_pods_after.get("deploymentReady") is not True
                    or not second_old_uids
                    or second_old_uids.intersection(second_new_uids)):
                raise RuntimeError("PostgreSQL readiness-control restart did not produce a distinct Ready Pod identity")
            checkpoint_journey("hub_agent_restart", "postgres_readiness_control_replacement_ready", {
                "restartRequestedAt": second_restart_started_at.isoformat(),
                "rolloutReadyAt": second_postgres_rollout_ready_at.isoformat(),
                "persistentVolumePreserved": True,
                "podsBefore": second_postgres_pods_before,
                "podsAfter": second_postgres_pods_after,
            })
            database_readiness = wait_for_keycloak_database_readiness(
                boundary="postgres_restart_database_ready",
            )
            checkpoint_journey("keycloak_auth_timeline", "postgres_database_readiness_satisfied", {
                "restartRequestedAt": second_restart_started_at.isoformat(),
                **database_readiness,
            })
            runtime_after_readiness = collect_journey_runtime_images(contexts)
            checkpoint_journey("hub_agent_restart", "runtime_identities_after_database_readiness",
                               runtime_after_readiness)
            if not runtime_image_bundle_matches(runtime_bundle, runtime_after_readiness):
                raise RuntimeError("Runtime image bundle changed during the database-readiness control")
            postgres_auth, postgres_auth_elapsed = verify_auth_boundary("postgres_database_ready")
            checkpoint_journey("keycloak_auth_timeline", "postgres_database_ready_authentication", {
                "result": "PASS", "elapsedSeconds": postgres_auth_elapsed,
                "browserAuthFlowCompleted": postgres_auth.get("commandLifecycle", {}).get("browserAuthFlowCompleted"),
            })
            if first_failure is not None:
                checkpoint_journey("keycloak_auth_timeline", "first_authorization_failure_preserved", first_failure)
                raise RuntimeError(
                    "Immediate post-PostgreSQL authorization failed before the separate database-readiness control "
                    f"(failedBoundary={first_failure['failedBoundary']}); readiness-control result was preserved"
                )
        elif "postgres" in selected:
            database_readiness = wait_for_keycloak_database_readiness(
                boundary="postgres_restart_database_ready",
            )
            checkpoint_journey("keycloak_auth_timeline", "postgres_database_readiness_satisfied", {
                "restartRequestedAt": postgres_restart_requested_at.isoformat(),
                **database_readiness,
            })
            runtime_after_readiness = collect_journey_runtime_images(contexts)
            checkpoint_journey("hub_agent_restart", "runtime_identities_after_database_readiness",
                               runtime_after_readiness)
            if not runtime_image_bundle_matches(runtime_bundle, runtime_after_readiness):
                raise RuntimeError("Runtime image bundle changed during the database-readiness wait")
            postgres_auth, postgres_auth_elapsed = verify_auth_boundary("postgres_ready")
            checkpoint_journey("keycloak_auth_timeline", "postgres_restart_authentication", {
                "result": "PASS", "elapsedSeconds": postgres_auth_elapsed,
                "browserAuthFlowCompleted": postgres_auth.get("commandLifecycle", {}).get("browserAuthFlowCompleted"),
            })
        first_agent_name = spokes[0]["agentDeploymentName"]
        if "api" in selected:
            run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE, "rollout", "restart", "deployment/kordex-api"])
            run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE, "rollout", "status", "deployment/kordex-api", "--timeout=180s"], timeout=240)
            checkpoint_journey("hub_agent_restart", "api_restart_ready", {"rolloutReady": True})
            record_keycloak_database_health("api_ready")
            api_database_readiness = wait_for_keycloak_database_readiness(boundary="api_restart_authentication")
            checkpoint_journey("keycloak_auth_timeline", "api_database_readiness_satisfied",
                               api_database_readiness)
            checkpoint_journey("hub_agent_restart", "runtime_identities_after_api_restart",
                               collect_journey_runtime_images(contexts))
            api_auth, api_auth_elapsed = verify_auth_boundary("api_ready")
            checkpoint_journey("keycloak_auth_timeline", "api_restart_authentication", {
                "result": "PASS", "elapsedSeconds": api_auth_elapsed,
                "browserAuthFlowCompleted": api_auth.get("commandLifecycle", {}).get("browserAuthFlowCompleted"),
            })
        else:
            checkpoint_journey("hub_agent_restart", "restart_component_not_selected", {"component": "api"})
        if "agent" in selected:
            inventory_baseline_page = browser._page(new=True)
            inventory_baseline_page.goto(install["dashboardUrl"] + "/overview",
                                         wait_until="domcontentloaded", timeout=30000)
            inventory_baseline_response = browser._dashboard_api(
                inventory_baseline_page, "/api/kordex/dashboard/clusters?limit=500",
                organization_id=install["orgId"],
            )
            agent_restart_baseline_at = datetime.now(timezone.utc)
            inventory_baseline, agent_restart_cluster_uid = dashboard_cluster_snapshot_baseline(
                inventory_baseline_response.get("status"), inventory_baseline_response.get("payload"),
                cluster_id=spokes[0]["clusterId"], observed_at=agent_restart_baseline_at,
                maximum_age_seconds=90,
            )
            checkpoint_journey("hub_agent_restart", "agent_inventory_snapshot_baseline", inventory_baseline)
            if inventory_baseline.get("failedBoundary") is not None or agent_restart_cluster_uid is None:
                raise RuntimeError(
                    "Could not establish a fresh committed inventory snapshot before Agent restart "
                    f"(failedBoundary={inventory_baseline.get('failedBoundary') or 'inventory_baseline_invalid'})"
                )
            agent_restart_snapshot_version = inventory_baseline["snapshotVersion"]
            checkpoint_journey("hub_agent_restart", "agent_restart_requested", {
                "clusterId": spokes[0]["clusterId"],
                "baselineAt": agent_restart_baseline_at.isoformat(),
                "snapshotVersion": agent_restart_snapshot_version,
                "clusterUidPresent": True,
            })
            run(["kubectl", "--context", contexts[SPOKES[0]], "-n", "kordex-system", "rollout", "restart", f"deployment/{first_agent_name}"])
            run(["kubectl", "--context", contexts[SPOKES[0]], "-n", "kordex-system", "rollout", "status", f"deployment/{first_agent_name}", "--timeout=180s"], timeout=240)
            checkpoint_journey("hub_agent_restart", "agent_restart_ready", {"rolloutReady": True})
            record_keycloak_database_health("agent_ready")
            agent_database_readiness = wait_for_keycloak_database_readiness(
                boundary="agent_restart_authentication",
            )
            checkpoint_journey("keycloak_auth_timeline", "agent_database_readiness_satisfied",
                               agent_database_readiness)
            checkpoint_journey("hub_agent_restart", "runtime_identities_after_agent_restart",
                               collect_journey_runtime_images(contexts))
            agent_auth, agent_auth_elapsed = verify_auth_boundary(
                "agent_ready", enforce=False, require_connected=False, require_current=False,
            )
            if (agent_auth.get("authenticationCommandSucceeded") is not True
                    or agent_auth.get("clusterIdsMatchExpected") is not True
                    or agent_auth.get("allIdentityValid") is not True):
                raise RuntimeError(
                    "Installed-state CLI authorization after Agent restart did not return the expected authenticated identity view "
                    f"(failedBoundary={agent_auth.get('failedBoundary') or 'authentication_status_invalid'})"
                )
            checkpoint_journey("keycloak_auth_timeline", "agent_restart_authentication", {
                "result": "PASS" if agent_auth.get("authenticationCommandSucceeded") is True else "FAIL",
                "statusSnapshotBoundaryPassed": agent_auth.get("boundaryPassed") is True,
                "elapsedSeconds": agent_auth_elapsed,
                "browserAuthFlowCompleted": agent_auth.get("commandLifecycle", {}).get("browserAuthFlowCompleted"),
                "cliStatusFresh": agent_auth.get("allInventoryCurrent") is True
                    and agent_auth.get("allHeartbeatsCurrent") is True,
            })
            inventory_page = browser._page(new=True)
            inventory_page.goto(install["dashboardUrl"] + "/overview",
                                wait_until="domcontentloaded", timeout=30000)
            inventory_deadline = time.monotonic() + 120
            inventory_started = time.monotonic()
            inventory_attempts = 0
            first_inventory_summary: dict[str, Any] | None = None
            final_inventory_summary: dict[str, Any] = {}
            while True:
                inventory_attempts += 1
                response = browser._dashboard_api(
                    inventory_page, "/api/kordex/dashboard/clusters?limit=500",
                    organization_id=install["orgId"],
                )
                observed_at = datetime.now(timezone.utc)
                final_inventory_summary = summarize_dashboard_cluster_freshness(
                    response.get("status"), response.get("payload"),
                    cluster_id=spokes[0]["clusterId"], baseline=agent_restart_baseline_at,
                    observed_at=observed_at, baseline_snapshot_version=agent_restart_snapshot_version,
                    expected_cluster_uid=agent_restart_cluster_uid, maximum_age_seconds=90,
                )
                if first_inventory_summary is None:
                    first_inventory_summary = final_inventory_summary
                if final_inventory_summary.get("failedBoundary") is not None:
                    break
                if (final_inventory_summary.get("connected") is True
                        and final_inventory_summary.get("snapshotVersionAdvancedAfterBaseline") is True
                        and final_inventory_summary.get("inventoryAdvancedAfterBaseline") is True
                        and final_inventory_summary.get("heartbeatAdvancedAfterBaseline") is True
                        and final_inventory_summary.get("inventoryCurrent") is True
                        and final_inventory_summary.get("heartbeatCurrent") is True):
                    break
                remaining = inventory_deadline - time.monotonic()
                if remaining <= 0:
                    final_inventory_summary["failedBoundary"] = "inventory_convergence_timeout"
                    break
                time.sleep(min(2.0, remaining))
            inventory_convergence = {
                "clusterRestartBaselineAt": agent_restart_baseline_at.isoformat(),
                "snapshotVersionBaseline": agent_restart_snapshot_version,
                "attempts": inventory_attempts,
                "timeoutSeconds": 120,
                "elapsedSeconds": round(time.monotonic() - inventory_started, 3),
                "firstObservation": first_inventory_summary,
                "finalObservation": final_inventory_summary,
            }
            checkpoint_journey("hub_agent_restart", "restarted_agent_inventory_converged", inventory_convergence)
            if (final_inventory_summary.get("failedBoundary") is not None
                    or final_inventory_summary.get("connected") is not True
                    or final_inventory_summary.get("snapshotVersionAdvancedAfterBaseline") is not True
                    or final_inventory_summary.get("inventoryAdvancedAfterBaseline") is not True
                    or final_inventory_summary.get("heartbeatAdvancedAfterBaseline") is not True
                    or final_inventory_summary.get("inventoryCurrent") is not True
                    or final_inventory_summary.get("heartbeatCurrent") is not True):
                raise RuntimeError(
                    "Authenticated Hub inventory did not converge for the restarted Agent "
                    f"(failedBoundary={final_inventory_summary.get('failedBoundary') or 'inventory_not_fresh'})"
                )
        else:
            checkpoint_journey("hub_agent_restart", "restart_component_not_selected", {"component": "agent"})
        checkpoint_journey("keycloak_auth_timeline", "runtime_state_before_post_restart_cli_auth",
                           auth_dependency_runtime_snapshot(contexts[HUB]))
        checkpoint_journey("hub_agent_restart", "runtime_identities_before_post_restart_cli_auth",
                           collect_journey_runtime_images(contexts))
        if not RESTART_COMPONENTS:
            recheck_baseline_at = datetime.now(timezone.utc)
            reconnect_diagnostic, reconnect_elapsed = verify_auth_boundary("baseline_no_restart")
            reconnect_diagnostic["authenticationRecheckBaselineAt"] = recheck_baseline_at.isoformat()
        else:
            reconnect_diagnostic = (agent_auth if "agent" in selected
                                    else api_auth if "api" in selected
                                    else postgres_auth)
            reconnect_elapsed = (agent_auth_elapsed if "agent" in selected
                                 else api_auth_elapsed if "api" in selected
                                 else postgres_auth_elapsed)
        checkpoint_journey("hub_agent_restart", "post_restart_status", reconnect_diagnostic)
        agent_readiness_failures = 0
        for spoke_index, spoke in enumerate(SPOKES, start=1):
            deployment = get_spoke_agent_deployment(contexts[spoke])
            readiness = collect_agent_deployment_readiness(contexts[spoke], deployment)
            checkpoint_journey("hub_agent_restart", "agent_deployment_readiness_snapshot", {
                "managedClusterIndex": spoke_index,
                **readiness,
            })
            if readiness.get("readyReplicas") != 1:
                agent_readiness_failures += 1
        if agent_readiness_failures:
            raise RuntimeError(
                "KORDEX Agent Deployment readiness assertion failed after restart "
                f"for {agent_readiness_failures} managed cluster(s)"
            )
        third_agent_spec = get_spoke_agent_deployment(contexts[SPOKES[2]]).get("spec", {}).get("template", {}).get("spec", {})
        third_agent_env = third_agent_spec.get("containers", [{}])[0].get("env", [])
        if any(item.get("name") == "KORDEX_ENABLE_MAINTENANCE" and item.get("value") == "true"
               for item in third_agent_env):
            raise RuntimeError("The isolated relay enrollment unexpectedly enabled maintenance")
        dashboard_fleet = browser.capture_fleet_dashboard(
            install["dashboardUrl"], tuple(f"quickstart-spoke-{index}" for index in range(1, len(SPOKES) + 1)),
        )
        dashboard_logout = browser.dashboard_logout(install["dashboardUrl"])

        runtime = collect_journey_runtime_images(contexts)
        bootstrap_job_name = str(install.get("auditedBootstrapJob", ""))
        bootstrap_job_status = collect_bootstrap_job_status(contexts[HUB], NAMESPACE, bootstrap_job_name)
        bootstrap_containers = [
            record for record in runtime[HUB]
            if (record.get("container") == "bootstrap" and record.get("podOwnerKind") == "Job"
                and record.get("podOwnerName") == bootstrap_job_name)
        ]
        if (len(bootstrap_containers) != 1
                or bootstrap_containers[0].get("podPhase") != "Succeeded"
                or bootstrap_containers[0].get("containerState") != "terminated"
                or str(bootstrap_containers[0].get("containerExitCode")) != "0"):
            raise RuntimeError("Quickstart bootstrap Job did not have one verified Succeeded container with exit code 0")
        bootstrap_job_evidence = {
            **bootstrap_job_status, "ownerKind": bootstrap_containers[0]["podOwnerKind"],
            "podPhase": bootstrap_containers[0]["podPhase"],
            "containerState": bootstrap_containers[0]["containerState"],
            "containerExitCode": bootstrap_containers[0]["containerExitCode"],
        }
        all_runtime = [record for cluster_records in runtime.values() for record in cluster_records]
        supporting_locks = {row["reference"]: row for row in QUICKSTART_LOCK["images"].values()}
        source_image_configs: dict[str, str] = {}
        diagnostic_keycloak_records: list[dict[str, Any]] = []

        def source_component(declared_image: str) -> str:
            for component, tagged_reference in IMAGE_REPOSITORIES.items():
                if declared_image == tagged_reference:
                    return component
                expected_digest = IMAGE_BUILD_EVIDENCE.get(component, {}).get("manifestDigest", "")
                repository = tagged_reference.rsplit(":", 1)[0]
                if expected_digest and declared_image == f"{repository}@{expected_digest}":
                    return component
            return ""

        for record in all_runtime:
            declared = record["declaredImage"]
            if declared == os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_IMAGE"):
                if not is_verified_diagnostic_keycloak_runtime(
                    record,
                    expected_image=os.environ["KORDEX_QS_KEYCLOAK_DIAGNOSTIC_IMAGE"],
                    expected_config_digest=os.environ["KORDEX_QS_KEYCLOAK_DIAGNOSTIC_CONFIG"],
                    expected_source_revision=SOURCE_SHA,
                ):
                    raise RuntimeError("Running Keycloak health image does not match its exact verified source build")
                diagnostic_keycloak_records.append(record)
                continue
            component = source_component(declared)
            if component:
                if record["sourceRevision"] != SOURCE_SHA:
                    raise RuntimeError(f"Running image {declared} is not labelled with the exact source SHA")
                if component in source_image_configs and source_image_configs[component] != record["imageConfigDigest"]:
                    raise RuntimeError(f"Runtime image configuration changed for {declared}")
                source_image_configs[component] = record["imageConfigDigest"]
            elif declared in {row["reference"] for row in QUICKSTART_LOCK["images"].values()}:
                quickstart.verify_quickstart_supporting_image_runtime(
                    supporting_locks[declared], declared_image=declared,
                    node_architecture=record["nodeArchitecture"],
                    runtime_image_ref=record["imageRef"],
                    kubernetes_image_id=record["kubernetesImageID"],
                    image_config_digest=record["imageConfigDigest"],
                    repo_digests=record["repoDigests"],
                )
            else:
                raise RuntimeError(f"Unexpected image in the Quickstart workload: {declared}")
        if set(source_image_configs) != set(IMAGE_REPOSITORIES):
            raise RuntimeError("Runtime evidence does not cover exact-source control-plane, Dashboard, Agent, and relay images")
        if KEYCLOAK_VARIANT == "db-health":
            if len(diagnostic_keycloak_records) != 1:
                raise RuntimeError("Runtime evidence does not cover exactly one verified diagnostic Keycloak image")
        elif diagnostic_keycloak_records:
            raise RuntimeError("The locked Quickstart unexpectedly contains a diagnostic Keycloak image")
        supporting_in_runtime = {record["declaredImage"] for record in all_runtime
                                 if not source_component(record["declaredImage"])
                                 and record["declaredImage"] != os.environ.get("KORDEX_QS_KEYCLOAK_DIAGNOSTIC_IMAGE")}
        locked_supporting = expected_supporting_runtime_images(
            QUICKSTART_LOCK["images"],
            keycloak_replaced_by_diagnostic=KEYCLOAK_VARIANT == "db-health",
        )
        if supporting_in_runtime != locked_supporting:
            raise RuntimeError("Runtime image verification did not cover exactly the three digest-pinned Quickstart dependencies")
        expected_build_revisions = {record["sourceRevision"] for record in all_runtime
                                    if source_component(record["declaredImage"])}
        if expected_build_revisions != {SOURCE_SHA}:
            raise RuntimeError(f"Running KORDEX image labels do not all match exact source {SOURCE_SHA}")
        for component, image in IMAGE_REPOSITORIES.items():
            inspect = json.loads(run(["docker", "image", "inspect", image]).stdout)[0]
            labels = inspect.get("Config", {}).get("Labels", {}) or {}
            if labels.get("org.opencontainers.image.revision") != SOURCE_SHA:
                raise RuntimeError(f"Built {component} image is not labelled with the tested source SHA")
            if source_image_configs.get(component) != inspect.get("Id"):
                raise RuntimeError(f"Running {component} container config digest differs from the exact-source build")
            build_record = IMAGE_BUILD_EVIDENCE.get(component, {})
            expected_runtime_ref = (f"{image.rsplit(':', 1)[0]}@{build_record.get('manifestDigest', '')}"
                                    if component == "agent-relay" else image)
            if (build_record.get("repository") != image
                    or build_record.get("configDigest") != inspect.get("Id")
                    or build_record.get("sourceCommit") != SOURCE_SHA
                    or not any(record["imageRef"].endswith("@" + build_record.get("manifestDigest", ""))
                               and record["declaredImage"] == expected_runtime_ref
                               for record in all_runtime if source_component(record["declaredImage"]) == component)):
                raise RuntimeError(f"Runtime {component} image does not match its exact-source local-registry manifest")

        uninstall, uninstall_elapsed = browser.run_cli([
            str(tools), "uninstall", "--context", contexts[HUB], "--expected-kube-system-uid", uids[HUB],
            "--namespace", NAMESPACE, "--state-dir", str(STATE),
        ])
        if uninstall.get("uninstalled") is not True or uninstall.get("preservesCRDs") is not True:
            raise RuntimeError("Quickstart uninstall did not report the safe removal contract")
        releases = run(["helm", "list", "--kube-context", contexts[HUB], "-n", NAMESPACE, "-o", "json"]).stdout
        if json.loads(releases):
            raise RuntimeError("Quickstart uninstall left Helm releases installed")
        preserved_pvc = run(["kubectl", "--context", contexts[HUB], "-n", NAMESPACE,
                             "get", "pvc", "kordex-postgres-data", "-o", "json"])
        preserved_state = STATE / "quickstart-state.json"
        preserved_secrets = [STATE / "secrets/kordex-admin-password", STATE / "pki/ca.key"]
        if not preserved_state.is_file() or any(not path.is_file() or path.stat().st_mode & 0o077 for path in preserved_secrets):
            raise RuntimeError("Safe uninstall did not preserve the protected local state and credentials")
        if not preserved_pvc.stdout.strip():
            raise RuntimeError("Safe uninstall did not preserve the PostgreSQL PVC")

        report = {
            "schemaVersion": 1,
            "scope": "non-publishing exact-source Community Preview Quickstart qualification; not a signed release qualification",
            "sourceCommit": SOURCE_SHA,
            "cliArtifactIdentity": cli_identity,
            "restartExperiment": {
                "scenario": RESTART_SCENARIO,
                "componentsRestarted": list(RESTART_COMPONENTS),
                "anyRestartApplied": bool(RESTART_COMPONENTS),
                "keycloakVariant": KEYCLOAK_VARIANT,
            },
            "managementPreflight": {
                "required": MANAGEMENT_PREFLIGHT_GATE,
                "result": "PASS" if MANAGEMENT_PREFLIGHT_GATE else "NOT_REQUIRED",
            },
            "authenticationTimeline": [
                event for event in JOURNEY_EVENTS
                if event.get("stage") in {"keycloak_auth_timeline", "hub_agent_restart"}
            ],
            "keycloakDatabaseHealthObservations": [
                event for event in JOURNEY_EVENTS if event.get("stage") == "keycloak_database_health"
            ],
            "clusterUids": uids,
            "managedClusterNetworkRanges": network_ranges,
            "overlappingManagedClusterCIDRs": True,
            "wrongContextRejected": True,
            "install": {"result": "PASS", "elapsedSeconds": install_elapsed,
                        "elapsedReportedByInstaller": install.get("elapsedSeconds"),
                        "cacheState": "fresh Kind cluster with cold exact-source KORDEX image cache; digest-pinned supporting images preloaded"},
            "postgresInitialization": {"result": "PASS", "isolatedRoles": database_roles,
                                        "restrictedRuntimeConnectAndSchemaUsage": True,
                                        "manualDatabaseGrant": False},
            "generatedCredentialPermissions": {"result": "PASS", "checkedFiles": len(private_files),
                                                "protectedDirectories": len(protected_directories), "mode": "owner-only"},
            "dashboardOidc": dashboard,
            "recoveryStepUp": recovery_stepup,
            "privateRoutedRelay": private_relay,
            "dashboardFleet": dashboard_fleet,
            "dashboardLogout": dashboard_logout,
            "managedClusters": spokes,
            "connectElapsedSeconds": connect_elapsed,
            "status": {"result": "PASS", "elapsedSeconds": status_elapsed, "clusters": cluster_rows},
            "doctor": {"result": "PASS", "verdict": doctor_json.get("verdict"), "counts": doctor_json.get("counts")},
            "repeatInstall": {"result": "PASS", "elapsedSeconds": repeated_elapsed, "cacheState": "repeat install with existing cluster, images, and state"},
            "restartReconnect": {"result": "PASS", "elapsedSeconds": reconnect_elapsed,
                                 "authRestartScenario": RESTART_SCENARIO,
                                 "restartsApplied": bool(RESTART_COMPONENTS),
                                 "hubDatabaseRestarted": "postgres" in selected,
                                 "hubApiRestarted": "api" in selected,
                                 "postgresPvcUidPreserved": postgres_pvc_before == postgres_pvc_after,
                                 "agentRestarted": "agent" in selected,
                                 "registrationsPreserved": True},
            "runtimeContainerIdentities": runtime,
            "bootstrapJobVerification": bootstrap_job_evidence,
            "supportingImageLocks": QUICKSTART_LOCK["images"],
            "sourceImageBuilds": IMAGE_BUILD_EVIDENCE,
            "oidcPkceBrowserFlows": browser.login_count,
            "uninstall": {"result": "PASS", "elapsedSeconds": uninstall_elapsed, **uninstall},
            "limitations": [
                "Signed release inventory, release signatures, SBOM attestations, and public artifact publication are outside this non-publishing source journey.",
                "The private route uses isolated disposable Docker bridges and a filtered test router; it is not external-site or customer-network qualification.",
                "The relay NetworkPolicy is rendered with the private source CIDR; enforcement by the Kind CNI is not claimed, and the routed boundary is enforced by the test router.",
                "Internet-facing relay exposure, customer firewall enforcement, production rate limiting, and production security qualification remain unverified.",
            ],
        }
        report_path = OUT / "customer-journey.json"
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        evidence_files = [report_path, OUT / "dashboard-authenticated.png"]
        preflight_path = OUT / "keycloak-management-preflight.json"
        if preflight_path.is_file():
            evidence_files.append(preflight_path)
        checksum_rows = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                                 for path in evidence_files)
        (OUT / "SHA256SUMS").write_text(checksum_rows, encoding="ascii")
        print(json.dumps({"result": "PASS", "sourceCommit": SOURCE_SHA, "evidence": str(report_path),
                          "installSeconds": install_elapsed, "connectSeconds": connect_elapsed,
                          "firstInventorySeconds": first_inventory_seconds,
                          "dashboardOidc": dashboard["result"], "runtimeClusters": len(runtime),
                          "uninstall": "PASS"}, sort_keys=True))
        return 0
    finally:
        browser.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        if OUT.is_dir():
            try:
                write_partial_journey_evidence(
                    OUT, source_commit=SOURCE_SHA, stage=JOURNEY_STAGE,
                    events=JOURNEY_EVENTS, error_type=type(exc).__name__,
                )
            except OSError:
                print("Quickstart sanitized failure evidence could not be persisted", file=sys.stderr)
        print(f"Quickstart customer journey failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
