"""Installed entry points for Kordex M3 trust-state production and conformance loaders."""

from __future__ import annotations

from pathlib import Path
import threading

from .client import (
    AdapterError,
    CONFORMANCE_PREFIX,
    ConformanceTrustStateTransport,
    HTTPSTrustStateTransport,
    load_runtime_config,
    sign_conformance_document,
)

# Protected system runtime configuration path (root-owned in production).
# Never overridden by environment variables or CLI flags.
RUNTIME_CONFIG_PATH = Path("/etc/kordex/m3/trust-state-adapter-runtime.json")
REQUIRE_ROOT_OWNED = True


def create_production_transport(trust_state_settings: dict[str, object]) -> HTTPSTrustStateTransport:
    """Entry point for ``kordex.m3.trust_state:customer``."""
    if not isinstance(trust_state_settings, dict):
        raise AdapterError("trust_state_settings must be a dict")
    runtime_cfg = load_runtime_config(RUNTIME_CONFIG_PATH, require_root_owned=REQUIRE_ROOT_OWNED)
    customer_id = trust_state_settings.get("customerId", runtime_cfg.customer_id)
    if not isinstance(customer_id, str):
        raise AdapterError("customerId must be a string")
    backend_identity = trust_state_settings.get("backendIdentity")
    namespace = trust_state_settings.get("namespace")
    endpoint_reference = trust_state_settings.get("endpointReference")
    if not all(isinstance(v, str) and v for v in (backend_identity, namespace, endpoint_reference)):
        raise AdapterError("root-signed trustState settings are incomplete")
    return HTTPSTrustStateTransport(
        customer_id=customer_id,
        backend_identity=backend_identity,  # type: ignore[arg-type]
        namespace=namespace,  # type: ignore[arg-type]
        endpoint_reference=endpoint_reference,  # type: ignore[arg-type]
        runtime_config=runtime_cfg,
        allow_conformance_namespace=False,
    )


def create_conformance_adapter(bootstrap_settings: dict[str, object]) -> dict[str, object]:
    """Entry point for ``kordex.m3.trust_state.conformance:customer``."""
    if not isinstance(bootstrap_settings, dict):
        raise AdapterError("bootstrap_settings must be a dict")
    runtime_cfg = load_runtime_config(RUNTIME_CONFIG_PATH, require_root_owned=REQUIRE_ROOT_OWNED)
    if runtime_cfg.conformance_root_private_key_file is None:
        raise AdapterError("conformanceRootPrivateKeyFile is required for isolated conformance runs")

    customer_id = bootstrap_settings.get("customerId")
    backend_identity = bootstrap_settings.get("backendIdentity")
    endpoint_reference = bootstrap_settings.get("endpointReference")
    if not all(isinstance(v, str) and v for v in (customer_id, backend_identity, endpoint_reference)):
        raise AdapterError("conformance bootstrap settings are incomplete")

    lost_ack_lock = threading.Lock()
    lost_ack_namespaces: set[str] = set()
    conf_key_file = runtime_cfg.conformance_root_private_key_file

    def transport_factory(namespace: str) -> ConformanceTrustStateTransport:
        if not isinstance(namespace, str) or not namespace.startswith(CONFORMANCE_PREFIX):
            raise AdapterError("conformance transportFactory only permits kordex-conformance-* namespaces")
        return ConformanceTrustStateTransport(
            customer_id=customer_id,  # type: ignore[arg-type]
            backend_identity=backend_identity,  # type: ignore[arg-type]
            namespace=namespace,
            endpoint_reference=endpoint_reference,  # type: ignore[arg-type]
            runtime_config=runtime_cfg,
            lost_ack_lock=lost_ack_lock,
            lost_ack_namespaces=lost_ack_namespaces,
        )

    def sign_conformance_configuration(document: dict[str, object]) -> bytes:
        return sign_conformance_document(
            document,
            expected_customer_id=customer_id,  # type: ignore[arg-type]
            expected_backend_identity=backend_identity,  # type: ignore[arg-type]
            private_key_file=conf_key_file,
            require_root_owned=REQUIRE_ROOT_OWNED,
        )

    return {
        "transportFactory": transport_factory,
        "signConformanceConfiguration": sign_conformance_configuration,
    }
