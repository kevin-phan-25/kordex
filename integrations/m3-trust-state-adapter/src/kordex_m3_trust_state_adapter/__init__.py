"""Portable HTTPS adapter for Kordex M3 monotonic trust-state protocol v2."""

from .client import (
    AdapterError,
    ConformanceTrustStateTransport,
    HTTPSTrustStateTransport,
    PROTOCOL_VERSION,
    RuntimeConfig,
    load_runtime_config,
)
from .entrypoint import (
    REQUIRE_ROOT_OWNED,
    RUNTIME_CONFIG_PATH,
    create_conformance_adapter,
    create_production_transport,
)

__all__ = [
    "AdapterError",
    "ConformanceTrustStateTransport",
    "HTTPSTrustStateTransport",
    "PROTOCOL_VERSION",
    "REQUIRE_ROOT_OWNED",
    "RUNTIME_CONFIG_PATH",
    "RuntimeConfig",
    "create_conformance_adapter",
    "create_production_transport",
    "load_runtime_config",
]
