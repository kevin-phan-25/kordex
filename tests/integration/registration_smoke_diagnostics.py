"""Non-secret summaries for registration smoke failures."""


IDENTITY_STATES = {"unknown", "valid", "renewal_due", "renewal_failed", "expired"}
FAILURE_CODES = {
    "", "CycleFailed", "agent_state_load", "cluster_identity_read",
    "local_identity_validation", "identity_state_write", "hub_identity_read",
    "registration_recovery", "initial_enrollment", "identity_contract_validation",
    "identity_renewal", "maintenance_sync", "inventory_collection",
    "inventory_checkpoint_write", "inventory_report_upload", "inventory_report_invalid",
    "inventory_report_stale", "inventory_report_too_large", "inventory_report_unauthorized",
    "inventory_report_rate_limited", "inventory_report_server_error", "inventory_report_rejected",
    "inventory_report_invalid_report_header", "inventory_report_invalid_policy_catalog",
    "inventory_report_invalid_cluster_capabilities", "inventory_report_invalid_workload_inventory",
    "inventory_report_invalid_workload_inventory_events", "inventory_report_invalid_workload_inventory_pods",
    "inventory_report_invalid_workload_inventory_metrics", "inventory_report_invalid_workload_inventory_resource_versions",
    "inventory_report_invalid_workload_inventory_storage", "inventory_report_invalid_workload_inventory_node_safety",
    "inventory_report_invalid_workload_inventory_header", "inventory_report_invalid_workload_inventory_other",
    "inventory_report_invalid_node_labels", "inventory_report_invalid_node_details",
    "inventory_report_invalid_node_lifecycle", "inventory_report_invalid_node_identity",
    "inventory_report_invalid_node_metadata", "inventory_report_invalid_node_metric_usage",
}


def summarize_agent_readiness(value):
    """Return only the health API fields intended for operational diagnostics."""
    if not isinstance(value, dict):
        return {"available": False}

    identity_status = value.get("identityStatus")
    failure_code = value.get("lastFailureCode")
    consecutive = value.get("consecutiveFailures")
    return {
        "available": True,
        "ready": value.get("ready") is True,
        "leader": value.get("leader") is True,
        "consecutiveFailures": consecutive if type(consecutive) is int and consecutive >= 0 else None,
        "lastFailureCode": failure_code if isinstance(failure_code, str) and failure_code in FAILURE_CODES else "Unknown",
        "identityStatus": identity_status if isinstance(identity_status, str) and identity_status in IDENTITY_STATES else "unknown",
    }


def summarize_cluster_registration(value):
    """Keep registration diagnostics to connectivity and monotonic inventory state."""
    if not isinstance(value, dict):
        return {"available": False}
    version = value.get("snapshotVersion")
    return {
        "available": True,
        "connected": value.get("connected") is True,
        "snapshotVersion": version if type(version) is int and version >= 0 else None,
    }


def summarize_child_process(role, return_code, elapsed_seconds, log_tail):
    """Expose startup stage and bounded failure category without retaining child logs."""
    if role not in {"control-plane", "agent"}:
        role = "unknown"
    status = return_code if type(return_code) is int else None
    signal_number = -status if status is not None and status < 0 else None
    if isinstance(log_tail, bytes):
        text = log_tail.decode("utf-8", errors="replace").lower()
    elif isinstance(log_tail, str):
        text = log_tail.lower()
    else:
        text = ""
    if ("connection refused" in text or "could not connect" in text) and any(
        marker in text for marker in ("database", "postgres", "postgresql", "5432")
    ):
        category = "database_dependency"
    elif "address already in use" in text or "bind: address already in use" in text:
        category = "bind_conflict"
    elif any(marker in text for marker in ("permission denied", "no such file", "cannot open config")):
        category = "configuration_or_permissions"
    elif any(marker in text for marker in ("invalid configuration", "failed to parse config", "yaml:")):
        category = "configuration_error"
    elif any(marker in text for marker in ("out of memory", "cannot allocate memory")):
        category = "resource_error_reported"
    elif signal_number is not None:
        category = "process_signal"
    else:
        category = "unclassified"
    return {
        "role": role,
        "exitStatus": status if status is None or 0 <= status <= 255 else None,
        "signal": signal_number if signal_number is None or 1 <= signal_number <= 64 else None,
        "elapsedSeconds": round(max(0.0, elapsed_seconds), 3)
        if type(elapsed_seconds) in {int, float} else None,
        "failureCategory": category,
    }
