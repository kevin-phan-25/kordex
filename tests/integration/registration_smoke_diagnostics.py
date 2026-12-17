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
