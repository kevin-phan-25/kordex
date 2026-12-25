"""Bounded Quickstart restart experiments for the installed-state auth journey."""

from __future__ import annotations

from collections.abc import Mapping
import json
import math
import re


RESTART_SCENARIOS: dict[str, tuple[str, ...]] = {
    "baseline": (),
    "postgres-only": ("postgres",),
    "api-only": ("api",),
    "agent-only": ("agent",),
    "combined": ("postgres", "api", "agent"),
}
KEYCLOAK_VARIANTS = {"locked", "db-health"}


class RestartExperimentError(ValueError):
    """The requested experiment does not map to a reviewed isolated condition."""


def restart_scenario(environment: Mapping[str, str]) -> str:
    scenario = environment.get("KORDEX_QS_RESTART_SCENARIO", "combined").strip().lower()
    if scenario not in RESTART_SCENARIOS:
        raise RestartExperimentError("unsupported Quickstart restart scenario")
    return scenario


def restart_components(scenario: str) -> tuple[str, ...]:
    try:
        return RESTART_SCENARIOS[scenario]
    except KeyError as error:
        raise RestartExperimentError("unsupported Quickstart restart scenario") from error


def keycloak_variant(environment: Mapping[str, str]) -> str:
    variant = environment.get("KORDEX_QS_KEYCLOAK_VARIANT", "locked").strip().lower()
    if variant not in KEYCLOAK_VARIANTS:
        raise RestartExperimentError("unsupported Quickstart Keycloak variant")
    return variant


def summarize_keycloak_health(status_code: object, body: object) -> dict[str, object]:
    """Keep only the overall and database-check statuses from Keycloak health JSON."""
    if type(status_code) is not int or status_code not in {200, 503}:
        raise RestartExperimentError("unexpected Keycloak health HTTP status")
    if not isinstance(body, (bytes, str)) or len(body) > 64 * 1024:
        raise RestartExperimentError("invalid or oversized Keycloak health response")
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RestartExperimentError("invalid Keycloak health JSON") from error
    if not isinstance(payload, dict):
        raise RestartExperimentError("invalid Keycloak health document")
    overall = payload.get("status") if payload.get("status") in {"UP", "DOWN"} else "unknown"
    checks = payload.get("checks", [])
    database_checks = [
        item for item in checks if isinstance(item, dict)
        and isinstance(item.get("name"), str) and "database" in item["name"].lower()
    ] if isinstance(checks, list) else []
    states = [item.get("status") for item in database_checks]
    database_status = (states[0] if len(states) == 1 and states[0] in {"UP", "DOWN"}
                       else "unknown")
    return {
        "healthHttpStatus": status_code,
        "healthStatus": overall,
        "databaseCheckPresent": len(database_checks) == 1,
        "databaseCheckStatus": database_status,
    }


def summarize_agroal_metrics(body: object) -> dict[str, float]:
    """Aggregate only the three supported pool counters; discard metric labels and all other text."""
    if not isinstance(body, (bytes, str)) or len(body) > 1024 * 1024:
        raise RestartExperimentError("invalid or oversized Keycloak metrics response")
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    totals: dict[str, float] = {}
    pattern = re.compile(
        r"agroal_(available|active|awaiting)_count(?:\{[^}\r\n]{0,512}\})?\s+"
        r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)",
    )
    recognized = re.compile(r"^agroal_(?:available|active|awaiting)_count(?:\{|[ \t])")
    for line in text.splitlines():
        match = pattern.fullmatch(line)
        if recognized.match(line) and match is None:
            raise RestartExperimentError("invalid Keycloak connection-pool metric format")
        if match:
            value = float(match.group(2))
            if not math.isfinite(value) or value < 0:
                raise RestartExperimentError("invalid Keycloak connection-pool metric value")
            key = match.group(1) + "Count"
            totals[key] = totals.get(key, 0.0) + value
    return totals
