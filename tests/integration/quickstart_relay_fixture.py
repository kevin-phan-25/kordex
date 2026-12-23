"""Validation helpers for the disposable Quickstart relay deployment."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


RELAY_APP_LABEL = "kordex-agent-relay"
RELAY_CHART_NAME = "kordex-agent-relay"


def relay_release_selector(release_name: str) -> dict[str, str]:
    return {
        "app.kubernetes.io/name": RELAY_APP_LABEL,
        "app.kubernetes.io/instance": release_name,
    }


def find_helm_owned_relay_deployment(
    deployments: object,
    releases: object,
    release_manifests: object,
    *,
    release_name: str,
    namespace: str,
) -> dict[str, Any]:
    """Require one chart-labelled Deployment owned by the deployed release."""
    if not isinstance(deployments, Mapping) or not isinstance(deployments.get("items"), list):
        raise RuntimeError("relay Deployment query returned an invalid Kubernetes list")
    selector = relay_release_selector(release_name)
    matches = []
    for item in deployments["items"]:
        if not isinstance(item, Mapping):
            continue
        metadata = item.get("metadata")
        labels = metadata.get("labels") if isinstance(metadata, Mapping) else None
        if isinstance(labels, Mapping) and all(labels.get(key) == value for key, value in selector.items()):
            matches.append(item)
    if len(matches) != 1:
        raise RuntimeError("expected exactly one relay Deployment for the Helm release labels")

    deployment = matches[0]
    metadata = deployment.get("metadata")
    spec = deployment.get("spec")
    if not isinstance(metadata, Mapping) or metadata.get("namespace") != namespace:
        raise RuntimeError("relay Deployment is outside the expected Helm release namespace")
    if not isinstance(metadata.get("name"), str) or not metadata["name"]:
        raise RuntimeError("relay Deployment has no Kubernetes resource name")
    if not isinstance(spec, Mapping) or not isinstance(spec.get("selector"), Mapping):
        raise RuntimeError("relay Deployment has no pod selector")
    if spec["selector"].get("matchLabels") != selector:
        raise RuntimeError("relay Deployment pod selector differs from its Helm release labels")

    if not isinstance(releases, list):
        raise RuntimeError("Helm release query returned an invalid list")
    owners = [
        item for item in releases
        if isinstance(item, Mapping)
        and item.get("name") == release_name
        and item.get("namespace") == namespace
    ]
    if (len(owners) != 1 or owners[0].get("status") != "deployed"
            or not str(owners[0].get("chart", "")).startswith(f"{RELAY_CHART_NAME}-")):
        raise RuntimeError("relay Deployment is not owned by one deployed Kordex relay Helm release")
    if not isinstance(release_manifests, list):
        raise RuntimeError("Helm release manifest is not a Kubernetes object list")
    manifest_matches = []
    for item in release_manifests:
        if not isinstance(item, Mapping) or item.get("kind") != "Deployment":
            continue
        manifest_metadata = item.get("metadata")
        manifest_labels = manifest_metadata.get("labels") if isinstance(manifest_metadata, Mapping) else None
        if (isinstance(manifest_metadata, Mapping)
                and manifest_metadata.get("name") == metadata["name"]
                and manifest_metadata.get("namespace") in (None, namespace)
                and isinstance(manifest_labels, Mapping)
                and all(manifest_labels.get(key) == value for key, value in selector.items())):
            manifest_matches.append(item)
    if len(manifest_matches) != 1:
        raise RuntimeError("relay Deployment does not match exactly one Deployment in its Helm release manifest")
    return dict(deployment)


def validate_relay_nodeport_service(
    service: object,
    deployment: Mapping[str, Any],
    *,
    namespace: str,
    release_name: str,
) -> str:
    if not isinstance(service, Mapping):
        raise RuntimeError("relay NodePort Service response is invalid")
    metadata = service.get("metadata")
    labels = metadata.get("labels") if isinstance(metadata, Mapping) else None
    if not isinstance(metadata, Mapping) or metadata.get("namespace") != namespace:
        raise RuntimeError("relay NodePort Service is outside the expected namespace")
    if not isinstance(labels, Mapping) or any(
        labels.get(key) != value for key, value in relay_release_selector(release_name).items()
    ):
        raise RuntimeError("relay NodePort Service does not identify the expected Helm release")

    deployment_spec = deployment.get("spec")
    deployment_selector = (deployment_spec.get("selector", {}).get("matchLabels")
                           if isinstance(deployment_spec, Mapping) else None)
    spec = service.get("spec")
    if not isinstance(spec, Mapping) or spec.get("selector") != deployment_selector:
        raise RuntimeError("relay NodePort Service selector differs from the chart Deployment pods")
    ports = spec.get("ports")
    valid_port = isinstance(ports, list) and len(ports) == 1 and isinstance(ports[0], Mapping)
    if (spec.get("type") != "NodePort" or spec.get("externalTrafficPolicy") != "Local"
            or not valid_port
            or ports[0].get("port") != 443 or ports[0].get("targetPort") != 8443
            or ports[0].get("nodePort") != 32443):
        raise RuntimeError("relay NodePort Service does not match the restricted private relay profile")
    name = metadata.get("name")
    if not isinstance(name, str) or not name:
        raise RuntimeError("relay NodePort Service has no resource name")
    return name


def count_ready_relay_endpoints(endpoint_slices: object, service_name: str) -> int:
    count = len(ready_relay_endpoint_observations(endpoint_slices, service_name))
    if count < 1:
        raise RuntimeError("relay NodePort Service has no Ready HTTPS EndpointSlice targets")
    return count


def ready_relay_endpoint_observations(endpoint_slices: object, service_name: str) -> list[dict[str, Any]]:
    """Return only routing/readiness metadata for the expected HTTPS Service."""
    if not isinstance(endpoint_slices, Mapping) or not isinstance(endpoint_slices.get("items"), list):
        raise RuntimeError("relay EndpointSlice query returned an invalid Kubernetes list")
    observations: list[dict[str, Any]] = []
    for endpoint_slice in endpoint_slices["items"]:
        if not isinstance(endpoint_slice, Mapping):
            continue
        metadata = endpoint_slice.get("metadata")
        labels = metadata.get("labels") if isinstance(metadata, Mapping) else None
        if not isinstance(labels, Mapping) or labels.get("kubernetes.io/service-name") != service_name:
            continue
        ports = endpoint_slice.get("ports")
        if not isinstance(ports, list) or not any(
            isinstance(port, Mapping) and port.get("name") == "https" and port.get("port") == 8443
            for port in ports
        ):
            continue
        endpoints = endpoint_slice.get("endpoints")
        if not isinstance(endpoints, list):
            continue
        for endpoint in endpoints:
            if (not isinstance(endpoint, Mapping)
                    or not isinstance(endpoint.get("conditions"), Mapping)
                    or endpoint["conditions"].get("ready") is not True
                    or endpoint["conditions"].get("terminating") is True
                    or not isinstance(endpoint.get("addresses"), list)
                    or not endpoint["addresses"]):
                continue
            target = endpoint.get("targetRef")
            target = target if isinstance(target, Mapping) else {}
            conditions = endpoint["conditions"]
            observations.append({
                "addresses": [address for address in endpoint["addresses"] if isinstance(address, str)],
                "targetKind": target.get("kind"),
                "targetName": target.get("name"),
                "targetUID": target.get("uid"),
                "ready": conditions.get("ready") is True,
                "serving": conditions.get("serving"),
                "terminating": conditions.get("terminating"),
            })
    return observations


def relay_restart_recovery_state(snapshot: object, old_pod_uids: set[str]) -> dict[str, Any]:
    """Require a reconciled replacement Pod to be the sole ready serving endpoint.

    Kubernetes rolling updates can briefly retain the previous Ready Pod after
    the replacement has become Ready and the Service has switched endpoints.
    That draining Pod is safe only while it is terminating and is no longer a
    ready Service endpoint. Do not confuse its API-object lifetime with the
    identity of the process currently serving relay traffic.
    """
    if not isinstance(snapshot, Mapping):
        raise RuntimeError("relay restart snapshot is invalid")
    deployment = snapshot.get("deployment")
    pods = snapshot.get("pods")
    service = snapshot.get("service")
    if not isinstance(deployment, Mapping) or not isinstance(pods, list) or not isinstance(service, Mapping):
        raise RuntimeError("relay restart snapshot is incomplete")

    deployment_reconciled = (
        type(deployment.get("generation")) is int
        and deployment.get("observedGeneration") == deployment.get("generation")
        and deployment.get("replicas") == 1
        and deployment.get("readyReplicas") == 1
        and deployment.get("updatedReplicas") == 1
    )
    replacements = [
        pod for pod in pods
        if isinstance(pod, Mapping)
        and isinstance(pod.get("uid"), str)
        and pod.get("uid") not in old_pod_uids
        and pod.get("phase") == "Running"
        and pod.get("ready") is True
        and pod.get("deletionTimestamp") is None
    ]
    replacement = replacements[0] if len(replacements) == 1 else None

    old_pods = [
        pod for pod in pods
        if isinstance(pod, Mapping) and isinstance(pod.get("uid"), str) and pod.get("uid") in old_pod_uids
    ]
    old_not_draining = [
        pod.get("uid") for pod in old_pods
        if pod.get("phase") not in {"Succeeded", "Failed"}
        and pod.get("deletionTimestamp") is None
        and not (isinstance(pod.get("containers"), list) and pod["containers"]
                 and all(isinstance(container, Mapping) and container.get("terminated") is True
                         for container in pod["containers"]))
    ]
    old_active_draining = [
        pod.get("uid") for pod in old_pods
        if pod.get("phase") not in {"Succeeded", "Failed"}
        and pod.get("deletionTimestamp") is not None
        and not (isinstance(pod.get("containers"), list) and pod["containers"]
                 and all(isinstance(container, Mapping) and container.get("terminated") is True
                         for container in pod["containers"]))
    ]
    endpoints = service.get("endpoints")
    if not isinstance(endpoints, list):
        endpoints = []
    endpoint_replacement = (
        replacement is not None
        and len(endpoints) == 1
        and isinstance(endpoints[0], Mapping)
        and endpoints[0].get("targetKind") == "Pod"
        and endpoints[0].get("targetUID") == replacement.get("uid")
        and endpoints[0].get("ready") is True
        and endpoints[0].get("serving") is True
        and endpoints[0].get("terminating") is not True
        and service.get("readyEndpoints") == 1
    )
    old_endpoint_uids = sorted({
        str(endpoint.get("targetUID")) for endpoint in endpoints
        if isinstance(endpoint, Mapping) and isinstance(endpoint.get("targetUID"), str)
        and endpoint.get("targetUID") in old_pod_uids
    })
    return {
        "accepted": deployment_reconciled and replacement is not None and not old_not_draining and endpoint_replacement,
        "deploymentReconciled": deployment_reconciled,
        "replacementPodReady": replacement is not None,
        "replacementPodUID": replacement.get("uid") if replacement is not None else None,
        "readyServiceEndpointCount": service.get("readyEndpoints", 0),
        "endpointTargetsReplacement": endpoint_replacement,
        "oldPodStillRunningButDraining": bool(old_active_draining),
        "oldPodDrainingUIDs": sorted(str(uid) for uid in old_active_draining),
        "oldPodNotDrainingUIDs": sorted(str(uid) for uid in old_not_draining),
        "oldPodServingEndpointUIDs": old_endpoint_uids,
    }


def active_old_relay_pod_uids(old_uids: set[str], pod_observations: object) -> list[str]:
    """Return pre-restart Pods whose processes have not demonstrably terminated."""
    if not isinstance(pod_observations, list):
        raise RuntimeError("relay Pod restart evidence is invalid")
    active: list[str] = []
    terminal_phases = {"Succeeded", "Failed"}
    for pod in pod_observations:
        if not isinstance(pod, Mapping) or pod.get("uid") not in old_uids:
            continue
        if pod.get("phase") in terminal_phases:
            continue
        containers = pod.get("containers")
        if isinstance(containers, list) and containers and all(
            isinstance(container, Mapping) and container.get("terminated") is True
            for container in containers
        ):
            continue
        active.append(str(pod["uid"]))
    return sorted(active)


def is_transient_relay_transport_failure(result: object) -> bool:
    """Only a failed TCP connection after successful DNS can be retried."""
    return (
        isinstance(result, Mapping)
        and result.get("status") == "relay_unreachable"
        and result.get("processExitCode") == 1
        and result.get("privateDNSVerified") is True
        and result.get("relayReachable") is False
        and result.get("tlsIdentityVerified") is False
        and result.get("clientCertificateAccepted") is False
        and result.get("apiResponse") == "transport_or_api_error"
    )
