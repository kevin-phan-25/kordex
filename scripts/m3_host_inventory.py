#!/usr/bin/env python3
"""Provider-neutral host qualification inventory validator and plan renderer.

Separates infrastructure provisioning from host qualification execution. This module
never invokes cloud CLIs, never reads cloud instance metadata, and operates identically
across bare metal, Proxmox, VMware, on-premises VMs, AWS, Azure, GCP, and air-gapped sites.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schemas" / "m3-host-inventory-v1.json"

PUBLIC_DOMAINS_FORBIDDEN_IN_AIRGAP = (
    "docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "gcr.io",
    "registry.k8s.io",
    "quay.io",
    "deb.debian.org",
    "security.debian.org",
    "cdn.redhat.com",
    "github.com",
    "googleapis.com",
    "amazonaws.com",
    "azure.com",
)
CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata",
}
FORBIDDEN_RHEL_SUBSTITUTES = ("almalinux", "rocky", "centos", "oracle", "fedora", "ubuntu", "debian")
FORBIDDEN_DEBIAN_SUBSTITUTES = ("ubuntu", "mint", "pop", "kali", "rhel", "almalinux", "rocky")


class InventoryError(ValueError):
    """Raised when a portable qualification inventory violates contract invariants."""


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise InventoryError(f"duplicate JSON key in host inventory: {k}")
        out[k] = v
    return out


def _validate_schema(doc: dict[str, object]) -> None:
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from jsonschema.exceptions import SchemaError, ValidationError
    except ImportError as exc:
        raise InventoryError("jsonschema package is required to validate host inventory schema") from exc
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(doc)
    except (SchemaError, ValidationError) as exc:
        raise InventoryError(f"host inventory schema validation failed: {exc.message}") from exc


def _check_endpoint_safety(url: str, *, air_gapped: bool, field: str) -> None:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise InventoryError(f"{field}: missing hostname")
    if host in CLOUD_METADATA_HOSTS:
        raise InventoryError(f"{field}: cloud instance metadata endpoint is forbidden in portable inventory")
    if air_gapped:
        for forbidden in PUBLIC_DOMAINS_FORBIDDEN_IN_AIRGAP:
            if host == forbidden or host.endswith("." + forbidden):
                raise InventoryError(
                    f"{field}: air-gapped inventory cannot reference public internet endpoint {host!r}"
                )


def _validate_os_authenticity(host: dict[str, object]) -> None:
    os_info = host["operatingSystem"]
    assert isinstance(os_info, dict)
    family = str(os_info["family"])
    distro = str(os_info["distribution"]).strip().lower()
    version = str(os_info["exactVersion"]).strip()
    license_mode = str(os_info["licenseVerification"])
    host_id = host["hostId"]

    match = re.match(r"^([0-9]+)\.([0-9]+)", version)
    if match is None:
        raise InventoryError(f"{host_id}: operatingSystem.exactVersion {version!r} is malformed")
    major, minor = int(match.group(1)), int(match.group(2))

    if family == "debian":
        if any(sub in distro for sub in FORBIDDEN_DEBIAN_SUBSTITUTES) or "debian" not in distro:
            raise InventoryError(f"{host_id}: Debian qualification host must be genuine Debian, not {distro!r}")
        if (major, minor) != (13, 8):
            raise InventoryError(f"{host_id}: Debian qualification requires exact Debian 13.8, got {version!r}")
        if license_mode != "debian-free":
            raise InventoryError(f"{host_id}: Debian host must use licenseVerification='debian-free'")
    elif family == "rhel":
        if any(sub in distro for sub in FORBIDDEN_RHEL_SUBSTITUTES) or (
            "red hat" not in distro and "rhel" not in distro
        ):
            raise InventoryError(
                f"{host_id}: RHEL qualification host must be genuine Red Hat Enterprise Linux, not {distro!r}"
            )
        if major != 9 or minor < 8:
            raise InventoryError(f"{host_id}: RHEL qualification requires genuine RHEL 9.8+, got {version!r}")
        if license_mode == "debian-free":
            raise InventoryError(f"{host_id}: RHEL host cannot use licenseVerification='debian-free'")
    else:
        raise InventoryError(f"{host_id}: unsupported OS family {family!r}")


def validate_inventory(doc: dict[str, object], *, require_disposable: bool = False) -> dict[str, object]:
    """Validate schema, portability, air-gap hygiene, OS authenticity, and 3-node topology."""
    if not isinstance(doc, dict):
        raise InventoryError("inventory must be a JSON object")
    _validate_schema(doc)

    if require_disposable and doc["disposable"] is not True:
        raise InventoryError("M3 destructive/fault qualification requires disposable=true inventory")

    conn = doc["connectivity"]
    artifacts = doc["artifactSources"]
    evidence = doc["evidenceCollection"]
    cluster = doc["cluster"]
    assert isinstance(conn, dict) and isinstance(artifacts, dict) and isinstance(evidence, dict) and isinstance(cluster, dict)

    air_gapped = bool(conn["airGapped"]) or doc["environmentType"] == "air-gapped"
    if doc["environmentType"] == "air-gapped" and not conn["airGapped"]:
        raise InventoryError("environmentType='air-gapped' requires connectivity.airGapped=true")

    _check_endpoint_safety(str(cluster["controlPlaneEndpoint"]), air_gapped=air_gapped, field="cluster.controlPlaneEndpoint")
    _check_endpoint_safety(str(conn["privateRegistryEndpoint"]), air_gapped=air_gapped, field="connectivity.privateRegistryEndpoint")
    for idx, mirror in enumerate(conn["packageMirrorEndpoints"]):
        _check_endpoint_safety(str(mirror), air_gapped=air_gapped, field=f"connectivity.packageMirrorEndpoints[{idx}]")
    _check_endpoint_safety(str(artifacts["osPackageMirrorUrl"]), air_gapped=air_gapped, field="artifactSources.osPackageMirrorUrl")
    _check_endpoint_safety(str(evidence["trustStateEndpoint"]), air_gapped=air_gapped, field="evidenceCollection.trustStateEndpoint")
    _check_endpoint_safety(str(evidence["replayRegistryEndpoint"]), air_gapped=air_gapped, field="evidenceCollection.replayRegistryEndpoint")

    if air_gapped:
        oci_host = str(artifacts["ociRegistry"]).split("/", 1)[0].split(":", 1)[0].lower()
        for forbidden in PUBLIC_DOMAINS_FORBIDDEN_IN_AIRGAP:
            if oci_host == forbidden or oci_host.endswith("." + forbidden):
                raise InventoryError(f"artifactSources.ociRegistry cannot reference public registry {oci_host!r} when airGapped=true")

    hosts = doc["hosts"]
    assert isinstance(hosts, list)
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    seen_addrs: set[str] = set()
    seen_machine_ids: set[str] = set()
    os_families: set[str] = set()
    control_planes = 0
    targets = 0
    peers = 0

    for host in hosts:
        assert isinstance(host, dict)
        hid = str(host["hostId"])
        hname = str(host["hostname"])
        net = host["network"]
        assert isinstance(net, dict)
        addr = str(net["managementAddress"])

        if hid in seen_ids:
            raise InventoryError(f"duplicate hostId: {hid}")
        if hname in seen_names:
            raise InventoryError(f"duplicate hostname: {hname}")
        if addr in seen_addrs:
            raise InventoryError(f"duplicate managementAddress: {addr}")
        seen_ids.add(hid)
        seen_names.add(hname)
        seen_addrs.add(addr)

        if addr.lower() in CLOUD_METADATA_HOSTS:
            raise InventoryError(f"{hid}: managementAddress cannot be a cloud metadata address")
        try:
            parsed_ip = ipaddress.ip_address(addr)
            if air_gapped and not (parsed_ip.is_private or parsed_ip.is_link_local or parsed_ip.is_loopback):
                raise InventoryError(f"{hid}: air-gapped managementAddress {addr} must be a non-public IP")
        except ValueError:
            # Hostname / FQDN allowed if not a cloud metadata hostname.
            pass

        if air_gapped and net["hasPublicIp"] is True:
            raise InventoryError(f"{hid}: air-gapped host must have network.hasPublicIp=false")
        if doc["environmentType"] == "gcp" and net["hasPublicIp"] is True:
            raise InventoryError(f"{hid}: disposable GCP qualification hosts must have network.hasPublicIp=false")

        mid = host.get("machineId")
        if isinstance(mid, str):
            if mid in seen_machine_ids:
                raise InventoryError(f"duplicate machineId: {mid}")
            seen_machine_ids.add(mid)

        _validate_os_authenticity(host)
        os_families.add(str(host["operatingSystem"]["family"]))

        c_role = str(host["clusterRole"])
        m_role = str(host["maintenanceRole"])
        if c_role == "control-plane":
            if m_role != "control-plane-pinned":
                raise InventoryError(f"{hid}: control-plane host must have maintenanceRole='control-plane-pinned'")
            control_planes += 1
        elif c_role == "worker":
            if m_role == "control-plane-pinned":
                raise InventoryError(f"{hid}: worker host cannot have maintenanceRole='control-plane-pinned'")
            if m_role == "maintenance-target":
                targets += 1
            elif m_role == "maintenance-peer":
                peers += 1

    if len(os_families) != 1:
        raise InventoryError(f"one qualification inventory must target a single OS family, found {sorted(os_families)}")
    if control_planes < 1:
        raise InventoryError("inventory must include at least one control-plane host")
    if targets < 1 or peers < 1:
        raise InventoryError("inventory must include at least one maintenance-target worker and one maintenance-peer worker")

    digest = hashlib.sha256(canonical_json(doc)).hexdigest()
    return {
        "inventoryId": doc["inventoryId"],
        "inventorySha256": digest,
        "environmentType": doc["environmentType"],
        "provisioningMode": doc["provisioningMode"],
        "disposable": doc["disposable"],
        "airGapped": air_gapped,
        "osFamily": next(iter(os_families)),
        "hostCount": len(hosts),
        "controlPlanes": control_planes,
        "maintenanceTargets": targets,
        "maintenancePeers": peers,
        "cloudApiRequired": False,
    }


def load_inventory(path: Path, *, require_disposable: bool = False) -> tuple[dict[str, object], dict[str, object]]:
    if path.is_symlink() or not path.is_file():
        raise InventoryError(f"host inventory must be a regular non-symlink file: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InventoryError(f"unable to load host inventory {path}: {exc}") from exc
    summary = validate_inventory(doc, require_disposable=require_disposable)
    return doc, summary


def render_ansible_inventory(doc: dict[str, object]) -> dict[str, object]:
    """Render a provider-neutral Ansible JSON inventory requiring zero cloud APIs."""
    summary = validate_inventory(doc)
    cp_hosts: list[str] = []
    worker_hosts: list[str] = []
    target_hosts: list[str] = []
    peer_hosts: list[str] = []
    hostvars: dict[str, dict[str, object]] = {}

    for host in doc["hosts"]:  # type: ignore[index]
        assert isinstance(host, dict)
        name = str(host["hostname"])
        net = host["network"]
        os_info = host["operatingSystem"]
        site = host["site"]
        assert isinstance(net, dict) and isinstance(os_info, dict) and isinstance(site, dict)

        if host["clusterRole"] == "control-plane":
            cp_hosts.append(name)
        else:
            worker_hosts.append(name)
        if host["maintenanceRole"] == "maintenance-target":
            target_hosts.append(name)
        elif host["maintenanceRole"] == "maintenance-peer":
            peer_hosts.append(name)

        hostvars[name] = {
            "ansible_host": net["managementAddress"],
            "ansible_port": net["sshPort"],
            "ansible_user": net["sshUser"],
            "kordex_host_id": host["hostId"],
            "kordex_cluster_role": host["clusterRole"],
            "kordex_maintenance_role": host["maintenanceRole"],
            "kordex_os_family": os_info["family"],
            "kordex_os_version": os_info["exactVersion"],
            "kordex_arch": host["architecture"],
            "kordex_site_id": site["siteId"],
            "kordex_failure_domain": site["failureDomain"],
        }

    return {
        "_meta": {"hostvars": hostvars},
        "all": {
            "vars": {
                "kordex_inventory_id": doc["inventoryId"],
                "kordex_inventory_sha256": summary["inventorySha256"],
                "kordex_environment_type": doc["environmentType"],
                "kordex_provisioning_mode": doc["provisioningMode"],
                "kordex_air_gapped": summary["airGapped"],
                "kordex_oci_registry": doc["artifactSources"]["ociRegistry"],  # type: ignore[index]
                "kordex_os_package_mirror": doc["artifactSources"]["osPackageMirrorUrl"],  # type: ignore[index]
            },
            "children": ["control_plane", "workers"],
        },
        "control_plane": {"hosts": cp_hosts},
        "workers": {"hosts": worker_hosts},
        "maintenance_targets": {"hosts": target_hosts},
        "maintenance_peers": {"hosts": peer_hosts},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate", help="Validate a provider-neutral M3 host inventory")
    v.add_argument("--inventory", type=Path, required=True)
    v.add_argument("--require-disposable", action="store_true")

    r = sub.add_parser("render-ansible", help="Render an Ansible JSON inventory with zero cloud dependencies")
    r.add_argument("--inventory", type=Path, required=True)
    r.add_argument("--require-disposable", action="store_true")

    args = parser.parse_args(argv)
    try:
        doc, summary = load_inventory(args.inventory, require_disposable=args.require_disposable)
        output = summary if args.cmd == "validate" else render_ansible_inventory(doc)
    except InventoryError as exc:
        print(json.dumps({"status": "INVALID", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(output, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
