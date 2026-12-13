#!/usr/bin/env python3
"""KORDEX Remote Multi-Site Cluster Onboarding Generator.

Generates an isolated, reproducible, vendor-neutral onboarding bundle for a
remote Kubernetes cluster (including multi-control-plane / VM worker clusters on
a separate network with overlapping pod/service CIDRs) without requiring a
second Hub, inbound remote Kubernetes API exposure, shared CNI, public IP,
Cloudflare, or a built-in VPN.

Security invariants:
  - Enforces unique cluster registration IDs across sites (refuses reuse).
  - Never writes plaintext enrollment tokens into manifests or Helm values.
  - Validates HTTPS relay origin, pinned sha256 image digests, and transport mode.
  - Supports both connected private registry and disconnected OCI tar transfer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SAFE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$")
VALID_TRANSPORTS = ("private-routed", "site-to-site-vpn", "wireguard", "ssh-lab-tunnel")
VALID_ENVIRONMENTS = ("production", "staging", "lab", "dr")


class OnboardingError(ValueError):
    pass


def validate_https_url(url: str, field: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise OnboardingError(f"{field} must be a valid https:// origin without embedded credentials")
    if parsed.query or parsed.fragment:
        raise OnboardingError(f"{field} must not include query parameters or fragments")
    return url.strip().rstrip("/")


def validate_inputs(
    cluster_id: str,
    cluster_name: str,
    site_name: str,
    environment: str,
    hub_relay_url: str,
    agent_image: str,
    operator_image: str,
    transport: str,
    known_cluster_ids: Sequence[str] = (),
) -> None:
    if not UUID_RE.match(cluster_id):
        raise OnboardingError(f"cluster_id must be a valid UUID, got {cluster_id!r}")
    if cluster_id in set(known_cluster_ids):
        raise OnboardingError(f"cluster_id {cluster_id} is already used by another site/cluster; never reuse identities across clusters")
    if not SAFE_NAME_RE.match(cluster_name):
        raise OnboardingError(f"cluster_name must be lowercase DNS-compatible, got {cluster_name!r}")
    if not SAFE_NAME_RE.match(site_name):
        raise OnboardingError(f"site_name must be lowercase DNS-compatible, got {site_name!r}")
    if environment not in VALID_ENVIRONMENTS:
        raise OnboardingError(f"environment must be one of {VALID_ENVIRONMENTS}, got {environment!r}")
    validate_https_url(hub_relay_url, "hub_relay_url")
    for label, ref in (("agent_image", agent_image), ("operator_image", operator_image)):
        if "@sha256:" not in ref:
            raise OnboardingError(f"{label} must be pinned by @sha256 digest")
        digest = ref.split("@", 1)[1]
        if not DIGEST_RE.match(digest):
            raise OnboardingError(f"{label} has invalid sha256 digest: {digest!r}")
    if transport not in VALID_TRANSPORTS:
        raise OnboardingError(f"transport must be one of {VALID_TRANSPORTS}, got {transport!r}")


def _write_sha256sums(bundle_dir: Path) -> None:
    entries: List[str] = []
    for p in sorted(bundle_dir.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            rel = p.relative_to(bundle_dir).as_posix()
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            entries.append(f"{digest}  {rel}")
    (bundle_dir / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")


def generate_onboarding_bundle(
    output_dir: Path,
    cluster_id: str,
    cluster_name: str,
    site_name: str,
    environment: str,
    hub_relay_url: str,
    agent_image: str,
    operator_image: str,
    transport: str = "private-routed",
    ca_secret_name: str = "kordex-hub-ca",
    control_plane_nodes: int = 3,
    worker_nodes: int = 2,
    pod_cidr: str = "10.244.0.0/16",
    service_cidr: str = "10.96.0.0/12",
    offline_oci_dir: Optional[str] = None,
    known_cluster_ids: Sequence[str] = (),
) -> Dict[str, Any]:
    validate_inputs(
        cluster_id=cluster_id,
        cluster_name=cluster_name,
        site_name=site_name,
        environment=environment,
        hub_relay_url=hub_relay_url,
        agent_image=agent_image,
        operator_image=operator_image,
        transport=transport,
        known_cluster_ids=known_cluster_ids,
    )
    if control_plane_nodes < 1 or worker_nodes < 0:
        raise OnboardingError("control_plane_nodes must be >= 1 and worker_nodes >= 0")

    hub_url = hub_relay_url.strip().rstrip("/")
    output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(output_dir, 0o700)

    metadata: Dict[str, Any] = {
        "schemaVersion": 1,
        "clusterId": cluster_id,
        "clusterName": cluster_name,
        "siteName": site_name,
        "environment": environment,
        "hubRelayUrl": hub_url,
        "transportProfile": transport,
        "topology": {
            "controlPlaneNodes": control_plane_nodes,
            "workerNodes": worker_nodes,
            "podCidr": pod_cidr,
            "serviceCidr": service_cidr,
            "overlappingCidrsSupported": True,
            "inboundRemoteApiRequired": False,
            "sharedCniRequired": False,
        },
        "images": {
            "agent": agent_image,
            "operator": operator_image,
        },
        "distribution": {
            "mode": "disconnected-oci" if offline_oci_dir else "private-registry",
            "offlineOciDir": offline_oci_dir or "",
        },
        "secrets": {
            "enrollmentSecretName": "kordex-enrollment",
            "caSecretName": ca_secret_name,
            "plaintextTokenInManifests": False,
        },
    }
    (output_dir / "onboarding-manifest.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")

    # Site-isolated Helm values matching deployments/helm/kordex-agent/values.yaml (zero plaintext tokens)
    agent_repo, agent_digest = agent_image.split("@", 1)
    helm_values = f"""# KORDEX Remote Site Agent Values — {cluster_name} ({site_name} / {environment})
# Generated for outbound-only authenticated relay connectivity.
# Overlapping pod/service CIDRs ({pod_cidr}, {service_cidr}) require no flat routing.
image:
  repository: "{agent_repo}"
  digest: "{agent_digest}"
  requireDigest: true
controlPlaneURL: "{hub_url}"
clusterID: "{cluster_id}"
managedClusterID: "{cluster_id}"
registrationID: "{cluster_id}"
enrollmentSecretName: "kordex-enrollment"
caSecretName: "{ca_secret_name}"
maintenance:
  enabled: false
"""
    (output_dir / "helm-values.yaml").write_text(helm_values, encoding="utf-8")

    # Site-isolated Kustomize ConfigMap patch (zero plaintext tokens)
    kustomize_cm = f"""apiVersion: v1
kind: ConfigMap
metadata:
  name: kordex-agent-settings
  namespace: kordex-system
  labels:
    kordex.io/site: "{site_name}"
    kordex.io/environment: "{environment}"
data:
  clusterID: "{cluster_id}"
  controlPlaneURL: "{hub_url}"
  maintenanceEnabled: "false"
  gatewayAuthRequired: "false"
"""
    (output_dir / "agent-settings.patch.yaml").write_text(kustomize_cm, encoding="utf-8")

    # Enrollment bootstrap script (reads token securely from prompt or 0600 file; never writes to manifests)
    bootstrap_sh = f"""#!/usr/bin/env bash
set -euo pipefail
umask 077

# KORDEX Remote Site Bootstrap — {cluster_name} ({site_name} / {environment})
# Transport profile: {transport}
# Hub relay URL:     {hub_url}
# Cluster ID:        {cluster_id}

CA_BUNDLE="${{KORDEX_CA_BUNDLE:-}}"
TOKEN_INPUT_FILE="${{KORDEX_ENROLLMENT_TOKEN_FILE:-}}"

kubectl create namespace kordex-system --dry-run=client -o yaml | kubectl apply -f -

if [[ -n "${{CA_BUNDLE}}" ]]; then
  test -f "${{CA_BUNDLE}}"
  kubectl -n kordex-system create secret generic "{ca_secret_name}" \\
    --from-file=ca.crt="${{CA_BUNDLE}}" \\
    --dry-run=client -o yaml | kubectl apply -f -
fi

TMP_TOKEN="$(mktemp)"
trap 'rm -f "${{TMP_TOKEN}}"' EXIT
if [[ -n "${{TOKEN_INPUT_FILE}}" ]]; then
  test -f "${{TOKEN_INPUT_FILE}}"
  cp "${{TOKEN_INPUT_FILE}}" "${{TMP_TOKEN}}"
else
  read -r -s -p "One-time enrollment token for {cluster_name}: " KORDEX_TOKEN
  printf '\\n'
  printf '%s' "${{KORDEX_TOKEN}}" > "${{TMP_TOKEN}}"
  unset KORDEX_TOKEN
fi

kubectl -n kordex-system create secret generic kordex-enrollment \\
  --from-file=token="${{TMP_TOKEN}}" \\
  --dry-run=client -o yaml | kubectl apply -f -
rm -f "${{TMP_TOKEN}}"
trap - EXIT

echo "Secret material provisioned for {cluster_name} ({cluster_id})."
echo "Next: run kordex-install-preflight, then deploy kordex-agent and kordex-operator with helm-values.yaml."
"""
    bs_path = output_dir / "bootstrap-remote-site.sh"
    bs_path.write_text(bootstrap_sh, encoding="utf-8")
    os.chmod(bs_path, 0o700)

    # Optional offline OCI transfer script when disconnected
    if offline_oci_dir:
        oci_sh = f"""#!/usr/bin/env bash
set -euo pipefail
# Transfer verified OCI archives to remote cluster nodes without internet access.
OCI_DIR="{offline_oci_dir}"
test -d "${{OCI_DIR}}"
for archive in "${{OCI_DIR}}"/*.tar; do
  test -f "${{archive}}"
  echo "Importing ${{archive}} into containerd (k8s.io namespace)..."
  ctr -n k8s.io images import "${{archive}}"
done
"""
        oci_path = output_dir / "import-offline-oci.sh"
        oci_path.write_text(oci_sh, encoding="utf-8")
        os.chmod(oci_path, 0o700)

    _write_sha256sums(output_dir)
    return metadata


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kordex-remote-onboard",
        description="Generate an isolated remote multi-site KORDEX onboarding bundle.",
    )
    p.add_argument("--output-dir", required=True, type=Path)
    p.add_argument("--cluster-id", required=True)
    p.add_argument("--cluster-name", required=True)
    p.add_argument("--site-name", required=True)
    p.add_argument("--environment", default="production", choices=VALID_ENVIRONMENTS)
    p.add_argument("--hub-relay-url", required=True)
    p.add_argument("--agent-image", required=True)
    p.add_argument("--operator-image", required=True)
    p.add_argument("--transport", default="private-routed", choices=VALID_TRANSPORTS)
    p.add_argument("--ca-secret-name", default="kordex-hub-ca")
    p.add_argument("--control-plane-nodes", type=int, default=3)
    p.add_argument("--worker-nodes", type=int, default=2)
    p.add_argument("--pod-cidr", default="10.244.0.0/16")
    p.add_argument("--service-cidr", default="10.96.0.0/12")
    p.add_argument("--offline-oci-dir", default=None)
    p.add_argument("--known-cluster-id", dest="known_cluster_ids", action="append", default=[])
    p.add_argument("--json", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        meta = generate_onboarding_bundle(
            output_dir=args.output_dir,
            cluster_id=args.cluster_id,
            cluster_name=args.cluster_name,
            site_name=args.site_name,
            environment=args.environment,
            hub_relay_url=args.hub_relay_url,
            agent_image=args.agent_image,
            operator_image=args.operator_image,
            transport=args.transport,
            ca_secret_name=args.ca_secret_name,
            control_plane_nodes=args.control_plane_nodes,
            worker_nodes=args.worker_nodes,
            pod_cidr=args.pod_cidr,
            service_cidr=args.service_cidr,
            offline_oci_dir=args.offline_oci_dir,
            known_cluster_ids=args.known_cluster_ids,
        )
    except OnboardingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(meta, indent=2))
    else:
        print(f"Generated remote onboarding bundle for {meta['clusterName']} ({meta['siteName']}) at {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
