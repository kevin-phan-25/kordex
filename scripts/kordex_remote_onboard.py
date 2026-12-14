#!/usr/bin/env python3
"""KORDEX Remote Multi-Site Cluster Onboarding Generator.

Generates an isolated, reproducible, vendor-neutral onboarding bundle for a
remote Kubernetes cluster (including multi-control-plane / VM worker clusters on
a separate network with overlapping pod/service CIDRs) without requiring a
second Hub, inbound remote Kubernetes API exposure, shared CNI, public IP,
Cloudflare, or a built-in VPN.

Security invariants:
  - Enforces a fresh, non-existing, non-symlink output directory (0700).
  - Atomic 0600/0700 file creation with O_NOFOLLOW|O_CREAT|O_EXCL.
  - Enforces unique cluster registration IDs across sites (refuses reuse).
  - Generates separate schema-valid Agent and Operator Helm values with
    private mTLS enabled, digest-pinned images, and validated Secret/ConfigMap names.
  - Uses JSON-safe YAML scalar encoding and shlex.quote() shell escaping.
  - Never writes plaintext enrollment tokens into manifests or Helm values.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shlex
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SAFE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$")
K8S_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
IMAGE_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}$")
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
VALID_TRANSPORTS = ("private-routed", "site-to-site-vpn", "wireguard", "ssh-lab-tunnel")
VALID_ENVIRONMENTS = ("production", "staging", "lab", "dr")


class OnboardingError(ValueError):
    pass


def _yaml_scalar(value: str) -> str:
    """Serialize a string as a JSON-quoted YAML scalar (injection-safe)."""
    return json.dumps(value)


def _atomic_write(path: Path, content: str, mode: int = 0o600) -> None:
    """Create a brand-new file atomically, refusing symlinks and overwrites."""
    if path.is_symlink() or path.exists():
        raise OnboardingError(f"refusing to overwrite existing path or symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _validate_fresh_output_dir(output_dir: Path) -> None:
    if output_dir.is_symlink():
        raise OnboardingError(f"output_dir must not be a symlink: {output_dir}")
    if output_dir.exists():
        raise OnboardingError(f"output_dir already exists; provide a fresh directory path: {output_dir}")
    parent = output_dir.parent
    for anc in (parent, *parent.parents):
        if anc.is_symlink():
            raise OnboardingError(f"output_dir ancestor must not be a symlink: {anc}")
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.mkdir(output_dir, 0o700)


def validate_https_url(url: str, field: str) -> Tuple[str, str]:
    raw = url.strip()
    if any(c in raw for c in ("\n", "\r", "\x00", " ", "\t")):
        raise OnboardingError(f"{field} contains forbidden whitespace or control characters")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise OnboardingError(f"{field} must be a valid https:// origin without embedded credentials")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise OnboardingError(f"{field} must be an origin without path, query, or fragment")
    return raw.rstrip("/"), parsed.hostname


def _validate_k8s_name(value: str, field: str) -> str:
    v = value.strip()
    if not K8S_NAME_RE.match(v) or ".." in v:
        raise OnboardingError(f"{field} must be a valid DNS-1123 Kubernetes resource name, got {value!r}")
    return v


def _validate_pinned_image(ref: str, field: str) -> tuple[str, str]:
    raw = ref.strip()
    if any(c in raw for c in ("\n", "\r", "\x00", " ", "\t")):
        raise OnboardingError(f"{field} contains forbidden whitespace or control characters")
    if "@sha256:" not in raw:
        raise OnboardingError(f"{field} must be pinned by @sha256 digest")
    repo, digest = raw.split("@", 1)
    if not IMAGE_REPO_RE.match(repo) or ".." in repo:
        raise OnboardingError(f"{field} has invalid repository: {repo!r}")
    if not DIGEST_RE.match(digest):
        raise OnboardingError(f"{field} has invalid sha256 digest: {digest!r}")
    return repo, digest


def _validate_cidr(cidr: str, field: str) -> str:
    try:
        return str(ipaddress.ip_network(cidr.strip(), strict=False))
    except ValueError as exc:
        raise OnboardingError(f"{field} must be a valid CIDR: {exc}") from exc


def validate_inputs(
    cluster_id: str,
    cluster_name: str,
    site_name: str,
    environment: str,
    hub_relay_url: str,
    agent_image: str,
    operator_image: str,
    transport: str,
    ca_secret_name: str,
    client_cert_secret_name: str,
    hub_public_keys_configmap: str,
    pod_cidr: str,
    service_cidr: str,
    offline_oci_dir: Optional[str] = None,
    known_cluster_ids: Sequence[str] = (),
) -> Dict[str, Any]:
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
    hub_url, hub_host = validate_https_url(hub_relay_url, "hub_relay_url")
    agent_repo, agent_digest = _validate_pinned_image(agent_image, "agent_image")
    op_repo, op_digest = _validate_pinned_image(operator_image, "operator_image")
    if transport not in VALID_TRANSPORTS:
        raise OnboardingError(f"transport must be one of {VALID_TRANSPORTS}, got {transport!r}")
    ca_secret = _validate_k8s_name(ca_secret_name, "ca_secret_name")
    client_secret = _validate_k8s_name(client_cert_secret_name, "client_cert_secret_name")
    hub_keys_cm = _validate_k8s_name(hub_public_keys_configmap, "hub_public_keys_configmap")
    norm_pod_cidr = _validate_cidr(pod_cidr, "pod_cidr")
    norm_svc_cidr = _validate_cidr(service_cidr, "service_cidr")
    if offline_oci_dir is not None:
        if not SAFE_PATH_RE.match(offline_oci_dir) or ".." in offline_oci_dir:
            raise OnboardingError(f"offline_oci_dir must be a safe absolute path without '..' or shell metacharacters, got {offline_oci_dir!r}")
    return {
        "hub_url": hub_url,
        "hub_host": hub_host,
        "agent_repo": agent_repo,
        "agent_digest": agent_digest,
        "op_repo": op_repo,
        "op_digest": op_digest,
        "ca_secret": ca_secret,
        "client_secret": client_secret,
        "hub_keys_cm": hub_keys_cm,
        "pod_cidr": norm_pod_cidr,
        "service_cidr": norm_svc_cidr,
    }


def _write_sha256sums(bundle_dir: Path) -> None:
    entries: List[str] = []
    for p in sorted(bundle_dir.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            rel = p.relative_to(bundle_dir).as_posix()
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            entries.append(f"{digest}  {rel}")
    _atomic_write(bundle_dir / "SHA256SUMS", "\n".join(entries) + "\n", mode=0o600)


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
    client_cert_secret_name: str = "kordex-agent-mtls-client",
    hub_public_keys_configmap: str = "kordex-hub-public-keys",
    mtls_server_name: Optional[str] = None,
    control_plane_nodes: int = 3,
    worker_nodes: int = 2,
    pod_cidr: str = "10.244.0.0/16",
    service_cidr: str = "10.96.0.0/12",
    offline_oci_dir: Optional[str] = None,
    known_cluster_ids: Sequence[str] = (),
    kube_context: Optional[str] = None,
    expected_kubernetes_cluster_uid: Optional[str] = None,
) -> Dict[str, Any]:
    validated = validate_inputs(
        cluster_id=cluster_id,
        cluster_name=cluster_name,
        site_name=site_name,
        environment=environment,
        hub_relay_url=hub_relay_url,
        agent_image=agent_image,
        operator_image=operator_image,
        transport=transport,
        ca_secret_name=ca_secret_name,
        client_cert_secret_name=client_cert_secret_name,
        hub_public_keys_configmap=hub_public_keys_configmap,
        pod_cidr=pod_cidr,
        service_cidr=service_cidr,
        offline_oci_dir=offline_oci_dir,
        known_cluster_ids=known_cluster_ids,
    )
    if control_plane_nodes < 1 or worker_nodes < 0:
        raise OnboardingError("control_plane_nodes must be >= 1 and worker_nodes >= 0")
    kube_context = (kube_context or "").strip()
    expected_kubernetes_cluster_uid = (expected_kubernetes_cluster_uid or "").strip()
    if not kube_context or any(ord(ch) < 32 for ch in kube_context):
        raise OnboardingError("an explicit kube_context without control characters is required")
    if not UUID_RE.fullmatch(expected_kubernetes_cluster_uid):
        raise OnboardingError("expected_kubernetes_cluster_uid must be the verified kube-system namespace UID")

    server_name = (mtls_server_name or validated["hub_host"]).strip().lower()
    if not SAFE_NAME_RE.match(server_name):
        raise OnboardingError(f"mtls_server_name must be a valid DNS name, got {server_name!r}")

    _validate_fresh_output_dir(output_dir)

    metadata: Dict[str, Any] = {
        "schemaVersion": 3,
        "clusterId": cluster_id,
        "targetKubernetes": {"context": kube_context, "namespace": "kordex-system", "namespaceUid": expected_kubernetes_cluster_uid},
        "clusterName": cluster_name,
        "siteName": site_name,
        "environment": environment,
        "hubRelayUrl": validated["hub_url"],
        "transportProfile": transport,
        "topology": {
            "controlPlaneNodes": control_plane_nodes,
            "workerNodes": worker_nodes,
            "podCidr": validated["pod_cidr"],
            "serviceCidr": validated["service_cidr"],
            "overlappingCidrsSupported": True,
            "inboundRemoteApiRequired": False,
            "sharedCniRequired": False,
        },
        "images": {
            "agent": {"repository": validated["agent_repo"], "digest": validated["agent_digest"]},
            "operator": {"repository": validated["op_repo"], "digest": validated["op_digest"]},
        },
        "mtls": {
            "enabled": True,
            "clientCertificateSecretName": validated["client_secret"],
            "serverCASecretName": validated["ca_secret"],
            "serverName": server_name,
        },
        "distribution": {
            "mode": "disconnected-oci" if offline_oci_dir else "private-registry",
            "offlineOciDir": offline_oci_dir or "",
        },
        "secrets": {
            "enrollmentSecretName": "kordex-enrollment",
            "caSecretName": validated["ca_secret"],
            "clientCertificateSecretName": validated["client_secret"],
            "hubPublicKeysConfigMap": validated["hub_keys_cm"],
            "plaintextTokenInManifests": False,
        },
    }
    _atomic_write(output_dir / "onboarding-manifest.json", json.dumps(metadata, indent=2) + "\n", mode=0o600)

    # 1. Separate Agent Helm values matching deployments/helm/kordex-agent/values.yaml (mTLS enabled)
    agent_values = "\n".join(
        [
            f"# KORDEX Remote Site Agent Helm Values — {cluster_name} ({site_name} / {environment})",
            "image:",
            f"  repository: {_yaml_scalar(validated['agent_repo'])}",
            f"  digest: {_yaml_scalar(validated['agent_digest'])}",
            "  requireDigest: true",
            f"controlPlaneURL: {_yaml_scalar(validated['hub_url'])}",
            f"clusterID: {_yaml_scalar(cluster_id)}",
            f"managedClusterID: {_yaml_scalar(cluster_id)}",
            f"registrationID: {_yaml_scalar(cluster_id)}",
            'enrollmentSecretName: "kordex-enrollment"',
            "mtls:",
            "  enabled: true",
            f"  clientCertificateSecretName: {_yaml_scalar(validated['client_secret'])}",
            f"  serverCASecretName: {_yaml_scalar(validated['ca_secret'])}",
            f"  serverName: {_yaml_scalar(server_name)}",
            "maintenance:",
            "  enabled: false",
            "",
        ]
    )
    _atomic_write(output_dir / "agent-helm-values.yaml", agent_values, mode=0o600)

    # 2. Separate Operator Helm values matching deployments/helm/kordex-operator/values.yaml
    operator_values = "\n".join(
        [
            f"# KORDEX Remote Site Operator Helm Values — {cluster_name} ({site_name} / {environment})",
            "image:",
            f"  repository: {_yaml_scalar(validated['op_repo'])}",
            f"  digest: {_yaml_scalar(validated['op_digest'])}",
            "  requireDigest: true",
            f"clusterID: {_yaml_scalar(cluster_id)}",
            f"registrationID: {_yaml_scalar(cluster_id)}",
            f"hubPublicKeysConfigMap: {_yaml_scalar(validated['hub_keys_cm'])}",
            "registrationRecoveryAdmission:",
            "  enabled: true",
            '  tlsSecretName: "kordex-operator-admission"',
            "  # Pass --set-file registrationRecoveryAdmission.caBundle=/path/to/admission-ca.crt at helm install/upgrade.",
            "registrationRecoverySigningKey:",
            '  secretName: "kordex-registration-recovery-signer"',
            '  keyName: "private.pem"',
            "upgrade:",
            "  enabled: false",
            "providerUpgrade:",
            "  gkeEnabled: false",
            "",
        ]
    )
    _atomic_write(output_dir / "operator-helm-values.yaml", operator_values, mode=0o600)

    # 3. Kustomize overlay (buildable directly with kubectl kustomize)
    kustomize_cm = "\n".join(
        [
            "apiVersion: v1",
            "kind: ConfigMap",
            "metadata:",
            "  name: kordex-agent-settings",
            "  namespace: kordex-system",
            "  labels:",
            f"    kordex.io/site: {_yaml_scalar(site_name)}",
            f"    kordex.io/environment: {_yaml_scalar(environment)}",
            "data:",
            f"  clusterID: {_yaml_scalar(cluster_id)}",
            f"  managedClusterID: {_yaml_scalar(cluster_id)}",
            f"  registrationID: {_yaml_scalar(cluster_id)}",
            f"  controlPlaneURL: {_yaml_scalar(validated['hub_url'])}",
            f"  mtlsServerName: {_yaml_scalar(server_name)}",
            '  mtlsEnabled: "true"',
            '  maintenanceEnabled: "false"',
            '  gatewayAuthRequired: "false"',
            "",
        ]
    )
    _atomic_write(output_dir / "agent-settings.yaml", kustomize_cm, mode=0o600)
    kustomization_yaml = "\n".join(
        [
            "apiVersion: kustomize.config.k8s.io/v1beta1",
            "kind: Kustomization",
            "resources:",
            "  - agent-settings.yaml",
            "",
        ]
    )
    _atomic_write(output_dir / "kustomization.yaml", kustomization_yaml, mode=0o600)

    # 4. Enrollment bootstrap script using shlex.quote for all interpolated values
    q_cluster_name = shlex.quote(cluster_name)
    q_cluster_id = shlex.quote(cluster_id)
    q_ca_secret = shlex.quote(validated["ca_secret"])
    q_client_secret = shlex.quote(validated["client_secret"])
    q_kube_context = shlex.quote(kube_context)
    q_cluster_uid = shlex.quote(expected_kubernetes_cluster_uid)
    bootstrap_sh = f"""#!/usr/bin/env bash
set -euo pipefail
umask 077

CLUSTER_NAME={q_cluster_name}
CLUSTER_ID={q_cluster_id}
EXPECTED_KUBE_CONTEXT={q_kube_context}
EXPECTED_KUBERNETES_CLUSTER_UID={q_cluster_uid}
KUBECONFIG_PATH="${{KORDEX_KUBECONFIG:-}}"
KUBE_CONTEXT="${{KORDEX_KUBE_CONTEXT:-}}"
CA_SECRET_NAME={q_ca_secret}
CLIENT_CERT_SECRET_NAME={q_client_secret}
CA_BUNDLE="${{KORDEX_CA_BUNDLE:-}}"
CLIENT_TLS_CERT="${{KORDEX_CLIENT_TLS_CERT:-}}"
CLIENT_TLS_KEY="${{KORDEX_CLIENT_TLS_KEY:-}}"
TOKEN_INPUT_FILE="${{KORDEX_ENROLLMENT_TOKEN_FILE:-}}"

# Validate all private mTLS inputs before creating a namespace, prompting for
# a single-use token, or otherwise mutating the target cluster.
if [[ -z "${{CA_BUNDLE}}" || -z "${{CLIENT_TLS_CERT}}" || -z "${{CLIENT_TLS_KEY}}" ]]; then
  printf '%s\\n' 'mTLS setup requires KORDEX_CA_BUNDLE, KORDEX_CLIENT_TLS_CERT, and KORDEX_CLIENT_TLS_KEY.' >&2
  exit 2
fi
for required_file in "${{CA_BUNDLE}}" "${{CLIENT_TLS_CERT}}" "${{CLIENT_TLS_KEY}}"; do
  if [[ ! -f "${{required_file}}" || ! -r "${{required_file}}" ]]; then
    printf '%s\\n' 'A required mTLS file is missing or unreadable; no cluster resources were changed.' >&2
    exit 2
  fi
done
if [[ -n "${{TOKEN_INPUT_FILE}}" && ( ! -f "${{TOKEN_INPUT_FILE}}" || ! -r "${{TOKEN_INPUT_FILE}}" ) ]]; then
  printf '%s\\n' 'The enrollment token file is missing or unreadable; no cluster resources were changed.' >&2
  exit 2
fi

# Require an explicit kubeconfig/context and verify the target cluster UID before mutation.
if [[ -z "${{KUBECONFIG_PATH}}" || "${{KUBECONFIG_PATH}}" != /* || ! -r "${{KUBECONFIG_PATH}}" ]]; then
  printf '%s\n' 'Set KORDEX_KUBECONFIG to a readable absolute kubeconfig path; no resources changed.' >&2; exit 2
fi
if [[ -z "${{KUBE_CONTEXT}}" || "${{KUBE_CONTEXT}}" != "${{EXPECTED_KUBE_CONTEXT}}" ]]; then
  printf 'KORDEX_KUBE_CONTEXT must match this bundle target (%s); no resources changed.\n' "${{EXPECTED_KUBE_CONTEXT}}" >&2; exit 2
fi
KUBECTL=(kubectl --kubeconfig "${{KUBECONFIG_PATH}}" --context "${{KUBE_CONTEXT}}")
if ! ACTUAL_KUBE_UID="$("${{KUBECTL[@]}}" get namespace kube-system -o jsonpath='{{.metadata.uid}}' 2>/dev/null)" || [[ "${{ACTUAL_KUBE_UID}}" != "${{EXPECTED_KUBERNETES_CLUSTER_UID}}" ]]; then
  printf '%s\n' 'Kubernetes cluster UID does not match this enrollment bundle; no resources changed.' >&2; exit 2
fi
get_optional() {{
  "${{KUBECTL[@]}}" "$@" --ignore-not-found 2>/dev/null
}}
if ! NAMESPACE_UID="$(get_optional get namespace kordex-system -o jsonpath='{{.metadata.uid}}')"; then
  printf '%s\\n' 'Could not verify existing Kordex namespace ownership; no resources changed.' >&2; exit 2
fi
if [[ -n "${{NAMESPACE_UID}}" ]]; then
  if ! NS_REGISTRATION="$(get_optional get namespace kordex-system -o jsonpath='{{.metadata.labels.kordex\\.io/registration-id}}')" || \\
     ! NS_CLUSTER_UID="$(get_optional get namespace kordex-system -o jsonpath='{{.metadata.labels.kordex\\.io/kubernetes-cluster-uid}}')" || \\
     ! AGENT_REGISTRATION="$(get_optional -n kordex-system get configmap kordex-agent-settings -o jsonpath='{{.data.clusterID}}')" || \\
     ! OPERATOR_REGISTRATION="$(get_optional -n kordex-system get configmap kordex-operator-settings -o jsonpath='{{.data.registrationID}}')" || \\
     ! CONNECTION_HOLDER="$(get_optional -n kordex-system get lease kordex-hub-connection -o jsonpath='{{.spec.holderIdentity}}')"; then
    printf '%s\\n' 'Could not verify existing Kordex workload ownership; no resources changed.' >&2; exit 2
  fi
  for owner in "${{NS_REGISTRATION}}" "${{AGENT_REGISTRATION}}" "${{OPERATOR_REGISTRATION}}" "${{CONNECTION_HOLDER}}"; do
    if [[ -n "${{owner}}" && "${{owner}}" != "${{CLUSTER_ID}}" ]]; then
      printf '%s\n' 'Existing Kordex namespace or deployment belongs to another registration; no resources changed.' >&2; exit 2
    fi
  done
  if [[ -n "${{NS_CLUSTER_UID}}" && "${{NS_CLUSTER_UID}}" != "${{EXPECTED_KUBERNETES_CLUSTER_UID}}" ]]; then
    printf '%s\n' 'Existing Kordex namespace belongs to another Kubernetes cluster; no resources changed.' >&2; exit 2
  fi
  if [[ -z "${{NS_REGISTRATION}}" && -z "${{AGENT_REGISTRATION}}" && -z "${{OPERATOR_REGISTRATION}}" && -z "${{CONNECTION_HOLDER}}" ]]; then
    printf '%s\n' 'Existing kordex-system ownership is unverified; inspect it before onboarding; no resources changed.' >&2; exit 2
  fi
fi

TMP_TOKEN="$(mktemp)"
trap 'rm -f "${{TMP_TOKEN}}"' EXIT
if [[ -n "${{TOKEN_INPUT_FILE}}" ]]; then
  cp "${{TOKEN_INPUT_FILE}}" "${{TMP_TOKEN}}"
else
  read -r -s -p "One-time enrollment token for ${{CLUSTER_NAME}}: " KORDEX_TOKEN
  printf '\\n'
  printf '%s' "${{KORDEX_TOKEN}}" > "${{TMP_TOKEN}}"
  unset KORDEX_TOKEN
fi

"${{KUBECTL[@]}}" create namespace kordex-system --dry-run=client -o yaml | "${{KUBECTL[@]}}" apply -f -
"${{KUBECTL[@]}}" label namespace kordex-system "kordex.io/registration-id=${{CLUSTER_ID}}" "kordex.io/kubernetes-cluster-uid=${{EXPECTED_KUBERNETES_CLUSTER_UID}}" --overwrite

"${{KUBECTL[@]}}" -n kordex-system create secret generic "${{CA_SECRET_NAME}}" \\
  --from-file=ca.crt="${{CA_BUNDLE}}" \\
  --dry-run=client -o yaml | "${{KUBECTL[@]}}" apply -f -

"${{KUBECTL[@]}}" -n kordex-system create secret tls "${{CLIENT_CERT_SECRET_NAME}}" \\
  --cert="${{CLIENT_TLS_CERT}}" \\
  --key="${{CLIENT_TLS_KEY}}" \\
  --dry-run=client -o yaml | "${{KUBECTL[@]}}" apply -f -

"${{KUBECTL[@]}}" -n kordex-system create secret generic kordex-enrollment \\
  --from-file=token="${{TMP_TOKEN}}" \\
  --dry-run=client -o yaml | "${{KUBECTL[@]}}" apply -f -
rm -f "${{TMP_TOKEN}}"
trap - EXIT

printf 'Secret material provisioned for %s (%s).\\n' "${{CLUSTER_NAME}}" "${{CLUSTER_ID}}"
printf 'Next: deploy kordex-agent with agent-helm-values.yaml and kordex-operator with operator-helm-values.yaml.\\n'
"""
    _atomic_write(output_dir / "bootstrap-remote-site.sh", bootstrap_sh, mode=0o700)

    if offline_oci_dir:
        q_oci_dir = shlex.quote(offline_oci_dir)
        oci_sh = f"""#!/usr/bin/env bash
set -euo pipefail
OCI_DIR={q_oci_dir}
test -d "${{OCI_DIR}}"
for archive in "${{OCI_DIR}}"/*.tar; do
  test -f "${{archive}}"
  printf 'Importing %s into containerd (k8s.io namespace)...\\n' "${{archive}}"
  ctr -n k8s.io images import "${{archive}}"
done
"""
        _atomic_write(output_dir / "import-offline-oci.sh", oci_sh, mode=0o700)

    _write_sha256sums(output_dir)
    return metadata


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kordex-remote-onboard",
        description="Generate an isolated remote multi-site KORDEX onboarding bundle.",
    )
    p.add_argument("--output-dir", required=True, type=Path)
    p.add_argument("--cluster-id", required=True)
    p.add_argument("--kube-context", required=True, help="Exact target kubectl context name recorded in the bundle")
    p.add_argument("--expected-kubernetes-cluster-uid", required=True, help="Verified kube-system namespace UID for the target cluster")
    p.add_argument("--cluster-name", required=True)
    p.add_argument("--site-name", required=True)
    p.add_argument("--environment", default="production", choices=VALID_ENVIRONMENTS)
    p.add_argument("--hub-relay-url", required=True)
    p.add_argument("--agent-image", required=True)
    p.add_argument("--operator-image", required=True)
    p.add_argument("--transport", default="private-routed", choices=VALID_TRANSPORTS)
    p.add_argument("--ca-secret-name", default="kordex-hub-ca")
    p.add_argument("--client-cert-secret-name", default="kordex-agent-mtls-client")
    p.add_argument("--hub-public-keys-configmap", default="kordex-hub-public-keys")
    p.add_argument("--mtls-server-name", default=None)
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
            kube_context=args.kube_context,
            expected_kubernetes_cluster_uid=args.expected_kubernetes_cluster_uid,
            cluster_name=args.cluster_name,
            site_name=args.site_name,
            environment=args.environment,
            hub_relay_url=args.hub_relay_url,
            agent_image=args.agent_image,
            operator_image=args.operator_image,
            transport=args.transport,
            ca_secret_name=args.ca_secret_name,
            client_cert_secret_name=args.client_cert_secret_name,
            hub_public_keys_configmap=args.hub_public_keys_configmap,
            mtls_server_name=args.mtls_server_name,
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
