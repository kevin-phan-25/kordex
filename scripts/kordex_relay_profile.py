#!/usr/bin/env python3
"""KORDEX Portable Private Relay Exposure Profile Generator & Validator.

Replaces temporary host-bound systemd port-forward workarounds with supported,
vendor-neutral Kubernetes relay exposure profiles that preserve end-to-end TLS
and mTLS client-certificate authentication:

  - loadbalancer            : Private Service type=LoadBalancer (L4 passthrough)
  - nodeport                : Private Service type=NodePort (30000-32767)
  - gateway-tls-passthrough : Gateway API TLSRoute (mode=Passthrough)
  - ingress-tls-passthrough : Ingress with explicit TLS passthrough annotation

Refuses any profile that silently terminates client mTLS at an intermediary.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VALID_PROFILES = (
    "loadbalancer",
    "nodeport",
    "gateway-tls-passthrough",
    "ingress-tls-passthrough",
)
HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class RelayProfileError(ValueError):
    pass


def validate_hostname(hostname: str) -> str:
    h = hostname.strip().lower()
    if not h:
        raise RelayProfileError("relay hostname must not be empty")
    is_ip = False
    try:
        ipaddress.ip_address(h)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        raise RelayProfileError("relay hostname must be a stable DNS name, not a raw IP address")
    if not HOSTNAME_RE.match(h):
        raise RelayProfileError(f"invalid relay DNS hostname: {hostname!r}")
    return h


def inspect_cert_san_and_expiry(cert_path: Path, expected_hostname: str) -> Tuple[bool, List[str]]:
    """Verify certificate is not expired and its SANs cover expected_hostname."""
    errors: List[str] = []
    if not cert_path.is_file():
        return False, [f"certificate file not found: {cert_path}"]
    proc = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-enddate", "-ext", "subjectAltName"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        return False, [f"openssl failed: {proc.stderr.strip()}"]
    out = proc.stdout

    # Check expiry
    m = re.search(r"notAfter=(.+)", out)
    if not m:
        errors.append("could not parse certificate notAfter date")
    else:
        raw_date = m.group(1).strip()
        parsed_dt = None
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                parsed_dt = datetime.datetime.strptime(raw_date, fmt).replace(tzinfo=datetime.timezone.utc)
                break
            except ValueError:
                continue
        if parsed_dt is None:
            errors.append(f"unrecognized notAfter format: {raw_date}")
        elif parsed_dt <= datetime.datetime.now(datetime.timezone.utc):
            errors.append(f"certificate expired at {parsed_dt.isoformat()}")

    # Check SAN DNS entries
    dns_sans = [s.strip().lower() for s in re.findall(r"DNS:([^,\s]+)", out)]
    want = expected_hostname.strip().lower()
    matched = False
    for san in dns_sans:
        if san == want:
            matched = True
            break
        if san.startswith("*.") and want.endswith(san[1:]) and want.count(".") == san.count("."):
            matched = True
            break
    if not matched:
        errors.append(f"certificate SANs {dns_sans} do not match relay hostname {want}")

    return len(errors) == 0, errors


def render_relay_manifests(
    profile: str,
    hostname: str,
    namespace: str = "kordex-system",
    service_name: str = "kordex-agent-relay",
    service_port: int = 443,
    target_port: int = 8443,
    node_port: Optional[int] = None,
    gateway_name: str = "kordex-relay-gateway",
    ingress_class: str = "nginx",
    terminate_tls_at_proxy: bool = False,
) -> str:
    if profile not in VALID_PROFILES:
        raise RelayProfileError(f"unsupported profile {profile!r}; expected one of {VALID_PROFILES}")
    if terminate_tls_at_proxy:
        raise RelayProfileError(
            "TLS termination at an intermediary is refused because KORDEX relay requires end-to-end mTLS passthrough"
        )
    host = validate_hostname(hostname)
    if not (1 <= service_port <= 65535 and 1 <= target_port <= 65535):
        raise RelayProfileError("service_port and target_port must be in 1..65535")

    docs: List[str] = []

    if profile == "loadbalancer":
        docs.append(
            f"""apiVersion: v1
kind: Service
metadata:
  name: {service_name}
  namespace: {namespace}
  annotations:
    kordex.io/relay-hostname: "{host}"
    kordex.io/relay-profile: "loadbalancer"
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  selector:
    app.kubernetes.io/name: kordex-agent-relay
  ports:
    - name: relay-mtls
      protocol: TCP
      port: {service_port}
      targetPort: {target_port}"""
        )
    elif profile == "nodeport":
        np = node_port if node_port is not None else 32443
        if not (30000 <= np <= 32767):
            raise RelayProfileError(f"node_port must be in 30000..32767, got {np}")
        docs.append(
            f"""apiVersion: v1
kind: Service
metadata:
  name: {service_name}
  namespace: {namespace}
  annotations:
    kordex.io/relay-hostname: "{host}"
    kordex.io/relay-profile: "nodeport"
spec:
  type: NodePort
  externalTrafficPolicy: Local
  selector:
    app.kubernetes.io/name: kordex-agent-relay
  ports:
    - name: relay-mtls
      protocol: TCP
      port: {service_port}
      targetPort: {target_port}
      nodePort: {np}"""
        )
    elif profile == "gateway-tls-passthrough":
        docs.append(
            f"""apiVersion: v1
kind: Service
metadata:
  name: {service_name}
  namespace: {namespace}
  annotations:
    kordex.io/relay-hostname: "{host}"
    kordex.io/relay-profile: "gateway-tls-passthrough"
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: kordex-agent-relay
  ports:
    - name: relay-mtls
      protocol: TCP
      port: {service_port}
      targetPort: {target_port}"""
        )
        docs.append(
            f"""apiVersion: gateway.networking.k8s.io/v1alpha2
kind: TLSRoute
metadata:
  name: {service_name}-tls-passthrough
  namespace: {namespace}
spec:
  parentRefs:
    - name: {gateway_name}
  hostnames:
    - "{host}"
  rules:
    - backendRefs:
        - name: {service_name}
          port: {service_port}"""
        )
    elif profile == "ingress-tls-passthrough":
        docs.append(
            f"""apiVersion: v1
kind: Service
metadata:
  name: {service_name}
  namespace: {namespace}
  annotations:
    kordex.io/relay-hostname: "{host}"
    kordex.io/relay-profile: "ingress-tls-passthrough"
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: kordex-agent-relay
  ports:
    - name: relay-mtls
      protocol: TCP
      port: {service_port}
      targetPort: {target_port}"""
        )
        docs.append(
            f"""apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {service_name}-passthrough
  namespace: {namespace}
  annotations:
    nginx.ingress.kubernetes.io/ssl-passthrough: "true"
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
spec:
  ingressClassName: {ingress_class}
  rules:
    - host: "{host}"
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: {service_name}
                port:
                  number: {service_port}"""
        )

    # Always emit a matching NetworkPolicy allowing ingress to the relay targetPort
    docs.append(
        f"""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {service_name}-ingress
  namespace: {namespace}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: kordex-agent-relay
  policyTypes:
    - Ingress
  ingress:
    - ports:
        - protocol: TCP
          port: {target_port}"""
    )

    return "\n---\n".join(docs) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kordex-relay-profile",
        description="Render and validate portable private relay exposure manifests.",
    )
    p.add_argument("--profile", required=True, choices=VALID_PROFILES)
    p.add_argument("--hostname", required=True)
    p.add_argument("--namespace", default="kordex-system")
    p.add_argument("--service-name", default="kordex-agent-relay")
    p.add_argument("--service-port", type=int, default=443)
    p.add_argument("--target-port", type=int, default=8443)
    p.add_argument("--node-port", type=int, default=None)
    p.add_argument("--gateway-name", default="kordex-relay-gateway")
    p.add_argument("--ingress-class", default="nginx")
    p.add_argument("--cert", type=Path, default=None, help="Optional PEM certificate to validate SAN and expiry against --hostname")
    p.add_argument("--output", type=Path, default=None, help="Write manifests to file instead of stdout")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cert is not None:
            ok, errs = inspect_cert_san_and_expiry(args.cert, args.hostname)
            if not ok:
                for e in errs:
                    print(f"ERROR: {e}", file=sys.stderr)
                return 1
        rendered = render_relay_manifests(
            profile=args.profile,
            hostname=args.hostname,
            namespace=args.namespace,
            service_name=args.service_name,
            service_port=args.service_port,
            target_port=args.target_port,
            node_port=args.node_port,
            gateway_name=args.gateway_name,
            ingress_class=args.ingress_class,
        )
    except RelayProfileError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
