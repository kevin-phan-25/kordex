# KORDEX Portable Private Relay Connectivity

KORDEX agents establish outbound-only, mutually authenticated (mTLS) + Ed25519
signed connections to the Hub relay. Host-bound `systemd` port-forward loops are
suitable only for temporary local labs; production and multi-site deployments
must use one of the supported Kubernetes exposure profiles below.

## Supported Exposure Profiles

| Profile | Mechanism | Preserves End-to-End mTLS | Best For |
|---|---|---|---|
| `loadbalancer` | `Service` (`type: LoadBalancer`, `externalTrafficPolicy: Local`) | Yes (L4 TCP) | Cloud internal LBs, MetalLB, private datacenters |
| `nodeport` | `Service` (`type: NodePort`, `30000-32767`) | Yes (L4 TCP) | Bare-metal / private routed networks without an LB controller |
| `gateway-tls-passthrough` | Gateway API `TLSRoute` (`Passthrough`) | Yes (SNI passthrough) | Clusters running Envoy Gateway / Cilium Gateway / Contour |
| `ingress-tls-passthrough` | Ingress with `ssl-passthrough: "true"` | Yes (SNI passthrough) | Existing NGINX Ingress with `--enable-ssl-passthrough` |

> **Security invariant:** Intermediary HTTP/TLS termination is **refused**
> because terminating TLS at a proxy strips or alters client mTLS identity
> semantics.

## Generating & Validating Manifests

```bash
./scripts/kordex-relay-profile \
  --profile loadbalancer \
  --hostname relay.kordex.internal \
  --service-port 8443 \
  --target-port 8443 \
  --cert /path/to/relay.crt \
  --output relay-exposure.yaml
```

## Network Partition, Reconnect & Replay Guarantees

- **Stable DNS hostname + SAN validation:** `--cert` verifies both certificate
  expiration and exact/wildcard DNS SAN match before deployment.
- **Fail-closed during partitions:** if the Hub relay becomes unreachable, the
  local operator's connection Lease goes stale (`ManagementDisconnected`) and
  blocks new disruptive mutations without interrupting running workloads.
- **No unauthorized maintenance on reconnect:** signed maintenance permits carry
  bounded expiry, monotonic sequence/fencing generations, and single-use replay
  protection so duplicate delivery after reconnect cannot re-trigger maintenance.
