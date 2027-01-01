# Multi-Cluster Connectivity, Startup, and Troubleshooting Guide

This guide covers how to connect multiple heterogeneous Kubernetes clusters (bare metal, VMs, K3s, RKE2, kubeadm, GKE, EKS, AKS, or air-gapped networks) to **one authoritative KORDEX Hub**, keep them running reliably, transfer or recover registrations safely, and diagnose connectivity failures boundary by boundary.

> **Security & safety invariants:**
> - **One Hub per trust domain:** Managed clusters never need their own Dashboard, Management API, PostgreSQL database, scheduler, or identity provider.
> - **Outbound-only Agent connectivity:** Managed clusters initiate outbound mTLS connections to the Hub's Agent Relay. The Hub never requires inbound Kubernetes API credentials or inbound firewall openings into managed clusters.
> - **Observation is safe by default:** Unknown or stale cluster telemetry is never presented as healthy or clear. Local Operator safety checks, monotonic fencing, and signed authorizations remain authoritative.
> - **Never bypass identity or TLS:** Do not disable TLS verification, reuse expired/compromised keys, delete active registrations to "reset" them, or manually patch the `kordex-hub-connection` Lease.

---

## 1. Connectivity Architecture

```
Managed Cluster (kordex-system)                    Central KORDEX Hub (kordex-management)
┌─────────────────────────────────┐                ┌──────────────────────────────────────────┐
│ kordex-operator (local veto,    │                │ kordex-agent-relay (mTLS + SPIFFE/CN     │
│   Lease/fencing, admission)     │                │   mapping allowlist + route filter)      │
│                                 │  HTTPS + mTLS  │                  │                       │
│ kordex-agent (Ed25519 signed    ├───────────────►│                  ▼                       │
│   heartbeats, inventory, sync)  │  (outbound)    │ kordex-api (Ed25519 signature, fencing,  │
└─────────────────────────────────┘                │   RBAC, OIDC MFA) ──► PostgreSQL         │
                                                   │ kordex-dashboard  ──► OIDC IdP (Keycloak)│
                                                   └──────────────────────────────────────────┘
```

Every Agent request passes **three independent layers** before the Hub accepts it:
1. **Transport & Server TLS:** Outbound TCP/TLS to the Agent Relay endpoint; Agent verifies the Relay server certificate against its pinned `kordex-agent-mtls-ca` CA and expected server hostname (`KORDEX_MTLS_SERVER_NAME`).
2. **mTLS Client Certificate & Relay Mapping:** The Agent presents its cluster-unique client certificate (`kordex-agent-mtls-client`). The Agent Relay matches the certificate's SPIFFE SAN (or CN) against `mappings.json` (`kordex-agent-relay-mappings`):
   - Normal operation (`recoveryOnly: false`, `enabled: true`): `X-Kordex-Cluster` **must equal** `mapping.clusterId` (the cluster's **active `agent_identities.registration_id`**).
   - Recovery or Cross-Hub Transfer (`recoveryOnly: true`, `enabled: true`): `X-Kordex-Cluster` (the new candidate UUID) **must differ from** `mapping.clusterId` (the old registration ID), and only the recovery/transfer routes are permitted.
3. **KORDEX Application Identity & Fencing:** `kordex-api` verifies the Ed25519 request signature, active `registration_id`, non-revoked/non-expired key status, permanent `kube-system` UID, and monotonic `fencing_generation`.

---

## 2. Exact Steps to Get Everything Running

### Step A — Verify the Central Hub Is Healthy

Run against the **Hub** Kubernetes context (namespace `kordex-management`):

```bash
# 1. Confirm all Hub workloads are 1/1 (or 2/2) Ready
kubectl -n kordex-management get pods

# 2. Confirm Hub API readiness and Agent Relay Service endpoints
kubectl -n kordex-management get endpoints kordex-api kordex-agent-relay kordex-dashboard

# 3. Confirm PostgreSQL migrations and active cluster registrations
kubectl -n kordex-management exec kordex-postgres-0 -- \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c \
  "SELECT c.name, c.fencing_generation, c.last_heartbeat_at, c.observed_at,
          a.registration_id, a.revoked_at, a.expires_at
   FROM clusters c
   LEFT JOIN agent_identities a ON a.cluster_id = c.id AND a.revoked_at IS NULL
   ORDER BY c.name;"
```

Verify that:
- `kordex-postgres-0`, `kordex-api`, `kordex-scheduler`, `kordex-dashboard`, `kordex-agent-relay`, and your OIDC provider (e.g., `kordex-keycloak`) are `Ready`.
- The Dashboard HTTPS endpoint returns `HTTP 200` on `/login`, and OIDC login + recovery MFA step-up (`acr_values`) redirect cleanly to your IdP.

### Step B — Connect a New Managed Cluster (Read-Only Observer Default)

#### Option 1: Supported CLI Quickstart (`./tools/kordex connect`)

```bash
./tools/kordex connect \
  --context <managed-cluster-context> \
  --cluster-name <cluster-name> \
  --profile observer
```

#### Option 2: Standard Production / Private-Relay Onboarding

1. **Create the cluster record on the Hub:**
   - Open the Dashboard → **Clusters** → **Connect cluster** (or API `POST /v1/organizations/{orgId}/clusters`).
   - Record the permanent `clusterId` and generate a single-use enrollment token (`POST .../enrollment-tokens`).
2. **Provision per-cluster mTLS credentials and Relay mapping:**
   - Mint a unique client certificate for this cluster (e.g., SPIFFE SAN `spiffe://<trust-domain>/kordex/clusters/<clusterId>`). Never share client certificates across clusters.
   - Add the cluster entry to the Hub's `kordex-agent-relay-mappings` ConfigMap with `clusterId: <clusterId>`, `enabled: true`, `recoveryOnly: false`, and restart `deploy/kordex-agent-relay`.
3. **Install Operator & Agent on the managed cluster (`kordex-system`):**
   - Create `kordex-agent-mtls-ca`, `kordex-agent-mtls-client`, `kordex-enrollment`, and `kordex-hub-trust` (containing the Hub's Ed25519 public signing key).
   - Configure `kordex-agent-settings` (`controlPlaneURL`, `mtlsEnabled: "true"`, `mtlsServerName`, `clusterID`, `managedClusterID`, `maintenanceEnabled: "false"` for observe-only).
   - Deploy `kordex-operator` and `kordex-agent` (via Helm or Kustomize).
4. **Verify live connection:**
   - Run the end-to-end checks in [Section 6](#6-final-verification-checklist).

---

## 3. Connecting Clusters Across Different Network Topologies

Use an approved private connectivity profile rather than exposing the Hub API publicly.

| Topology | Recommended Transport | Key Configuration |
|---|---|---|
| **Same LAN / VPC / VPN / WireGuard / Tailscale** | Direct private routing to Hub Relay LoadBalancer/NodePort | Point `controlPlaneURL` at the Relay's private DNS name (`https://agent-relay.<domain>:<port>`); ensure `mtlsServerName` matches a DNS SAN in the Relay's server cert. |
| **Multi-site / Cloud-to-On-Prem (NAT or private subnet)** | Private VPN / interconnect / dedicated private tunnel to Hub Relay | Keep DNS split-horizon or `hostAliases` pointing `mtlsServerName` to the local tunnel/VIP endpoint; keep full TLS hostname & CA verification enabled. |
| **Air-gapped / Disconnected** | Local private registry + private internal Relay | Mirror digest-pinned OCI images to internal registry; configure `imagePullSecrets`; verify zero external DNS/CDN dependencies. |
| **Temporary Development Lab Only** | Supervised `kubectl port-forward` + SSH/IAP reverse tunnel | Never use unmanaged port-forwards for production. Supervise with TLS health checks and restart backoff; keep distinct from commercial profiles. |

### NetworkPolicy Checklist (Managed Cluster)

Ensure the `kordex-agent` Pod in `kordex-system` is allowed outbound egress to:
1. Cluster DNS (UDP/TCP `53`) to resolve `kube-dns` / `kubernetes.default` and the Relay hostname (unless using `hostAliases`).
2. Local Kubernetes API server (`443` / `6443`) for read-only inventory and `kordex-hub-connection` Lease renewal.
3. The Hub Agent Relay IP/CIDR and TCP port (e.g., `443`, `18447`, or `32445`).

---

## 4. Identity Recovery & Cross-Hub Transfer

### 4.1 Recovering an Expired or Compromised Agent Identity

Use **Identity Recovery** when the Hub reports `AgentIdentityExpired` or `AgentIdentityRevoked`. Never delete the cluster registration or re-enroll over an existing `kube-system` UID.

1. **Fix network transport first** (confirm the Agent reaches the Hub Relay before starting recovery).
2. **Stage `recoveryOnly: true` on the Hub Relay:**
   - Ensure the cluster's replacement mTLS mapping on the Hub has `clusterId: <old-active-registration-id>`, `enabled: true`, `recoveryOnly: true`, and restart `deploy/kordex-agent-relay`.
3. **Wait for fresh candidate evidence:**
   - The Agent submits fresh signed `POST /v1/agent/registration-recovery/evidence` automatically once it detects an expired/rejected identity.
4. **Authorize in the Dashboard:**
   - Open **Clusters → `<cluster>` → Recover expired identity** (`/recovery/identity?clusterId=<id>`).
   - Complete **Sign in with recovery verification** (fresh OIDC MFA).
   - Verify the cluster UID, replacement key fingerprint, fencing generation, and zero active operations, then **Start recovery review** and **Approve** (second administrator in `two_person` mode, or explicit audited `single_owner` mode in personal/dev environments).
5. **Cut over the Hub Relay mapping after `Applied`:**
   - Look up the cluster's **new active `registration_id`** on the Hub.
   - Update `kordex-agent-relay-mappings`: set `clusterId` to the **new `registration_id`** and flip `recoveryOnly: false`, then restart `deploy/kordex-agent-relay`.
   - Confirm `kordex-agent` reaches `1/1 Ready` and live heartbeats resume.

### 4.2 Transferring a Cluster Between Two Hubs

1. **Prerequisites on the managed cluster:**
   - Destination Hub's Ed25519 public key is present in `kordex-hub-trust` (so the local Operator trusts both Source and Destination Hubs).
   - Destination mTLS credentials (`kordex-transfer-mtls-ca`, `kordex-transfer-mtls-client`) and `KORDEX_TRANSFER_CONTROL_PLANE_URL` / `KORDEX_TRANSFER_MTLS_ENABLED=true` are configured on `kordex-agent`.
   - Zero active `NodeMaintenance` operations and zero maintenance-slot Lease reservations.
2. **Pre-stage Relay mappings:**
   - **Source Hub Relay:** `clusterId: <current-registration-id>`, `enabled: true`, `recoveryOnly: true`.
   - **Destination Hub Relay:** destination mTLS identity mapped with `clusterId: <current-registration-id>`, `enabled: true`, `recoveryOnly: true`.
3. **Stage fresh replacement candidate:**
   - Ensure the Agent has submitted fresh unconsumed `registration_recovery_evidence` to the Source Hub for `<current-registration-id>`.
4. **Source Hub (`/hub-transfer`):**
   - Click **Sign in with recovery verification** (fresh MFA).
   - Select the source cluster, paste the Destination Hub's 64-character hex signing key ID, click **Request source release** → **Approve source relinquishment**.
   - Wait for the managed cluster's local Operator to sign `operatorConsent` (auto-refreshes every 4s), then click **Copy signed package**.
5. **Destination Hub (`/hub-transfer`):**
   - Click **Sign in with recovery verification** (fresh MFA).
   - Paste the signed transfer package under **Import at the destination Hub**, select Fleet/Site/Name/Provider, click **Import transfer** → **Authorize destination**.
6. **Verify `Applied` and cut over Destination Relay:**
   - Wait for the local Operator to advance `fencing_generation` and transfer `kordex-hub-connection` Lease to `<new-registration-id>`, and for the Agent to post the receipt (`state = Applied`).
   - Update Destination Hub's `kordex-agent-relay-mappings`: set `clusterId` to `<new-registration-id>` and `recoveryOnly: false`, then restart `deploy/kordex-agent-relay`.
   - Retire or stop the former Source Hub authority; verify the old registration is rejected and the Destination Hub receives live heartbeats and fresh inventory.

---

## 5. 7-Boundary Multi-Cluster Troubleshooting Playbook

Always diagnose **from inside the managed cluster's network** in strict order from Boundary 1 to Boundary 7. Do not infer Pod network health from your laptop's `kubectl` or host `curl`.

### Boundary 1 — Managed Cluster Pod Health & Logs

```bash
kubectl -n kordex-system get pods -o wide
kubectl -n kordex-system logs deploy/kordex-agent --tail=40
kubectl -n kordex-system logs deploy/kordex-operator --tail=40
```

- Check for `ImagePullBackOff`, crash loops, missing Secrets/ConfigMaps, or leader-election contention.
- Note: An Agent awaiting recovery or Hub transfer stays `0/1 Running` until its Lease and Hub identity are active — check its JSON logs for the exact failing stage.

### Boundary 2 — Pod DNS Resolution & Routing

Run the Agent's built-in read-only connectivity check from inside the existing Agent Pod (supplying the approved private CIDR(s) for your Relay):

```bash
kubectl -n kordex-system exec deploy/kordex-agent -- \
  /kordex-agent connectivity-check \
  --allowed-cidr <relay-private-cidr>
```

If DNS or routing fails:
- Inspect `kordex-agent-settings` (`controlPlaneURL`, `mtlsServerName`) and `spec.template.spec.hostAliases` on `deploy/kordex-agent`.
- Inspect `kubectl -n kordex-system get networkpolicy` — verify egress is allowed to CoreDNS and the Relay IP/port.
- If using a node-local tunnel/forwarder, confirm cross-node firewalls allow the Agent Pod's node to reach the forwarder IP (or run the tunnel on the same node / via a ClusterIP/LoadBalancer Service).

### Boundary 3 — TCP & Server TLS Handshake

From the Agent's worker node (or a short-lived non-privileged diagnostic Pod):

```bash
openssl s_client -connect <relay-host>:<relay-port> -servername <mtlsServerName> </dev/null \
  | openssl x509 -noout -subject -issuer -ext subjectAltName -dates
```

- **Connection refused / timeout:** Relay Pod not Ready, Service endpoint missing, firewall/security-group drop, or stale lab port-forward/tunnel.
- **Certificate mismatch / untrusted CA:** Compare certificate SANs against `KORDEX_MTLS_SERVER_NAME` and verify `kordex-agent-mtls-ca` matches the Relay server CA.

### Boundary 4 — mTLS Client Identity & Relay Mapping

Check the Hub Relay logs and active `mappings.json`:

```bash
# On the Hub
kubectl -n kordex-management logs deploy/kordex-agent-relay --tail=40
kubectl -n kordex-management get cm kordex-agent-relay-mappings -o jsonpath='{.data.mappings\.json}'
```

Common Relay errors and exact fixes:

| Observed Error | Exact Cause | Fix |
|---|---|---|
| `tls: client didn't provide a certificate` | Probe or misconfigured Agent without mTLS client cert | Verify `KORDEX_MTLS_ENABLED=true` and `kordex-agent-mtls-client` Secret mount. |
| `agent_cluster_mapping_mismatch` / HTTP `403` | `X-Kordex-Cluster` does not match `mappings.json` rule | After recovery or transfer, update `mapping.clusterId` to the **new active `registration_id`**, set `recoveryOnly: false`, and restart `kordex-agent-relay`. |
| `HTTP 403` on `/v1/agent/identity` while `recoveryOnly: true` | Expected during recovery/transfer; blocks normal inventory if left enabled | Flip `recoveryOnly: false` and bind `clusterId` to the new `registration_id` once recovery/transfer is `Applied`. |
| `management transport unavailable` | Tunnel/forwarder/firewall down or stale `kubectl port-forward` | Verify Relay Service endpoint (`kubectl get endpoints kordex-agent-relay`), restart stale forwarder/tunnel, and re-test TLS handshake. |

### Boundary 5 — Hub API Authentication, Identity & OIDC Step-Up

Check `kordex-api` logs on the Hub:

```bash
kubectl -n kordex-management logs -l app.kubernetes.io/component=api --tail=40 \
  | grep -vE "healthz|readyz"
```

| Observed Error | Exact Cause | Fix |
|---|---|---|
| `AgentIdentityExpired` / `401` on `/v1/agent/identity` | Agent key expired offline beyond renewal window | Complete guided Identity Recovery (Section 4.1); never reuse expired keys. |
| `recovery_acr_mismatch` / `recent_strong_authentication_required` | Dashboard session lacks fresh MFA step-up matching `KORDEX_RECOVERY_REQUIRED_ACR` | Click **Sign in with recovery verification** and complete OTP; verify Keycloak ACR-to-LoA mapping matches `KORDEX_RECOVERY_REQUIRED_ACR`. |
| `recovery_evidence_unavailable` | No fresh unconsumed `registration_recovery_evidence` row for active `old_registration_id` | Verify Agent is reaching Relay (`recoveryOnly: true`) and submitting `POST /v1/agent/registration-recovery/evidence`. |
| `storage_unavailable` (`SQLSTATE P0001` on recovery) | Uncleaned `NodeMaintenance` CRs or active reservations blocking quiescence | Inspect `kubectl -n kordex-system get nodemaintenances` and slot Lease `kordex-maintenance-slot`; reconcile or clean terminal records before retrying. |

### Boundary 6 — Local Operator Lease, Fencing & Quiescence

Inspect the protected connection Lease and any active recovery/transfer CRs on the managed cluster (read-only):

```bash
kubectl -n kordex-system get lease kordex-hub-connection -o yaml
kubectl -n kordex-system get registrationrecoveries,registrationhubtransfers,nodemaintenances
```

Verify:
- `operations.kordex.local/cluster-uid` matches `kubectl get ns kube-system -o jsonpath='{.metadata.uid}'`.
- `operations.kordex.local/fencing-generation` matches the Hub database (`clusters.fencing_generation`).
- `spec.holderIdentity` matches the Hub's active non-revoked `agent_identities.registration_id`.
- **Never manually edit or delete `lease/kordex-hub-connection`.**

### Boundary 7 — Stale Telemetry vs Live Workload Health

- If a cluster is **Disconnected**, the Dashboard marks nodes, readiness, pod issues, and safety gates as **Unknown** — never trust stale snapshots as current health.
- On `/workloads`, **Unhealthy pods** includes both active-issue pods (**Needs attention (Current)**) and retained Kubernetes `phase=Failed` (e.g., evicted) pods. Switch to **All observed pods** with `Health: Unhealthy` to inspect retained `Failed` pods separately from live `CrashLoopBackOff` / `NotReady` / `StuckTerminating` pods.

---

## 6. Final Verification Checklist

A multi-cluster deployment is verified healthy only when **all** of the following pass:

- [ ] **Hub:** `kordex-postgres-0`, `kordex-api`, `kordex-scheduler`, `kordex-dashboard`, `kordex-agent-relay`, and OIDC IdP are all `Ready`.
- [ ] **Every Managed Cluster:** `kordex-agent` is `1/1 Running` (`inventory synchronized` in logs) and `kordex-operator` is `1/1 Running`.
- [ ] **Connection Lease:** `kordex-hub-connection` `holderIdentity` matches the Hub's active `registration_id`, `renewTime` is advancing, and `fencing-generation` matches the Hub database.
- [ ] **Dashboard Overview:** Shows `N / N Connected clusters`, `0 stale · 0 incomplete clusters`, fresh `Last report` timestamps (< 60s), and all expected Ready nodes.
- [ ] **Automatic Renewal:** Agent identities show `Valid` with `agent · key rotated` audit events occurring cleanly ahead of expiry.
- [ ] **Obsolete Credentials Rejected:** Retired or pre-transfer `registration_id`s are revoked and rejected by both the Relay and Management API.
