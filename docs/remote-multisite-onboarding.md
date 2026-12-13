# KORDEX Remote Multi-Site Cluster Onboarding

KORDEX supports onboarding remote Kubernetes clusters (including 3-node control
planes with VM workers on separate networks) to a single Hub without deploying
another Hub, exposing the remote Kubernetes API inbound, sharing a CNI or pod
network, requiring a public IP, or requiring Cloudflare or a built-in VPN.

## Architecture

- **Hub runs anywhere** (local lab, private datacenter, or cloud).
- **Remote Agent initiates outbound authenticated relay connectivity** to the Hub.
- **Overlapping pod/service CIDRs** (e.g., `10.244.0.0/16`, `10.96.0.0/12`) are
  fully supported because no cross-cluster pod routing is required.
- **Unique cluster identity per site:** each cluster gets its own registration
  UUID, single-use enrollment token, and Ed25519 agent identity.

## Supported Transport Profiles

| Profile | Use Case | Notes |
|---|---|---|
| `private-routed` | Corporate WAN / routed private RFC1918 network | Preferred production path |
| `site-to-site-vpn` | Existing IPsec / enterprise VPN gateway | Customer-managed VPN |
| `wireguard` | Lightweight encrypted site-to-site tunnel | Customer-managed WireGuard |
| `ssh-lab-tunnel` | Temporary SSH port-forward for lab validation | Laboratory use only; not for production |

## 8-Step Customer Onboarding Workflow

1. **Register the remote cluster** in the Hub dashboard (`/settings/admin`) under its distinct Site and Fleet.
2. **Generate the site-isolated onboarding bundle** (pass `--known-cluster-id` for existing clusters to enforce zero identity reuse):
   ```bash
   ./scripts/kordex-remote-onboard \
     --output-dir ./site-remote-01 \
     --cluster-id <NEW_CLUSTER_UUID> \
     --cluster-name remote-ha-01 \
     --site-name remote-dc-01 \
     --environment production \
     --hub-relay-url https://relay.kordex.internal:8443 \
     --agent-image registry.internal:5000/kordex/kordex-agent@sha256:<DIGEST> \
     --operator-image registry.internal:5000/kordex/kordex-operator@sha256:<DIGEST> \
     --transport wireguard \
     --control-plane-nodes 3 \
     --worker-nodes 4
   ```
   For disconnected sites without registry reachability, add `--offline-oci-dir /path/to/oci-tars`.
3. **Establish the customer-provided private network path** to the Hub relay endpoint.
4. **Run preflight** (`./scripts/kordex-install-preflight live --registry-url ...`) to verify DNS, TLS, and CA trust.
5. **Provision secret material** on the remote cluster using `./site-remote-01/bootstrap-remote-site.sh` (prompts for the single-use enrollment token; never writes tokens into manifests).
6. **Deploy Agent and Operator** using the generated `helm-values.yaml` or `agent-settings.patch.yaml`.
7. **Verify inventory in the Dashboard** (`/fleet`, `/fleet/clusters/<id>`): confirm site, control-plane vs worker nodes, health, and CNI/CSI hints.
8. **Review maintenance readiness** before creating any campaign.
