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
   KUBECONFIG=/secure/path/to/remote.kubeconfig
   KUBE_CONTEXT=remote-context
   TARGET_KUBE_UID="$(kubectl --kubeconfig "$KUBECONFIG" --context "$KUBE_CONTEXT" get namespace kube-system -o jsonpath='{.metadata.uid}')"
   ./scripts/kordex-remote-onboard \
     --output-dir ./site-remote-01 \
     --cluster-id <NEW_CLUSTER_UUID> \
     --kube-context "$KUBE_CONTEXT" \
     --expected-kubernetes-cluster-uid "$TARGET_KUBE_UID" \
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
   The generated bootstrap requires `KORDEX_KUBECONFIG` and
   `KORDEX_KUBE_CONTEXT`, verifies the explicit context and `kube-system`
   namespace UID against the bundle, then checks existing `kordex-system`
   registration/Lease ownership before mutation. A context or identity mismatch,
   or an inability to read existing ownership, stops before cluster changes.
   For disconnected sites without registry reachability, add `--offline-oci-dir /path/to/oci-tars`.
3. **Establish the customer-provided private network path** to the Hub relay endpoint.
4. **Run the packaged preflight** (`kordex-install-preflight live --registry-url ...`) to verify DNS, TLS, and CA trust. The tool is shipped in the customer tooling bundle; it does not require a source checkout.
5. **Prepare private mTLS inputs** from the customer's PKI: a relay CA bundle, a client certificate bound to this cluster identity, and its private key. Keep these files outside the onboarding bundle and protect them with customer-approved permissions. Set `KORDEX_KUBECONFIG` and `KORDEX_KUBE_CONTEXT` to the exact target recorded in the bundle. The generated bootstrap script also requires readable paths in `KORDEX_CA_BUNDLE`, `KORDEX_CLIENT_TLS_CERT`, and `KORDEX_CLIENT_TLS_KEY` before it makes any cluster changes or prompts for the one-time enrollment token.
6. **Provision the Agent and Operator prerequisites.** Set the operator chart's `registrationRecoveryAdmission.enabled=true`; provision its admission TLS Secret and the Hub public-key ConfigMap through the documented operator installation procedure. The generated `operator-helm-values.yaml` enables this admission path but does not contain private signing keys or admission credentials. Provision the private registry `imagePullSecret` in `kordex-system` when the registry requires authentication. Then install the Agent with `agent-helm-values.yaml` and the Operator with `operator-helm-values.yaml`. The generated `kustomization.yaml` only builds the agent settings ConfigMap; it is not a complete Agent/Operator installer.
7. **Verify inventory in the Dashboard** (`/fleet`, `/fleet/clusters/<id>`): confirm site, control-plane vs worker nodes, health, and CNI/CSI hints.
8. **Review maintenance readiness** before creating any campaign.

The generated bundle's Helm values are separate files: `agent-helm-values.yaml`
and `operator-helm-values.yaml`. Do not use legacy names such as
`helm-values.yaml` or `agent-settings.patch.yaml`. Follow the package's recorded
image digests and the chart installation documentation; do not source SQL,
credentials, or helper scripts from a developer workspace.
