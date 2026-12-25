# Optional outbound HTTP proxy

KORDEX works without a proxy. Configure this only when the site's egress policy
requires one. The configuration uses the standard `HTTP_PROXY`, `HTTPS_PROXY`,
and `NO_PROXY` environment variables; it does not add a proxy service.

## Kubernetes deployments

Create an `kordex-outbound-proxy` Secret in each workload namespace that needs
the proxy. It contains keys `http-proxy`, `https-proxy`, and `no-proxy`. Use an
empty value for an unused proxy scheme, but include all three keys. Put proxy
credentials only in the Secret and provision it through the site's secret
manager. Do not commit credentials or place authenticated URLs in Helm values.

For Helm, set `proxy.secretName: kordex-outbound-proxy` in the control-plane,
Agent, and Operator charts. Once `secretName` is set, missing Secret keys block
Pod startup instead of silently falling back to direct egress. Leave
`proxy.secretName` empty for direct connections.

For Kustomize, include the matching opt-in components in the deployment
overlay:

- Hub: `hub/components/outbound-proxy` for API and scheduler.
- Managed cluster: `components/agent-outbound-proxy` and
  `components/operator-outbound-proxy` for the Agent and Operator.

Create the Secret in the corresponding namespace before applying an overlay
that includes those components. The Dashboard has its own optional proxy
settings; use the same Secret keys and namespace-local Secret copy. Do not
change the Dashboard implementation in this repository; its owner-maintained
chart and Kustomize contract is tracked separately.

Set `NO_PROXY` for destinations that must remain direct in the customer's
network, including the actual Kubernetes API, KORDEX Hub and private relay
names, cluster Service DNS suffixes, and any private identity provider that
must not traverse the egress proxy. Include only the domains and CIDRs used by
that environment; KORDEX cannot infer a customer's Service, Pod, or control
plane ranges. Confirm the chosen values against the deployed runtime's
`NO_PROXY` parser.

## Connection boundaries

| Connection | Proxy behavior |
| --- | --- |
| Hub OIDC discovery and key retrieval | Standard Go HTTP transport honors `HTTPS_PROXY`; issuer HTTPS, hostname, and certificate validation remain required. |
| Agent outbound Hub/API request | Standard Go HTTP transport honors `HTTPS_PROXY`; mTLS and server verification remain enabled. Add private Hub/relay destinations to `NO_PROXY` when they must be reached directly. |
| Operator GKE API and HTTPS telemetry | Standard Go HTTP transports honor proxy variables. Proxy settings do not enable or authorize provider operations. |
| Operator to Kubernetes API | Pinned client-go v0.37.2 uses `http.ProxyFromEnvironment` when no proxy function is explicitly configured. Keep the in-cluster API endpoint and service networks in `NO_PROXY`; proxy settings do not grant extra Kubernetes permissions. |
| GKE workload-identity metadata token | Deliberately direct to the link-local metadata endpoint; it must not be sent to an egress proxy. |
| Agent relay's internal API upstream | Deliberately direct; relay forwarding preserves its authenticated TLS/mTLS connection semantics. |
| Trust-state, recovery signer, and replay-registry witness | Their current pinned-root mTLS transports deliberately bypass environment proxies. |
| Browser-to-identity-provider traffic | Uses the user's browser and network configuration, not the server-side proxy variables in KORDEX Pods. Dashboard server-side OIDC discovery/logout follows the Dashboard deployment's own proxy configuration. |
| PostgreSQL | PostgreSQL traffic is not HTTP proxy traffic. Configure database networking separately. |
| Identity provider and other supporting services | Their own outbound HTTP, database, and DNS traffic must be configured in those services' deployments; KORDEX Pod proxy variables do not configure a customer-managed IdP. |
| Kubernetes image pulls | Performed by the node/container runtime, outside KORDEX process proxy settings. Configure the cluster runtime separately. |

The Quickstart integration harness sets `NO_PROXY=*` for selected local fixture
subprocesses so inherited workstation proxy settings cannot capture localhost
test traffic. That is test isolation, not the customer deployment default.

## Enterprise certificate authorities

Proxying does not disable TLS verification. If the site's forward proxy
terminates TLS, install the site's approved CA using the existing private-CA
configuration. The Hub's Go `SSL_CERT_FILE` replaces its root set, so its bundle
must contain every public and private root that process needs. The Agent's
`KORDEX_CA_FILE` adds its management CA to its regular trust roots; explicit
mTLS mode uses its configured CA bundle. Node Dashboard trust uses
`NODE_EXTRA_CA_CERTS`, which adds roots to Node's defaults. Operator Rook metrics
use their separate configured CA. Never use insecure TLS flags or omit hostname
verification.

For restricted egress, allow the exact proxy destination in NetworkPolicy and
firewall rules and preserve direct access only for documented `NO_PROXY`
destinations. Proxy or CA configuration errors must be fixed at deployment;
KORDEX does not silently disable verification or retry through an alternate
direct route.
