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
Pod startup. The Hub, Agent, and Operator also set
`KORDEX_PROXY_REQUIRED=true`: if a request needs a proxy for its URL scheme and
the corresponding Secret value is empty or unusable, Go returns a sanitized
routing error instead of silently connecting directly. This is checked when
that request is made, so validate both scheme-specific proxy values for the
destinations the deployment uses. Leave `proxy.secretName` empty for direct
connections.

For Kustomize, include the matching opt-in components in the deployment
overlay:

- Hub: `hub/components/outbound-proxy` for API and scheduler.
- Managed cluster: `components/agent-outbound-proxy` and
  `components/operator-outbound-proxy` for the Agent and Operator.
- Dashboard: `hub/components/dashboard-outbound-proxy`.

Create the Secret in the corresponding namespace before applying an overlay
that includes those components. For Helm, set `proxy.secretName` in each
workload chart. The Dashboard Helm chart and Kustomize component use this same
namespace-local Secret contract and require the `http-proxy`, `https-proxy`,
and `no-proxy` keys when enabled. Missing Secrets or keys block Pod startup;
an existing but empty scheme value fails closed for a request that is not
matched by `NO_PROXY`. Leave the proxy setting unset for ordinary direct
deployments. The Dashboard uses Node/Undici and checks uppercase variables
first; list loopback destinations in `NO_PROXY` explicitly. When Dashboard
NetworkPolicy egress is enabled, allow the configured proxy peer and port.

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
| Hub OIDC discovery and key retrieval | Go HTTP transport honors `HTTPS_PROXY`; issuer HTTPS, hostname, and certificate validation remain required. With the required-proxy contract enabled, an empty selected proxy fails the request instead of falling back to direct egress. |
| Agent outbound Hub/API request | Go HTTP transport honors `HTTPS_PROXY`; mTLS and server verification remain enabled. Add private Hub/relay destinations to `NO_PROXY` when they must be reached directly. |
| Operator GKE API and HTTPS telemetry | Standard Go HTTP transports honor proxy variables. Proxy settings do not enable or authorize provider operations. |
| Operator to Kubernetes API | Pinned client-go v0.37.2 uses Go proxy matching. When the proxy contract is enabled, the same required-proxy guard is installed on its Kubernetes client. Keep the in-cluster API endpoint and service networks in `NO_PROXY`; proxy settings do not grant extra Kubernetes permissions. |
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

## Runtime differences

Go's `httpproxy` parser prefers a non-empty lowercase variable over its
uppercase counterpart when both are present. Go also bypasses proxies for
`localhost` and loopback IPs even if they are absent from `NO_PROXY`. The
Dashboard's Node/Undici configuration checks uppercase proxy variables first
and requires loopback destinations to be listed in `NO_PROXY`. Both runtimes
select the proxy for the request's scheme; an HTTPS request does not fall back
to `HTTP_PROXY`. The charts inject only uppercase variables from the shared
Secret, avoiding case-precedence differences in normal deployments. Use
explicit `NO_PROXY` entries for every intended direct route and keep the
Dashboard's Secret contract aligned with the Hub, Agent, and Operator.

The `KORDEX_PROXY_REQUIRED` guard applies to the standard Go HTTP transport and
the Agent/Operator Kubernetes API clients. It does not override deliberately
direct transports: GKE metadata access, the Agent's pinned-address
connectivity diagnostic, relay-internal forwarding, and pinned-root trust-state
or recovery-witness mTLS remain direct. Those paths retain their existing
destination and certificate checks; proxy environment variables do not widen
their trust roots.

## Enterprise certificate authorities

Proxying does not disable TLS verification. If the site's forward proxy
terminates TLS, install the site's approved CA using the existing private-CA
configuration. The Hub's Go `SSL_CERT_FILE` replaces its root set, so its bundle
must contain every public and private root that process needs; additive Hub CA
configuration is not currently provided. Node's `NODE_EXTRA_CA_CERTS` is
additive to Node's default roots. The Agent's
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
