# Agent Helm deployment

## Private agent relay

The separate [`kordex-agent-relay`](kordex-agent-relay/) chart deploys the
customer-operated management-cluster relay. It requires a reviewed immutable
image digest, existing server TLS and client CA Secrets, explicit URI-SAN to
cluster mappings, and private source CIDRs observed by the enforcing CNI. The
chart creates a ClusterIP Service and narrow ingress/egress NetworkPolicy; it
does not create an Ingress, NodePort, LoadBalancer, Secrets, or RBAC. See
[`private-agent-relay-operations.md`](../../docs/private-agent-relay-operations.md)
for PKI, installation, verification, rotation, and rollback procedures. The
relay is not deployed and has no customer route or live qualification evidence.

For the customer-owned end-to-end installation and recovery rehearsal, see
[`customer-deployment-rehearsal.md`](../../docs/customer-deployment-rehearsal.md).
That procedure is a plan and has not been completed by an independent team.

For offline installation, use the packaged charts and OCI image bundle
described in [`air-gapped-deployment.md`](../../docs/air-gapped-deployment.md).
Every chart accepts `imagePullSecrets`; image repositories and tags can be
overridden to point at a private registry. Charts do not require cloud APIs.
Set the optional `image.digest` to a registry manifest digest to render an
immutable `repository@sha256:...` reference; it takes precedence over `tag`.
For production installs, pass the chart's `values-production.yaml` as well as
the deployment values. That profile makes a digest mandatory and Helm rejects
tag-only or malformed image references. Supply the digest from the reviewed
release artifact for each chart; this profile does not verify OCI signatures,
provenance, or SBOMs. An optional standalone Kyverno policy is documented at
`deployments/policies/kyverno/README.md`; it requires a separately installed
Kyverno controller and is not installed by the charts.

Build/publish agent/Dockerfile to your registry first. Register a site, fleet and cluster through the management API, then issue a ten-minute enrollment token.

The agent chart bootstraps the empty `kordex-hub-connection` Lease as a
retained pre-install hook only when the live cluster does not already contain
it. The identity Secret uses the same one-time hook pattern. Neither resource
is part of the release's ordinary manifest, so Helm upgrades, native rollbacks
between releases created with this chart version, and uninstall do not replay
or remove runtime state. Normal `helm install` and `helm upgrade` therefore
require a live Kubernetes connection so Helm's `lookup` can see existing
state. Client-side `helm template` and GitOps renderers cannot see the cluster;
for those workflows, create the empty Lease once with
`kubectl create -f deployments/kustomize/bootstrap/connection-lease.yaml`, then
create and seed the identity Secret with the documented Kustomize bootstrap
steps. Set both `connectionLeaseBootstrap.enabled=false` and
`identitySecretBootstrap.enabled=false` in the Helm values used by the
renderer. Do not apply either bootstrap manifest again or delete/recreate the
Lease or Secret.

For installations created before this hook-based ownership model, do not use
native `helm rollback` to a revision whose stored manifest contains the
bootstrap Lease or identity Secret. Its stored manifest can replay installer
state over the runtime-owned resource. Roll back to that package by running
`helm upgrade` with the saved chart package and previously approved image
digest; live `lookup` omits the existing retained state resources. Native
rollback is supported between revisions created with the hook-based chart.

Create a separate enrollment Secret using your normal secret delivery system. Install the operator chart first so it creates the dedicated operations-ledger namespace, then confirm `kubectl get namespace kordex-operations-ledger` succeeds before installing the agent. This namespace is required for the agent's narrowly scoped, read-only registration-recovery check even when maintenance is disabled. For a local lab, put the token in a mode-0600 file and run:

```sh
kubectl create namespace kordex-system
kubectl -n kordex-system create secret generic kordex-enrollment --from-file=token=/path/to/token-file
helm upgrade --install kordex deployments/helm/kordex-agent \
  --namespace kordex-system \
  -f deployments/helm/kordex-agent/values-production.yaml \
  --set controlPlaneURL=https://your-management-host \
  --set clusterID=YOUR_REGISTERED_CLUSTER_UUID \
  --set enrollmentSecretName=kordex-enrollment \
  --set image.repository=YOUR_REGISTRY/kordex-agent \
  --set-string image.digest=sha256:REPLACE_WITH_REVIEWED_64_HEX_DIGEST
```

The URL must use HTTPS. For a private management CA, create a Secret with key ca.crt and set caSecretName. No token or private key belongs in values files or image layers.

The chart keeps the identity Secret on uninstall and leaves existing runtime data outside the rendered manifest on upgrade. The Helm deployer needs permission to read that Secret because the chart uses `lookup`; the agent itself has name-scoped `get` and `patch` API access only for its identity Secret and no Secret list/watch access. This API read avoids starting from kubelet-projected bytes that may lag the current Secret after an agent restart; state changes still use an atomic JSON Patch test/replace. Historical 0.2.0 Helm release storage may include copied identity data and remains sensitive. 0.3.0 does not render existing private identity data. Never replace the identity Secret or change a release name casually. Explicit identity loss/expiry recovery requires administrator revocation and new enrollment. The spent enrollment Secret can be replaced with an empty token after successful enrollment; keep the named Secret present for the pod volume.

This agent chart never grants node patch or eviction by default. It retains `NodeMaintenance` get/list and signed `RegistrationRecovery` get/list/create permissions needed to observe operation history and submit recovery requests. Recovery objects do not transfer the protected connection Lease: the operator and fail-closed admission webhook validate the signed two-person authorization and local safety evidence. The agent chart always grants `get` on only the named `kordex-maintenance-cluster-slot` Lease in the dedicated operations-ledger namespace; this read-only check remains available when maintenance is disabled and does not authorize recovery or transfer. The ledger namespace is provisioned by the operator chart and must exist before installing the agent chart. Maintenance-only `NodeMaintenance` create/patch, `MaintenancePolicy` read, and operator-capability Lease read are granted only when `maintenance.enabled=true`. Install the operator, its fail-closed admission webhook, and public trust ConfigMap before enabling maintenance. No host mounts or privileged containers are installed. Pod security is nonroot with a read-only root filesystem, dropped capabilities and a default seccomp profile. The agent and operator charts each have a default-off `networkPolicy.egress.enabled` policy. When enabled, `networkPolicy.egress.rules` must enumerate every required destination peer and numeric TCP/UDP port; empty rules, all-address CIDRs, empty selectors, and invalid ports are rejected. Include DNS, the cluster API endpoint, the agent's hub endpoint, and for the operator any configured etcd, Rook metrics, or cloud provider endpoints. The operator's ephemeral Ansible Job retains its separate target-IP-and-port-22 policy. NetworkPolicy depends on the API endpoint/DNS/CNI topology and must be validated against the deployment's complete additive policy set.

To disable maintenance on an existing Helm installation, first stop new
dispatch and wait for active operations to reach verified terminal state and
release reservations. Run `helm upgrade --install` for the same release with
the same values and `maintenance.enabled=false`. Helm updates the agent Role
to remove NodeMaintenance writes, policy reads, and capability-Lease access;
the separately rendered recovery-ledger Role remains. Do not manually delete
that recovery Role or use broad prune operations. Verify the agent is denied
NodeMaintenance create/patch and allowed only the named recovery-Lease get
before resuming supported workflows.

On-demand pod logs are separately opt-in: set `logs.enabled=true` on the agent chart. This grants only `get` on pods and pods/log; the default remains disabled and no shell or exec permission is added. Kordex requires an operator/admin user request, verifies the pod UID and container at the spoke, bounds output and expires the transient response. It does not collect or retain logs as inventory.

The operator chart requires Kubernetes 1.30 or newer and a fail-closed admission endpoint for the exact `kordex-hub-connection` Lease. Before installation, provision `registrationRecoveryAdmission.tlsSecretName` (default `kordex-operator-admission`) with `ca.crt`, `tls.crt`, and `tls.key`. The serving certificate must cover `<release>-operator-admission.<namespace>.svc`; its CA must match the PEM passed through `registrationRecoveryAdmission.caBundle`. The configured `agentServiceAccount` must exactly match the independently installed agent chart's ServiceAccount (default `kordex-agent`). For example:

Registration recovery and terminal maintenance safety receipts require a dedicated local Ed25519 PKCS#8 signing key. Provision its private PEM as the `registrationRecoverySigningKey.secretName` Secret (key `private.pem` by default) before installing the operator. Register only its public PEM through the authenticated `PUT /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key` endpoint as an organization administrator, after independently comparing the key fingerprint. The Hub pins the key and requires it before admitting new maintenance operations. The existing audited Operator-key rotation workflow changes the Hub pin; deploy the corresponding local private key before resuming maintenance. A missing or mismatched local key and Hub pin blocks terminal report acceptance and keeps the reservation fenced.

If an approved authorization expires before Lease transfer, the operator does not transfer or expire the database request automatically. It can publish a signed cancellation receipt only after it verifies the old Lease holder, cluster UID, fencing generation, operation snapshot and reservation state are still safe. The recovery initiator may submit that receipt to the authenticated recovery `/cancel` endpoint. Without this local proof, the request remains blocked for reconciliation.

```sh
helm upgrade --install kordex deployments/helm/kordex-operator \
  --namespace kordex-system \
  --set clusterID=YOUR_REGISTERED_CLUSTER_UUID \
  --set hubPublicKeysConfigMap=kordex-hub-trust \
  --set registrationRecoveryAdmission.agentServiceAccount=kordex-agent \
  --set-file registrationRecoveryAdmission.caBundle=admission-ca.crt
```

The chart creates `kordex-hub-connection` with no holder or recovery identity;
the operator initializes it after verifying the Kubernetes cluster UID. Helm
retains both this Lease and the fail-closed webhook configuration during
uninstall so a release removal cannot discard registration/fencing history or
reopen Lease writes. The fixed `helm.sh/resource-policy: keep` annotation is
accepted only on an unowned initial Lease and carries no writer authority.

The API server rejects Lease holder/security-field changes from the agent ServiceAccount and only accepts recovery transfers from the authenticated operator ServiceAccount after the signed recovery record and live local safety state pass verification. `failurePolicy: Fail` keeps API writes blocked during admission outages. The operator checks the installed webhook configuration, CA, serving certificate, Service and ready endpoints before advertising or performing maintenance. If this protection is missing or unavailable, maintenance remains disabled. Do not turn it off for upgrades or recovery. Before upgrading an existing installation, stop new maintenance dispatch and wait until active operations have reached verified terminal state and released their reservations; expect connection renewal to pause while the fail-closed webhook and new operator become ready. Helm keeps the cluster-scoped webhook configuration on uninstall so an operator removal cannot silently open the Lease while agents remain installed. For a complete uninstall, stop the agent and verify operations are quiescent first, uninstall the operator, then explicitly delete `kordex-registration-recovery` and uninstall the agent. Rollback to an operator image that predates this endpoint is not a supported maintenance state: keep the agent stopped and operations quiescent until the protected operator is restored. The retained webhook continues to fail closed while that image cannot serve the endpoint.

Operator installation and other safety prerequisites are documented in [maintenance operator](../../docs/maintenance-operator.md). Review/apply generated CRD upgrades explicitly; do not clear retained ledger records or runtime Lease fields during upgrades.

## Self-hosted hub and campaign worker

`kordex-control-plane` packages separate API/scheduler Deployments and a migration hook. Supply `credentialsSecretName` with `databaseURL`, `migrationDatabaseURL`, and `maintenanceSigningKey`; the API/scheduler use the runtime URL and the migration hook uses the migration URL. Signed browser audit downloads are disabled by default. Set `auditExport.enabled=true` and add the dedicated Ed25519 seed under `auditExport.secretKey` (default `auditSigningKey`) in the same Secret to enable them; only the API mounts this key. Keep its public trust bundle independent. Use separate least-privilege database roles and verified TLS. The API rate limiter defaults to 20 RPS and burst 600 per authenticated subject per replica. API and scheduler metrics are loopback-only unless `metrics.enabled=true`; that option creates private ClusterIP Services and additive NetworkPolicies. Set `metrics.namespaceSelector` to the trusted scraper namespace labels and validate policy behavior with your cluster CNI. API and scheduler traces export over OTLP/HTTP only when `telemetry.otlpEndpoint` is explicitly set; its default is empty. Keep the collector private and TLS-protected, and allow only its exact peer/port in restricted-egress rules. The chart rejects endpoint credentials, query strings, and fragments. Opt-in TLS Ingress templates are provided for the API and dashboard; the Ingress controller, TLS Secrets/certificates, DNS, redirect behavior, and initial organization bootstrap remain deployment responsibilities. See [campaign deployment](../../docs/campaigns.md), [Kustomize hub](../../docs/kustomize-hub.md), [Phase 6 hardening](../../docs/phase6-hardening.md), and [Phase 8 operational observability](../../docs/phase8-operational-observability.md). The chart does not provision cloud resources.

Helm uses the release namespace for chart-owned namespaced resources; the
operations ledger remains in its dedicated namespace. Kustomize examples use
fixed `kordex-system`/`kordex-management` namespaces and the dedicated
operations-ledger namespace. Do not change Kustomize namespace fields without
reviewing all cross-namespace RoleBindings and Lease resources. The Kustomize
hub has a separate one-time first-organization bootstrap Job; Helm leaves that
bootstrap as an explicit site operation. With Helm, run the digest-pinned
`hub/overlays/self-hosted-bootstrap` Job from the verified Community bundle
once, using the documented short-lived input Secret; neither chart silently
creates an initial administrator. These are documented deployment workflow
differences, not different authorization or database contracts.

For a customer-managed management-plane CA, create a Secret in the release
namespace with the complete trusted bundle at key `ca.crt`, then set
`caSecretName` in both the `kordex-control-plane` and `kordex-dashboard` chart
values. The control-plane chart mounts it read-only into API, scheduler, and
migration containers and sets `SSL_CERT_FILE`; because Go uses this file as its
root set, include every public and private root those processes require. The
dashboard chart sets `NODE_EXTRA_CA_CERTS`, which adds the bundle to Node's
default roots. This setting is optional and disabled by default. The equivalent
Kustomize private-CA component uses the `kordex-management-ca` Secret. Do not
put CA private keys or other secrets in Helm values.

Optional outbound HTTP proxy settings for the Hub, Agent, and Operator are
documented in [Outbound proxy and Enterprise CA configuration](../../docs/outbound-proxy.md).
They are disabled when `proxy.secretName` is empty; proxy credentials belong
in a namespace-local Secret, not Helm values.

For enterprise environments that require an outbound forward proxy for external
OIDC discovery, JWKS retrieval, token exchange, or logout discovery, the
`kordex-dashboard` chart uses the same optional Secret contract as the core
charts: set `proxy.secretName` to a namespace-local Kubernetes Secret (for
example `kordex-outbound-proxy`) containing required keys `http-proxy`,
`https-proxy`, and `no-proxy` (use an empty value for an unused scheme, but
include all three keys). Leave `proxy.secretName` empty for direct connections.
Once `proxy.secretName` is set, missing Secret or key references fail Pod
startup rather than silently falling back to direct egress, and
`KORDEX_PROXY_REQUIRED=true` prevents empty proxy values from bypassing the
proxy for non-`NO_PROXY` targets. Include internal Hub, Kubernetes cluster DNS
suffixes, and loopback destinations in `no-proxy` (for example
`localhost,127.0.0.1,::1,.svc,.svc.cluster.local,.cluster.local`). Never put
proxy credentials in Helm values. If the proxy uses an enterprise CA, include
that CA in `caSecretName`. When `networkPolicy.egress.enabled=true`, add the
proxy peer and port to `networkPolicy.egress.dashboardTo`.

The API and scheduler in `kordex-control-plane`, and the dashboard in
`kordex-dashboard`, each default to two replicas, a `minAvailable: 1`
PodDisruptionBudget, and preferred anti-affinity across node hostnames. Keep at
least two schedulable nodes if voluntary node maintenance must preserve one
replica of each component. The budgets constrain voluntary evictions; they do
not provide database failover, application-level health checks, or a measured
availability target.

OIDC remains ID-token mode by default. For a provider-issued RFC 9068 JWT
access-token contract, set the control-plane chart's
`oidc.tokenMode=access_token`, API-specific `oidc.audience`, matching
`oidc.accessClientID`, and `oidc.accessRequiredScopes`. Set the dashboard chart's
`oidc.apiTokenMode=access_token` and matching `oidc.apiScopes`. The API audience
must differ from the dashboard client ID. The local render tests reject missing
scopes and identical audience/client IDs; the provider must issue a JWT with
`typ=at+jwt`, a single resource audience, `client_id`, `jti`, and the required
scope claims. Configure both charts consistently. This mode is not enabled by
default and has no real provider qualification.

The scheduler exposes `/healthz` and `/readyz` on pod port 8081. Readiness
requires a successful database-backed tick within 15 seconds; liveness only
reports that the process is serving probes. The chart configures startup,
readiness, and liveness probes for API, scheduler, and dashboard pods.

Both the control-plane and dashboard charts include an opt-in
`ingress.enabled=true` HTTPS Ingress. Set `ingress.host` and
`ingress.tls.secretName`; optionally set `ingress.className` and controller-
specific `ingress.annotations`. The referenced TLS Secret must already exist in
the release namespace. Use separate API and dashboard hosts, and set the
dashboard chart's `apiURL` and `dashboardURL` to those public HTTPS URLs. The
charts do not install an Ingress controller, create certificates, or configure
HTTP-to-HTTPS redirects; those behaviors depend on the selected controller.

Each chart has an opt-in ingress NetworkPolicy at
`networkPolicy.ingress.enabled=true`. Supply nonempty `apiFrom` (control-plane)
or `dashboardFrom` (dashboard) NetworkPolicyPeer rules; the chart rejects empty
selectors and universal CIDRs that would allow all sources. These policies
restrict inbound application ports only and do not replace the separately
configured metrics policies.

The control-plane chart can also restrict API, scheduler, and migration Job
egress with `networkPolicy.egress.enabled=true`; the dashboard chart has the
same setting for its server-side pod. Egress stays unrestricted by default.
When enabled, each chart requires explicit rules with nonempty `to` peers and
numeric TCP or UDP destination ports. The control-plane chart additionally requires
`commonTo` (shared rules such as DNS), `apiTo`, `schedulerTo`, and `migrationTo`.
The dashboard requires `commonTo` and `dashboardTo`. Rules can use namespace and
pod selectors or specific non-universal `ipBlock` CIDRs. They intentionally
cannot express an all-addresses CIDR or all-ports rule.

For example, put a shared DNS rule under `commonTo`, allow API-to-PostgreSQL and
API-to-OIDC HTTPS under `apiTo`, PostgreSQL under `schedulerTo` and
`migrationTo`, and the API plus OIDC HTTPS under the dashboard's `dashboardTo`.
Use actual pod/namespace labels or narrowly scoped destination CIDRs for the
site. Account for NodeLocal DNS, external database and identity endpoint ranges,
metrics scraping, and any configured telemetry/export destinations. Network
policies are additive: another policy selecting the same pod can widen the
effective egress. The CNI must enforce NetworkPolicy; review the complete policy
set and test denied and allowed flows before enabling this restriction.

The agent and operator charts expose the same explicit-peer mechanism for
their individual spoke Deployments. Include the management endpoint for the
agent; include the API, DNS, configured storage/provider endpoints, and any
explicitly configured OTLP collector for the operator. Agent and operator
OTLP export is disabled unless `telemetry.otlpEndpoint` is set on the
respective chart. Both schemas reject embedded endpoint credentials, query
strings, and fragments:

```yaml
networkPolicy:
  egress:
    enabled: true
    rules:
      - to:
          - ipBlock:
              cidr: 10.20.0.10/32 # replace with the actual API endpoint
        ports:
          - {protocol: TCP, port: 6443}
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: kube-system
            podSelector:
              matchLabels:
                k8s-app: kube-dns
        ports:
          - {protocol: UDP, port: 53}
```

The agent also needs its configured hub URL on TCP 443. The operator needs
only the destinations for configured safety probes and provider APIs; host SSH
is opened for an individual target by the execution Job's narrower policy.
Replace all sample endpoint details with values for the cluster. Some CNIs
handle API-server traffic to host-networked endpoints differently, so verify
both allowed and denied connections before enabling these policies. The spoke
Kustomize overlays do not enable egress isolation; apply reviewed, site-specific
policies there with the same destination and port restrictions.

The Kustomize overlay
`hub/overlays/self-hosted-restricted-egress` combines the sample ingress
configuration with egress rules for in-cluster DNS, PostgreSQL, and OIDC pods.
It expects namespaces and pods to carry the documented
`kordex.io/egress-role=postgres|oidc` labels. Its dashboard rule allows HTTPS
to the sample ingress-nginx pods for in-cluster API routing. If the public API
hostname resolves to an external load balancer, add its exact destination CIDR
or use a private DNS route. Adapt the policy file for external dependencies
and the cluster's DNS layout before applying it. This overlay is a starting
configuration, not live CNI qualification.

For an ingress-nginx controller running as pods in the `ingress-nginx`
namespace, the source rule can be:

```yaml
networkPolicy:
  ingress:
    enabled: true
    apiFrom:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: ingress-nginx
        podSelector:
          matchLabels:
            app.kubernetes.io/component: controller
```

Use the same rule under `dashboardFrom` in the dashboard chart. Replace the
namespace and pod labels with the actual controller selectors; use a reviewed
`ipBlock` if the controller uses host networking and therefore has no pod
source identity.

The `kordex-operator` chart also keeps metrics on loopback by default. Set its `metrics.enabled=true` and the same trusted namespace selector to expose local recovery signals through a private Service. Operator maintenance spans export over OTLP/HTTP only when `telemetry.otlpEndpoint` is set; the value defaults empty and its schema rejects embedded credentials, query strings, and fragments. Allow only the collector's exact peer and port through any enabled operator egress policy.

For HTTPS Rook manager metrics, create a ConfigMap in the operator namespace
with the private CA bundle under `ca.crt`, then set
`rookMetrics.caConfigMap` to its name. The operator verifies the Service DNS
identity and fails closed if the CA is missing or invalid. Plain HTTP manager
metrics do not need this setting.
