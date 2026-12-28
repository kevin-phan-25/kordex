# Kordex Kubernetes deployments with Kustomize

## Protected connection Lease bootstrap

The `kordex-hub-connection` Lease becomes runtime-owned after the operator
initializes registration identity. Installers must not apply it again because
an apply or upgrade could try to replace the runtime holder and fencing
identity. On a clean cluster, first create the supported namespaces, then create the empty
bootstrap object exactly once. Run these commands from the Kustomize directory:

```sh
kubectl apply -f base/namespaces.yaml
kubectl create -f bootstrap/connection-lease.yaml
```

Skip this command when the Lease already exists. Do not use `apply`, delete, or
recreate it. The standard overlays omit the Lease, so later Kustomize upgrades
and maintenance enable/disable transitions leave it intact. The bootstrap
object carries Argo CD and Flux no-prune annotations. If an older overlay is
currently tracked by a pruning GitOps controller, protect the existing Lease
from pruning before switching that application to the new overlay; otherwise
the controller may try to delete the old tracked object. For those controllers,
apply the matching annotations once to the existing Lease before changing the
rendered resources:

```sh
kubectl -n kordex-system annotate lease kordex-hub-connection \
  argocd.argoproj.io/sync-options=Prune=false \
  kustomize.toolkit.fluxcd.io/prune=disabled --overwrite
```

Do not disable admission or alter the Lease identity. To roll back, use the current supported
overlay with the previous reviewed image digests; an old overlay that still
includes the Lease can attempt to overwrite runtime state.

The optional cluster-wide Kyverno release-image policy is maintained separately
at [`deployments/policies/kyverno`](../policies/kyverno/README.md). Install it
only after Kyverno is independently deployed and ready; the self-managed and
provider-specific Kustomize overlays do not install the admission controller
or its policy by default.

## Optional outbound HTTP proxy

See [Outbound proxy and Enterprise CA configuration](../../docs/outbound-proxy.md).
Create the namespace-local `kordex-outbound-proxy` Secret first, then opt into
`hub/components/outbound-proxy` for Hub API/scheduler and
`components/agent-outbound-proxy` plus `components/operator-outbound-proxy` for
managed-cluster workloads. These components require the proxy Secret and do not
silently fall back to direct egress when it is missing.

Kustomize is the maintained raw-manifest deployment path for the Kordex agent
and operator. The Helm charts remain supported as an alternative packaging
path, so workload settings must be kept aligned in both paths. Generated
maintenance CRDs are copied into this tree by `make generate`, alongside the
copies used by Helm.

The agent identity Secret is a one-time bootstrap resource and is deliberately
not part of the recurring agent component. Create and seed it once using the
steps in [`agent/README.md`](../../agent/README.md) before the first agent
deployment. Subsequent `kubectl apply -k` upgrades preserve the runtime-owned
Secret data.

The `hub/` tree is the self-hosted management-plane path. It deploys the API,
scheduler, dashboard, and a separately applied database migration Job. It does
not provision PostgreSQL, OIDC, an Ingress controller, certificates, or Secret
contents. The optional `hub/overlays/self-hosted-ingress` adds HTTPS Ingress
resources and ingress-only NetworkPolicies for sample ingress-nginx labels.
The `hub/overlays/self-hosted-restricted-egress` overlay adds component-scoped
egress policies for DNS and in-cluster PostgreSQL/OIDC pods selected by
`kordex.io/egress-role=postgres|oidc` labels. Its dashboard rule allows HTTPS
to the sample ingress-nginx pods for in-cluster API routing. If the public API
hostname resolves to an external load balancer, add its exact destination CIDR
or use a private DNS route. Adapt the overlay for external dependencies,
NodeLocal DNS, and the actual controller selectors. Review all policies because
NetworkPolicy rules are additive, and validate enforcement with the cluster
CNI before applying. The management plane does not call cloud APIs at runtime. See
[`docs/air-gapped-deployment.md`](../../docs/air-gapped-deployment.md) for the
offline image-bundle procedure and migration-first install sequence. The hub
install guide is also packaged in offline bundles as
[`docs/kustomize-hub.md`](../../docs/kustomize-hub.md).

The hub API and scheduler export OpenTelemetry traces over OTLP/HTTP only when
`otelExporterOtlpEndpoint` in `hub/base/settings.yaml` is set. Keep the
collector private and TLS-protected, and add only its exact peer and port to
restricted-egress rules. The sample setting is empty, so traces are not sent
externally by default. No collector or trace-retention service is installed by
these manifests. Application startup rejects malformed endpoint URLs and URLs
that contain credentials, query strings, or fragments.

The spoke agent emits allowlisted outbound API spans and propagates W3C trace
context to the hub. The operator emits bounded maintenance-reconciliation
spans. Both use the `otelExporterOtlpEndpoint` setting in their component
settings ConfigMap, which defaults empty. Add only the exact collector peer and
port to enabled agent/operator egress policies; these components do not install
a collector.

The optional `overlays/self-managed-restricted-egress` adds egress isolation for
the spoke agent and operator; it is not included by the default overlay. Its
`192.0.2.10/32` and `198.51.100.10/32` entries are unroutable documentation
addresses. Replace them with the exact Kubernetes API and HTTPS management
endpoint addresses before applying, and adjust the DNS pod selector to the
cluster's actual DNS deployment. The operator policy permits only DNS and the
Kubernetes API by default; add exact peers and ports for configured etcd, Rook,
or provider APIs. The host execution Job uses a separate target-IP policy.
NetworkPolicies are additive and CNI-dependent, so inspect the full effective
policy set and test reachability before enabling this overlay.

For production image references, use `hub/overlays/self-hosted-production` for
the management plane and `overlays/self-managed-production` for the agent and
operator. Replace `registry.example.invalid` in every `newName` and replace
every all-zero example digest with the reviewed release repository and manifest
digest before rendering or applying. These overlays
render only `repository@sha256:...` images; the ordinary self-hosted overlays
remain convenient tag-based development/deployment examples. The CI Kustomize
contract renders both production overlays and rejects tag-only or malformed
image references. Helm has matching per-chart `values-production.yaml` profiles
that require a supplied digest; neither deployment path verifies signatures
unless the separately documented admission policy is installed.

## GKE validation prerequisites

The current GKE validation workflow runs the control plane, agent, and
operator from the developer workstation. This overlay installs the CRDs and
the namespaces and Leases needed by that workflow; it does not install an
in-cluster agent or operator.

From the repository root, with `kubectl` pointing at the intended test
cluster, run these commands one at a time:

```sh
kubectl apply -k deployments/kustomize/overlays/gke-validation
kubectl wait --for=condition=Established --timeout=120s crd/maintenancepolicies.operations.kordex.local crd/maintenancecampaigns.operations.kordex.local crd/nodemaintenances.operations.kordex.local
kubectl get namespaces kordex-system kordex-operations-ledger
kubectl get leases -n kordex-system
kubectl get leases -n kordex-operations-ledger
```

This setup is suitable for the supervised validation exercises documented in
the repository. It does not make the host-run binaries highly available.

## In-cluster operator overlay

`overlays/gke-operator` installs the operator and the shared base resources.
Before applying it:

1. Push the operator image to Artifact Registry and replace `PROJECT_ID` in
   `overlays/gke-operator/kustomization.yaml` with the GCP project ID.
2. Replace `REPLACE_WITH_REGISTERED_CLUSTER_UUID` in
   `overlays/gke-operator/operator-settings.patch.yaml` with the cluster UUID
   registered in the Kordex control plane.
3. Export the control plane's **public** maintenance verification keys as a
   JSON file named `keys.json` in this overlay directory. The file is ignored
   by Git. Never put a signing private key in this file or commit key material.
4. Apply the base first and wait for the CRDs to become Established, then
   render and apply the operator overlay:

   ```sh
   kubectl apply -k deployments/kustomize/overlays/gke-validation
   kubectl wait --for=condition=Established --timeout=120s crd/maintenancepolicies.operations.kordex.local crd/maintenancecampaigns.operations.kordex.local crd/nodemaintenances.operations.kordex.local
   kubectl apply -k deployments/kustomize/overlays/gke-operator
   kubectl rollout status -n kordex-system deployment/kordex-operator --timeout=180s
   ```

The operator talks to the Kubernetes API and watches the hub-connection Lease;
the operator overlay does not deploy a control plane or expose a Kubernetes
API server to the control plane.

Host package/reboot execution is disabled by default. Do not enable it on the
GKE validation cluster: its nodes run Container-Optimized OS. For a disposable
Debian/Ubuntu or RHEL-family VM qualification lab only, patch `upgradeEnabled` to `"true"` and set
`upgradeSSHUser`, `upgradeSSHSecret`, and `upgradeKnownHosts` in
`components/operator/settings.yaml` (or an environment-specific settings
patch). Set `upgradeExecutionEnvironmentAllowlist` to comma-separated,
reviewed digest-pinned Kordex EE images; the operator rejects images outside
that list. For offline configuration, set `KORDEX_UPGRADE_IMAGE_PULL_SECRETS` to
comma-separated Secret names before running `scripts/configure-offline-kustomize.sh`;
the helper writes them to `upgradeImagePullSecrets` for Ansible Jobs and checks
that each is a unique DNS label; if unset, Jobs use the workload registry
Secret. Set `KORDEX_REGISTRY_PULL_SECRET` to choose the
Secret referenced by the agent and operator workloads (default:
`kordex-registry`). Create namespace-local registry Secrets in `kordex-system`
before installing or running an upgrade. Create the named SSH Secret with an
`id_ed25519` key and the
named ConfigMap with pinned `known_hosts` entries keyed by Kubernetes node name
before rolling out the operator. Obtain keys through trusted host provisioning
or console access; do not accept unverified key scans. The EE uses each node
name as `HostKeyAlias`, so changing a node IP alone cannot change the trusted
SSH key. The default self-managed Kustomize overlay does not grant the operator
permission to read the SSH Secret, create execution NetworkPolicies, or create
self-scoped access reviews. A separate `operator-host-execution` component
grants those permissions; include it only in the reviewed disposable-lab
overlay that enables host execution. For a local lab overlay based on
`overlays/self-managed`, add:

```yaml
components:
  - ../../components/operator-host-execution
```

The Secret permission is restricted to `kordex-upgrade-ssh`; if a
different name is required, update the component's `resourceNames` entry to
that exact Secret name. The component alone leaves `upgradeEnabled: "false"`.
For the offline helper, optionally set `KORDEX_UPGRADE_SSH_USER`,
`KORDEX_UPGRADE_SSH_SECRET`, and `KORDEX_UPGRADE_KNOWN_HOSTS` together; it
writes these references into the operator settings and scopes the optional
component to the chosen SSH Secret. This prepares the executor configuration
but keeps `upgradeEnabled: "false"` unchanged. The default overlay does not
include this component. Create the named Secret and ConfigMap
through the site's trusted secret-management process.
Provide only a dedicated host account with the privileges required by the
fixed Ansible playbook, and verify the Job namespace can reach the VM over SSH.
Keep the gate false until the documented VM failure/recovery drills pass.

For self-managed etcd evidence only, set `etcdEndpoints` in
`components/operator/settings.yaml` and create a Secret named
`kordex-etcd-client` in `kordex-system` with keys `ca.crt`, `tls.crt`, and
`tls.key`. The operator reads membership and status from every configured
member; it does not change etcd state. Label each Node that hosts an etcd
member with `operations.kordex.local/etcd-member-id=<hex-member-id>` only after
verifying the mapping against etcd membership. That label triggers projected
quorum checks even if the Kubernetes control-plane role label is absent.
Without endpoints and TLS material,
control-plane safety checks block. This evidence does not make static-pod
draining or control-plane upgrades supported; separate eligibility gates
continue to block those operations.

For Rook deployments whose manager metrics Service advertises HTTPS, create a
ConfigMap named `kordex-rook-metrics-ca` in `kordex-system` with the private
CA bundle at key `ca.crt`, then set `rookMetricsCAFile` in
`components/operator/settings.yaml` to `/var/run/kordex-rook-metrics/ca.crt`.
The operator verifies the Service DNS name against this CA. An absent or
invalid bundle causes storage evidence to fail closed; there is no insecure
TLS mode. Plain HTTP metrics Services do not need this setting.

## Full in-cluster agent and operator overlay

`overlays/gke-fleet` is the packaging foundation for both components. It is
not ready to apply until a reachable HTTPS control plane exists. The local
development API at `127.0.0.1` is not reachable from a GKE pod and must not be
used as the agent URL.

Before applying this overlay, push both images to Artifact Registry, replace
`PROJECT_ID` in its `kustomization.yaml`, set the registered cluster UUID and
externally reachable HTTPS URL in `agent-settings.patch.yaml`, set the UUID in
`operator-settings.patch.yaml`, export the same public `keys.json`, and create
the `kordex-enrollment` Secret in the `kordex-system` namespace using the
control plane's enrollment flow. Do not put enrollment tokens, private keys,
or cloud credentials in Kustomize files or Git.

The overlay is an install foundation; it does not provision the central
control plane, database, TLS endpoint, OIDC, or cloud infrastructure. Those
must be configured separately before enrolling a live cluster.

## Self-managed and air-gapped overlay

This section describes the cluster-side agent/operator. For a self-hosted
central management plane, use the separate [hub Kustomize guide](hub/README.md)
and deploy its migration Job before its API, scheduler, and dashboard.

### Private mTLS transport without Cloudflare Access

The default `overlays/self-managed` selects the Cloudflare Access service-token
header mode. It expects a Secret named `kordex-api-gateway` with `client-id` and
`client-secret`; missing credentials make the agent fail closed. This is an
integration option, not a requirement for self-managed deployments.

For a customer-controlled private network, use the packaged
`helm/kordex-agent-relay` chart with the opt-in `agent-mtls.patch.yaml` in the
self-managed Kustomize overlay. The relay chart exposes a `ClusterIP` Service
only. The customer supplies and verifies the private route from managed agents
to that Service; the chart does not create a public endpoint, tunnel, VPN, or
ingress. Restrict relay ingress to the actual private source CIDRs and use a
NetworkPolicy-enforcing CNI.

Configure a private overlay copy as follows:

1. Set `controlPlaneURL` to the HTTPS DNS name that resolves through the
   approved private route to the relay Service. Set `mtlsServerName` in
   `agent-settings.patch.yaml` to that same DNS name.
2. Add `agent-mtls.patch.yaml` to `patches` in `kustomization.yaml`, directly
   after `agent-settings.patch.yaml`. This enables customer-issued mTLS and
   disables only the Cloudflare Access header mode for this profile.
3. Provision `kordex-agent-mtls-client` with `tls.crt` and `tls.key`, and
   `kordex-agent-mtls-ca` with `ca.crt`, through the site's secret-management
   process. The client certificate must have `clientAuth` usage. The configured
   CA and server DNS name are verified by the agent; there is no plaintext,
   public-CA, or invalid-certificate fallback.
4. Configure the packaged relay chart with its server certificate Secret,
   client CA Secret, exact certificate-to-cluster mapping, internal API
   Service, and narrow `networkPolicy.allowedCIDRs`. The relay requires a
   customer-provided private route and rejects unmapped client identities.
5. Apply the configured overlay and wait for the agent to become Ready before
   enrollment or maintenance. Rotate certificates through the approved PKI
   process and restart the agent after updating its mounted certificate Secret.

mTLS protects transport only. It does not replace the agent's Ed25519 request
signatures, one-time enrollment proof, organization and cluster authorization,
independent approval, or local operator safety checks. Keep all private keys and
Secret values outside Kustomize files, Helm values, command arguments, and Git.
The relay and private network route must be qualified in the target environment;
template rendering alone does not establish connectivity or NetworkPolicy
enforcement.

Use `overlays/self-managed` for on-premises, private data center, and restricted
network clusters. It has no cloud identity or provider API dependency. Its
image names point at a private registry placeholder; edit only the image
`newName` and `newTag` entries for your mirrored release. The source overlay
includes image-pull-secret patches expecting a namespace-local Secret named
`kordex-registry`; the offline helper can select another name with
`KORDEX_REGISTRY_PULL_SECRET`. Remove those two patch entries if the internal
registry is accessible without authentication. Maintenance command delivery is disabled
in this provider-neutral overlay by default. The supported self-managed overlay
includes `components/agent-recovery-ledger` independently of maintenance mode;
it grants only `get` on the exact reservation Lease needed to produce safe
registration-recovery evidence. The inventory-only `observe`, `observe-logs`,
and `gke-inventory` profiles do not provision the operations ledger and omit
this permission. If such an inventory-only profile encounters a foreign
registration while the ledger exists, recovery remains fail-closed. On a new
enrollment, set both `clusterID` and `managedClusterID` to the registered
cluster UUID. After an authorized registration replacement, set `clusterID` to
the replacement registration UUID and retain the original permanent value in
`managedClusterID`. To opt into maintenance, set `maintenanceEnabled: "true"` in
`agent-settings.patch.yaml`
and add `../../components/agent-maintenance` to the overlay's `components` list
in your private deployment copy. Do this only after reviewing the operator,
local trust keys, and scoped agent RBAC. The base Agent role grants only read
access to maintenance policy and Operator capability evidence so readiness is
visible while maintenance is disabled. The opt-in component adds only
NodeMaintenance create/patch permissions; it grants no policy mutation or
node/eviction access. The recovery-ledger read permission remains separate.
Upgrade execution remains independently disabled by the operator settings. Apply the updated overlay, then
restart the agent so it reloads the ConfigMap-backed environment setting:

```sh
kubectl apply -k overlays/self-managed
kubectl rollout restart deployment/kordex-agent -n kordex-system
kubectl rollout status deployment/kordex-agent -n kordex-system --timeout=180s
```

The restart is required because Kubernetes does not update container environment
variables when a referenced ConfigMap changes. Confirm the replacement agent is
Ready before starting a maintenance workflow.

To disable maintenance on an existing self-managed installation, first stop
new dispatch and wait for active operations to reach verified terminal state
and release reservations. Set `maintenanceEnabled: "false"`, remove only the
`agent-maintenance` component from the private overlay, and run `kubectl apply
-k` against that same overlay. The apply updates the agent Role to remove the
maintenance writes while the separately rendered recovery-ledger Role remains.
Do not use broad prune operations or manually delete shared resources. Restart
the agent and wait for it to become Ready after applying the disabled profile:

```sh
kubectl rollout restart deployment/kordex-agent -n kordex-system
kubectl rollout status deployment/kordex-agent -n kordex-system --timeout=180s
```

Verify that the agent cannot create/patch NodeMaintenance and can still get only
the named reservation Lease before resuming maintenance workflows.

For a management endpoint using a private CA, use
`overlays/self-managed-private-ca` and create `kordex-management-ca` in
`kordex-system` with the CA certificate stored as `ca.crt`. The variant mounts
that Secret read-only into the agent and sets `KORDEX_CA_FILE`; the default
self-managed overlay does not require or mount this Secret.

The portable release bundle, image archive verification, private-registry
push helper, and complete disconnected install procedure are documented in
[`air-gapped-deployment.md`](../../docs/air-gapped-deployment.md). That guide
includes both Helm and Kustomize paths. Keep host and provider-native upgrade
gates disabled until their respective qualification evidence is recorded.

## Updating CRDs

Edit the API types under `api/operations`, then run `make generate`. That
updates the controller-gen CRDs in `operator/config/crd`, the Helm CRD copies,
and this Kustomize base. CI checks that all generated copies are current.

## Optional fail-closed K3s SUC admission

The operator component always installs the independent registration-Lease
admission boundary. It requires Kubernetes 1.30 or newer, a Secret named
`kordex-operator-admission` in `kordex-system` with `ca.crt`, `tls.crt`, and
`tls.key`, and a serving certificate valid for
`kordex-operator-admission.kordex-system.svc`. Supply the base64-encoded CA
bytes in the generated `kordex-registration-recovery` ValidatingWebhookConfiguration
before applying the overlay. The CA must be the trust root for the mounted
serving certificate. The configured agent ServiceAccount is `kordex-agent`;
custom installations must change both the operator setting and the actual
ServiceAccount name together.

```sh
kubectl -n kordex-system create secret generic kordex-operator-admission \
  --from-file=ca.crt=admission-ca.crt \
  --from-file=tls.crt=admission.crt \
  --from-file=tls.key=admission.key
```

Patch the webhook's `clientConfig.caBundle` with base64-encoded PEM before
applying. Admission matches only the `kordex-hub-connection` Lease in
`kordex-system`, denies agent holder/security-field edits and Lease deletion,
and fails closed during operator restarts. The operator verifies the webhook
configuration, CA, certificate, Service and ready endpoint before enabling
maintenance. Older Kubernetes versions or missing admission setup leave
recovery and disruptive maintenance disabled. The protected
`kordex-hub-connection` Lease is not included in normal Kustomize overlays or
operator components. On a clean installation, create the empty bootstrap Lease
once with `kubectl apply -f deployments/kustomize/base/namespaces.yaml` followed
by `kubectl create -f deployments/kustomize/bootstrap/connection-lease.yaml`
before starting the operator; skip Lease creation when it already exists. The operator
initializes identity only after verifying the cluster UID. Never apply, delete,
or recreate this Lease to manage an installation. Standard overlay upgrades and
maintenance enable/disable changes omit it, leaving the runtime-owned state
untouched. Apply the TLS Secret and CA-patched webhook configuration together
with the component; an empty CA or missing service endpoint keeps maintenance
disabled.

Registration recovery also requires a dedicated local Ed25519 PKCS#8 signing
key. Create the `kordex-registration-recovery-signer` Secret in
`kordex-system` with `private.pem` before applying the operator component.
Register the corresponding public PEM once through the authenticated
`PUT /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key`
endpoint as an organization administrator, after independently comparing its
fingerprint. The hub pin is immutable and operator signer rotation is not
currently supported. Missing key material leaves registration recovery blocked.
If an authorization expires before transfer, the operator issues a signed
cancellation receipt only after rechecking the old Lease holder, cluster UID,
fencing generation, operation snapshot and reservation. The initiator can
submit that proof to the authenticated recovery `/cancel` endpoint; without it,
the authorized request stays available for safe reconciliation.

For example, in the deployment copy add this patch and reference it from the
overlay's `patches` list. Replace the value with the standard-base64 encoding
of the CA PEM bytes:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: kordex-registration-recovery
webhooks:
  - name: connection-leases.registration-recovery.kordex.local
    clientConfig:
      caBundle: BASE64_ENCODED_CA_PEM
```

Helm retains the cluster-scoped webhook configuration when the operator chart
is uninstalled. With Kustomize, stop the agent and verify all operations are
quiescent before removing `kordex-registration-recovery` and the remaining
resources. Do not use an unordered full-tree delete while agents are active;
deleting the webhook first would remove the API-server boundary.
Before upgrading an existing installation, stop new maintenance dispatch and
wait for active operations to reach verified terminal state with reservations
released. Apply the protected operator, CA Secret and patched webhook without
deleting the existing admission object; renewal can pause while endpoints roll.
An operator image predating this endpoint is not a supported maintenance
rollback target. Keep the agent stopped and operations quiescent until the
protected operator is restored.

## Optional fail-closed K3s SUC admission

The optional `components/operator-k3s-admission` component installs the
API-server validating webhook for SUC Plans, Jobs, and Pods. It is separate
from the default operator component. Adding it enables admission enforcement
but leaves `k3sExecutorEnabled: "false"`; this does not authorize K3s
mutation.

Before applying it, install the pinned SUC controller and its CRD in the
dedicated `system-upgrade` namespace. Issue a serving certificate for
`kordex-operator-admission.kordex-system.svc` and include its CA in the Secret
used by the mandatory registration webhook:

```sh
kubectl -n kordex-system create secret generic kordex-operator-admission \
  --from-file=ca.crt=admission-ca.crt \
  --from-file=tls.crt=admission.crt \
  --from-file=tls.key=admission.key
```

Add the component to a self-managed overlay and supply the base64-encoded CA
certificate in a ValidatingWebhookConfiguration patch. Also patch the
admission NetworkPolicy with the actual API-server source address or pod
selector for that Kubernetes distribution. The component's base policy has an
empty ingress list, so it fails closed until that source is explicitly
configured. Do not allow general cluster-pod ingress to the AdmissionReview
endpoint.

```yaml
# k3s-admission-ca.patch.yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: kordex-operator-k3s
webhooks:
  - name: plans.k3s-admission.kordex.io
    clientConfig:
      caBundle: BASE64_ENCODED_CA_CERTIFICATE
  - name: jobs.k3s-admission.kordex.io
    clientConfig:
      caBundle: BASE64_ENCODED_CA_CERTIFICATE
  - name: pods.k3s-admission.kordex.io
    clientConfig:
      caBundle: BASE64_ENCODED_CA_CERTIFICATE
```

```yaml
# k3s-admission-networkpolicy.patch.yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: kordex-operator-admission-ingress
  namespace: kordex-system
spec:
  ingress:
    - from:
        - ipBlock:
            cidr: API_SERVER_SOURCE_CIDR
      ports:
        - protocol: TCP
          port: 9443
```

```yaml
# Merge these entries into the overlay Kustomization, retaining its existing
# components and patch entries.
components:
  - ../../components/operator-k3s-admission
patches:
  - path: k3s-admission-ca.patch.yaml
  - path: k3s-admission-networkpolicy.patch.yaml
```

The Secret must exist before the operator rollout. Keep admission TLS private
key material and cluster-specific API-server network details out of Git.
Kubernetes API-server admission is fail closed (`failurePolicy: Fail`) for the
dedicated SUC namespace. Keep the native executor disabled until its topology,
recovery, and real-host qualification requirements have passed. The current
K3s execution limitations are tracked in
[`production-upgrade-requirements.md`](../../docs/production-upgrade-requirements.md).
Configure `k3sJobControllerPrincipal` and
`k3sTTLAfterFinishedControllerPrincipal` in the operator settings to match the
cluster's controller-manager identities. With per-controller ServiceAccount
credentials enabled, the TTL controller has its own identity; otherwise both
settings may use `system:kube-controller-manager`. TTL cleanup is denied until
Kordex records durable workload recovery and remains bound to the exact
operation Job UID.
# Read-only agent onboarding

`overlays/observe` installs only the Kordex inventory agent with read-only
inventory and maintenance-resource access. It does not install the maintenance
operator or grant NodeMaintenance mutation permissions. The agent retains
narrow `RegistrationRecovery` get/list/create access to submit recovery requests,
but this inventory-only profile does not provision the operations ledger or
operator. Registration recovery that requires the reservation-ledger Lease is
supported through self-managed/gke-fleet profiles; an existing unreadable ledger
causes recovery to fail closed. Set the registered `clusterID`, the reachable HTTPS management
origin, and an immutable agent image digest in the overlay before applying.
Create the `kordex-enrollment` Secret separately from a protected, short-lived
enrollment token; never commit that Secret or token to the overlay.

For each cluster, use a private copy of the `deployments/kustomize` tree so the
cluster ID, endpoint, image and registry settings cannot overwrite another
cluster's configuration. The default overlay intentionally uses the invalid
example registry and zero digest; Kustomize must not be applied until these
values are replaced with an approved image reference.

The guided dashboard flow adds `components/private-management-ca` only when a
CA Secret name is supplied, and adds a Deployment pull-secret patch only when
an image pull Secret name is supplied. Create those Secrets in
`kordex-system` before applying; only Secret names are written to manifests.

The operator and maintenance capabilities remain separate. Follow the
maintenance operator guide and independently verify its trust, policy, and
safety prerequisites before enabling any mutation component.

On-demand pod logs use the separate `overlays/observe-logs` overlay. This adds
only `get` permission for pods and pods/log to the read-only agent; the base
observe overlay remains without that permission. Enable it only when the
organization explicitly allows operator-initiated log retrieval. Kordex checks
the exact pod UID at the spoke, limits output, and clears the transient response
after retrieval or expiry. It adds no shell or exec permission and does not
collect logs into inventory.

## Optional outbound HTTP proxy

See [Outbound proxy and Enterprise CA configuration](../../docs/outbound-proxy.md).
Create the namespace-local `kordex-outbound-proxy` Secret first, then opt into
`hub/components/outbound-proxy` for Hub API/scheduler and
`components/agent-outbound-proxy` plus `components/operator-outbound-proxy` for
managed-cluster workloads. These components require the proxy Secret and do not
silently fall back to direct egress when it is missing.
