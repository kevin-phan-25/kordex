# Self-hosted Kordex management plane

This Kustomize path installs the stateless Kordex API, scheduler, and dashboard
inside a site-managed Kubernetes cluster. It is provider-neutral and has no
runtime dependency on Google, AWS, Azure, or a public container registry. The
site supplies PostgreSQL, an OIDC provider, HTTPS ingress/TLS, DNS, and secret
management. The cluster agents connect outbound to the hub.

## Required site configuration

Copy this tree into a deployment-specific configuration repository or work
directory. Do not commit secret values.

1. Mirror and digest-pin the release images using the signed bundle procedure
   in `air-gapped-deployment.md`; configure the copied `self-hosted` and
   `self-hosted-migration` overlays with the offline helper.
2. Configure the hub OIDC issuer, client ID, audience, and dashboard URL. The
   offline helper can write them consistently into both the hub and migration
   settings copies when `KORDEX_HUB_OIDC_ISSUER`,
   `KORDEX_HUB_OIDC_CLIENT_ID`, and `KORDEX_HUB_DASHBOARD_URL` are set; set
   `KORDEX_HUB_OIDC_AUDIENCE` for an API-specific audience in access-token
   mode. ID-token mode requires the audience to match the client ID. If using a
   manually maintained tree, edit both `hub/base/settings.yaml` and
   `hub/overlays/self-hosted-migration/settings.yaml` identically. The issuer
   and its
   discovery/JWKS endpoints must be reachable from the API and dashboard over
   the site's trusted network. Set the dashboard URL to its external HTTPS
   origin. The offline helper sets `apiURL` from its positional hub HTTPS
   origin. If maintaining manifests manually, set `apiURL` in both settings
   copies to the HTTPS origin reachable by enrolled agents; it may be routed
   through a private Ingress or Gateway.
   In production mode, the dashboard URL must use HTTPS, including for a
   loopback-only installation. Configure the identity provider's callback as
   exactly `${dashboardURL}/api/auth/callback`. A TLS-terminating reverse proxy
   must preserve the browser-facing `Host` header, forward that authority in
   `X-Forwarded-Host`, and set `X-Forwarded-Proto: https`. It must also pass the
   request path, query, and cookies through to the dashboard. Replacing `Host`
   with an internal upstream name or omitting the forwarded HTTPS scheme can
   make the dashboard redirect the OIDC login request back to itself. For a
   local HTTPS gateway, use a certificate with the dashboard host/IP in its
   subject alternative names and trust its issuing CA in the browser and
   dashboard runtime; keep OIDC certificate verification enabled.
   The default token mode is `id_token`, where the API audience must equal the
   dashboard client ID. For RFC 9068 JWT access tokens, set
   `KORDEX_HUB_OIDC_TOKEN_MODE=access_token`, use a distinct API audience,
   `KORDEX_HUB_OIDC_ACCESS_CLIENT_ID` equal to the dashboard client ID, and
   `KORDEX_HUB_OIDC_ACCESS_REQUIRED_SCOPES`. The helper writes matching API and
   dashboard settings to both ConfigMaps. The provider must issue `typ=at+jwt`
   with the requested scopes; otherwise login/API requests fail closed.
3. Create `kordex-hub-credentials` in `kordex-management` through the site's
   secret manager. It must contain `databaseURL`, `migrationDatabaseURL`,
   `maintenanceSigningKey`, and a dedicated Ed25519 `auditSigningKey` for the
   API's signed audit download. Generate that key separately from the
   maintenance signing key and distribute its public trust bundle independently.
   The runtime database role must not have schema
   migration privileges; the migration role should have only the privileges
   required by the versioned migrations. The signing key must match the
   separately distributed public trust keys configured in each cluster.
   After the migration Job completes and before starting the API, grant the
   runtime role access to migrated objects without making it an owner or
   granting schema-creation rights. The migration role owns the schema objects.
   Use the verified grant script included at
   `hub/tools/postgres-runtime-grants.sql` in the release bundle. It expects the
   database roles `kordex_runtime` and `kordex_migrator`; configure those exact
   role names in the runtime and migration database URLs. Run it as a PostgreSQL
   administrator connected to the target database after the migration Job
   completes:

   ```sh
   psql --set ON_ERROR_STOP=1 "$POSTGRES_ADMIN_URL" \
     --file hub/tools/postgres-runtime-grants.sql
   ```

   The script grants the API/scheduler required table access while explicitly
   protecting append-only audit events, audit chain heads, security audit data,
   token revocations, and migration history. It grants no schema creation or
   object ownership to the runtime role. Rerun it after each schema migration
   and before starting or restarting the API and scheduler, so new tables receive
   the intended grants and protected tables retain their restrictions. Keep the
   migration URL restricted to the migration Job and the runtime URL restricted
   to the API and scheduler. Do not replace this procedure with broad ad hoc
   grants such as `GRANT ... ON ALL TABLES`.
4. Create `kordex-dashboard-identity` in `kordex-management` with key
   `session-secret`, containing at least 32 cryptographically random bytes.
   Keep it stable across dashboard restarts and replicas.
5. If the private registry requires authentication, create the configured
   image pull Secret (`kordex-registry` by default) in `kordex-management`.
   Configure trust for the private registry CA on every Kubernetes node.
   If the registry is unauthenticated, remove the `imagePullSecrets` entries
   from the three hub Deployments, migration Job, and one-time bootstrap Job in
   the deployment copy.
6. Provision a site-managed Ingress or Gateway with trusted HTTPS certificates
   for the dashboard and the API endpoint reachable by enrolled agents. Route
   browser requests to the dashboard and agent HTTPS requests to the API host.
   Both Services remain ClusterIP; only the selected Ingress/Gateway exposes
   the configured hosts. Keep that path private where the agent network allows.

For internal OIDC or PostgreSQL endpoints signed by a private CA, create
`kordex-management-ca` in `kordex-management` with the trusted PEM bundle under
key `ca.crt`. The bundle can contain the internal roots required by both
services. Since the Go `SSL_CERT_FILE` setting replaces Go's default root
bundle, include every public or internal root that the API, scheduler, and
migration process need to trust. Node's `NODE_EXTRA_CA_CERTS` adds the same
bundle to Node's default roots. Use `sslmode=verify-full` and
`sslrootcert=/var/run/kordex/ca/ca.crt` in the database URL when PostgreSQL
uses that CA. Render `hub/overlays/self-hosted-private-ca` and
`hub/overlays/self-hosted-migration-private-ca` instead of the default
overlays; they mount the CA read-only and configure Go and Node.js certificate
trust. The Secret contains public trust anchors, not a private key, and must
still be provisioned outside the release bundle.

For enterprise forward-proxy environments, include the opt-in Kustomize
component `hub/components/dashboard-outbound-proxy` in the Hub overlay and
create the `kordex-outbound-proxy` Secret in `kordex-management` with required
keys `http-proxy`, `https-proxy`, and `no-proxy` (mapped without `optional: true`
plus `KORDEX_PROXY_REQUIRED=true` so a missing Secret or key blocks Pod startup
instead of silently falling back to direct egress). Ordinary direct-egress
deployments omit that component and do not need the Secret. Include loopback,
internal Kubernetes service suffixes, and the internal Hub API host in
`no-proxy`, and include any proxy CA in `kordex-management-ca`.

The manifests intentionally contain no Kubernetes Secret payloads. Do not
replace this with committed base64 data. Use the organization's secret
operator, external secret integration, or a controlled pre-install process.

## Generate signing keys

The verified Community installer bundle includes tools/kordex-keygen for
Linux/amd64. It creates the Ed25519 seed format expected by the API and the
matching public operator trust bundle. Generate separate pairs for
maintenance authorization and audit exports:

    umask 077
    mkdir -p site-secrets
    ./tools/kordex-keygen --private-file site-secrets/maintenance.seed --public-file site-secrets/keys.json
    ./tools/kordex-keygen --private-file site-secrets/audit.seed --public-file site-secrets/audit-keys.json

Store both private seed files in the site's secret manager. The
kordex-hub-credentials Secret must provide maintenanceSigningKey and
auditSigningKey from those files, in addition to the runtime databaseURL.
Distribute only keys.json to the managed-cluster operator. The utility refuses
to overwrite existing key files; back up private keys before replacing them.

## Bootstrap the first organization administrator

The first administrator must be provisioned before exposing the OIDC-backed
dashboard. Create the user's account in the configured identity provider and
obtain its exact OIDC sub value from the provider's administrative interface.
Do not use an email address unless it is the actual sub.

After the migration Job has completed and runtime database grants are in place,
create the short-lived bootstrap input Secret using the site's secret manager.
It contains only the organization name and the exact OIDC subject; it is not an
API credential. For a manually managed disposable installation, the equivalent
commands are:

    set -eu
    umask 077
    bootstrap_input_dir=$(mktemp -d)
    bootstrap_secret_created=0
    cleanup_bootstrap_inputs() {
      if [ "$bootstrap_secret_created" -eq 1 ]; then
        kubectl delete secret -n kordex-management kordex-first-organization --ignore-not-found >/dev/null 2>&1 || true
      fi
      rm -rf "$bootstrap_input_dir"
      unset KORDEX_INITIAL_ORGANIZATION_NAME KORDEX_INITIAL_ADMIN_SUBJECT
    }
    trap cleanup_bootstrap_inputs EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    printf 'Initial organization name: ' >&2
    IFS= read -r KORDEX_INITIAL_ORGANIZATION_NAME
    printf 'Exact OIDC subject for the first administrator: ' >&2
    IFS= read -r KORDEX_INITIAL_ADMIN_SUBJECT
    printf '%s' "$KORDEX_INITIAL_ORGANIZATION_NAME" > "$bootstrap_input_dir/organization-name"
    printf '%s' "$KORDEX_INITIAL_ADMIN_SUBJECT" > "$bootstrap_input_dir/admin-subject"
    kubectl create secret generic kordex-first-organization -n kordex-management --from-file=organization-name="$bootstrap_input_dir/organization-name" --from-file=admin-subject="$bootstrap_input_dir/admin-subject"
    bootstrap_secret_created=1
    unset KORDEX_INITIAL_ORGANIZATION_NAME KORDEX_INITIAL_ADMIN_SUBJECT
    kubectl apply -k hub/overlays/self-hosted-bootstrap
    kubectl wait -n kordex-management --for=condition=complete job/kordex-first-organization --timeout=5m
    kubectl logs -n kordex-management job/kordex-first-organization
    kubectl delete secret -n kordex-management kordex-first-organization
    bootstrap_secret_created=0
    kubectl delete job -n kordex-management kordex-first-organization
    rm -rf "$bootstrap_input_dir"
    trap - EXIT HUP INT TERM

The Job runs the digest-pinned control-plane image as a one-shot offline
provisioner. It has no Service, ingress, or service-account token. It uses the
runtime database URL, creates the organization and first administrator
membership atomically, and records both changes in the organization's audit
chain. The initial subject receives the administrator role. The command fails
without changes if any organization already exists; normal OIDC administrator
workflows manage later memberships. Delete the input Secret and completed Job
after verifying success. Do not expose the development bootstrap bearer on an
OIDC listener.

The bootstrap overlay's NetworkPolicy permits only cluster DNS and PostgreSQL
egress. For an in-cluster PostgreSQL service, label its namespace and pods with
`kordex.io/egress-role=postgres`, matching the policy selector. Review the
policy for an external database or nonstandard port before applying it; the job
fails closed when the database endpoint is not allowed.

## Install and upgrade

Run the following commands from the root of the configured Kustomize tree. For
an offline helper output, this is the output directory; the hub manifests live
under its `hub/` subdirectory. First create the namespace and provision the
Secrets listed above. Then apply the migration Job and wait for it to complete
before starting API replicas. This avoids serving requests against an old
schema:

```sh
kubectl apply -f ./hub/overlays/self-hosted-migration/namespace.yaml
kubectl apply -k ./hub/overlays/self-hosted-migration
kubectl wait -n kordex-management --for=condition=complete job/kordex-migrate --timeout=10m
# Create the one-time kordex-first-organization Secret as described above.
kubectl apply -k ./hub/overlays/self-hosted-bootstrap
kubectl wait -n kordex-management --for=condition=complete job/kordex-first-organization --timeout=5m
kubectl delete secret -n kordex-management kordex-first-organization
kubectl apply -k ./hub/overlays/self-hosted
kubectl rollout status -n kordex-management deployment/kordex-api --timeout=5m
kubectl rollout status -n kordex-management deployment/kordex-scheduler --timeout=5m
kubectl rollout status -n kordex-management deployment/kordex-dashboard --timeout=5m
```

The API, scheduler, and dashboard each run two replicas, with a
`minAvailable: 1` PodDisruptionBudget and preferred anti-affinity across node
hostnames. Keep at least two schedulable nodes if voluntary node maintenance
must preserve one replica of each component. The budgets constrain voluntary
evictions; they do not provide database failover, application-level health, or
a measured availability target.

The scheduler exposes `/healthz` and `/readyz` on pod port 8081. Readiness
requires a successful database-backed tick within 15 seconds; liveness only
reports that the process is serving probes. Startup, readiness, and liveness
probes are configured for the API, scheduler, and dashboard Deployments.

The default hub overlay does not create Ingress resources. For opt-in HTTPS
routing, edit `overlays/self-hosted-ingress/ingress-settings.yaml` with the
API host, dashboard host, installed IngressClass, and names of pre-created API
and dashboard TLS Secrets in `kordex-management`, then apply:

```sh
kubectl apply -k ./hub/overlays/self-hosted-ingress
```

The overlay routes each host to its matching API or dashboard Service and does
not create the IngressClass, TLS Secrets, certificates, or controller.
Configure HTTP redirect behavior on the selected controller. After securely
transferring the certificates and private keys to the deployment
administrator's workstation, create the referenced Secrets with:

```sh
kubectl -n kordex-management create secret tls kordex-api-tls \
  --cert=/secure/path/api-fullchain.pem \
  --key=/secure/path/api-private-key.pem
kubectl -n kordex-management create secret tls kordex-dashboard-tls \
  --cert=/secure/path/dashboard-fullchain.pem \
  --key=/secure/path/dashboard-private-key.pem
```

Keep the key out of source control and shell history, and set the actual
hostnames in the ingress settings; the overlay routes those names and sets the
dashboard's `apiURL` and `dashboardURL` to the matching HTTPS origins.

The `self-hosted-ingress` overlay includes ingress-only NetworkPolicies that
allow the API and dashboard ports from pods labeled
`app.kubernetes.io/component=controller` in the `ingress-nginx` namespace.
Edit `overlays/self-hosted-ingress/network-policy.yaml` to match the actual
Ingress controller namespace and pod labels before applying it. These ingress
policies do not restrict egress.

For an in-cluster PostgreSQL and OIDC deployment, the opt-in
`self-hosted-restricted-egress` overlay combines the ingress overlay with
component-scoped egress policies for the API, scheduler, migration Job, and
dashboard. Its peer selectors require both the PostgreSQL and OIDC namespaces
and pods to carry `kordex.io/egress-role=postgres` or
`kordex.io/egress-role=oidc`. The dashboard policy allows HTTPS to the sample
ingress-nginx controller because its configured API URL uses that HTTPS
ingress, when traffic routes to those pods inside the cluster. If the public API
hostname resolves to an external load balancer, add its exact CNI-visible
destination CIDR or use a private DNS route. Adapt selectors and allowed ports
to the actual services. External
database/identity endpoints require narrowly reviewed destination CIDRs or an
egress gateway; NodeLocal DNS requires a cluster-specific rule. The overlay
does not restrict the agent or operator.

NetworkPolicies are additive. Remove or narrow any other policy that grants
broader egress, and verify the selected CNI enforces these rules. For the
restricted overlay, apply the egress policies before the separate migration
Job so that the Job starts with its intended egress boundary, then apply the
restricted overlay after the migration completes.

The restricted-overlay installation sequence is:

```sh
kubectl apply -f ./hub/overlays/self-hosted-migration/namespace.yaml
# Provision required Secrets and the documented peer labels first.
kubectl apply -f ./hub/overlays/self-hosted-restricted-egress/network-policy-egress.yaml
kubectl apply -k ./hub/overlays/self-hosted-migration
kubectl wait -n kordex-management --for=condition=complete job/kordex-migrate --timeout=10m
kubectl apply -k ./hub/overlays/self-hosted-restricted-egress
kubectl rollout status -n kordex-management deployment/kordex-api --timeout=5m
kubectl rollout status -n kordex-management deployment/kordex-scheduler --timeout=5m
kubectl rollout status -n kordex-management deployment/kordex-dashboard --timeout=5m
```

Use the restricted overlay instead of applying `self-hosted` or
`self-hosted-ingress` as the workload install; it includes both HTTPS ingress
and egress policies. The default `self-hosted` overlay includes neither ingress
nor egress NetworkPolicies.

Before each release upgrade, back up PostgreSQL and review the release
migration notes. Kubernetes Jobs are immutable: delete the completed migration
Job, apply the updated migration overlay, wait for it to complete, then apply
the updated workload overlay. Do not delete or recreate the database as part
of this process.

Render and inspect both overlays before applying them in a production site:

```sh
kubectl kustomize ./hub/overlays/self-hosted-migration > /tmp/kordex-migrate.yaml
kubectl kustomize ./hub/overlays/self-hosted > /tmp/kordex-hub.yaml
kubectl kustomize ./hub/overlays/self-hosted-restricted-egress > /tmp/kordex-hub-restricted.yaml
kubectl diff -f /tmp/kordex-migrate.yaml
kubectl diff -f /tmp/kordex-hub.yaml
kubectl diff -f /tmp/kordex-hub-restricted.yaml
```

For an offline release, run the configuration helper from the verified bundle
as described in `air-gapped-deployment.md`. It verifies the signed bundle
and image lock, rewrites hub images to private registry digests, and configures
the registry pull Secret name. It does not create database, OIDC, TLS, or
identity credentials. Keep the hub's image digests aligned with the same
release bundle used for spoke agents and operators.

## Operational boundaries

* PostgreSQL HA, backup, restore, TLS, and network policy are site-managed.
* OIDC must be available inside the restricted network; the platform does not
  require a public identity service but does require the configured issuer.
* Agents require outbound TLS to the configured hub. The hub does not connect
  inbound to Kubernetes API servers.
* Air-gapped host upgrades need internally mirrored, approved OS package
  repositories reachable by the managed hosts. Cloud provider adapters remain
  optional and disabled unless explicitly configured.
* The host-upgrade and provider-native execution gates remain disabled by
  default. Installation and image mirroring do not qualify upgrade safety.
