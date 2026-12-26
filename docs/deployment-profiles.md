# KORDEX deployment profiles

KORDEX uses one Hub, Agent, Operator, Dashboard, relay, API, and security
contract across its deployment profiles. A profile selects who operates the
supporting services and how images reach the cluster; it does not create a
separate product architecture.

| Profile | Dependency owner | Use |
| --- | --- | --- |
| A — Connected Quickstart | KORDEX installer provisions PostgreSQL and Keycloak for evaluation; the customer supplies Kubernetes and outbound image-registry access. | Disposable evaluation and onboarding rehearsal. |
| B — Offline / air-gapped | Customer supplies the internal registry, DNS, time, trusted CA, database, and OIDC provider unless the exact bundle explicitly includes a verified dependency archive. | Installation in a restricted or disconnected network. |
| C — Customer-managed services | Customer operates PostgreSQL, OIDC, ingress/TLS, and secret storage; KORDEX consumes configured endpoints and secret references. | Production-oriented adoption of existing enterprise services. |

No Community bundle is currently authorized for public download. A profile's
implementation or source tests do not qualify every image set, offline bundle,
platform, or upgrade path. Check the exact release manifest, capability matrix,
known limitations, signatures, SBOMs, and checksums for the candidate being
considered.

For optional enterprise egress proxy and private-CA configuration across
profiles, see [Outbound proxy and Enterprise CA configuration](outbound-proxy.md).

## A — Connected Quickstart

The packaged `kordex install --profile quickstart` path provisions its
evaluation PostgreSQL and Keycloak services, private TLS materials, database
initialization and migration, and initial browser-guided administrator setup.
It pulls the exact digest-pinned KORDEX and supporting images from the
registries named in the verified bundle. The upstream supporting images are
retrieved by the customer; they are not included in the Community release
archive unless the release manifest explicitly says otherwise.

Use a disposable Kubernetes cluster. The default enrollment mode is
observe-only. The Quickstart's single-replica stateful services are not a
substitute for an operator-managed production database or identity service.
See [Quickstart](community-quickstart.md) for prerequisites and the bounded
customer journey.

## B — Offline and air-gapped

Use the signed offline package procedure in
[Air-gapped deployment](air-gapped-deployment.md). Verify the outer archive,
OCI digests, signatures, provenance, SBOMs, and checksums before transferring
it through the approved process. Import only into the configured private
registry; retain the verified manifest-to-digest mapping.

Before installation, provide internal DNS and time synchronization, the
management endpoint, TLS trust, the database service, and an OIDC provider
that meets the configured issuer, audience, and recovery-assurance contract.
The current offline procedure does not claim to include a complete offline
OIDC service or every optional supporting image. Mirror additional dependencies
only when the selected bundle's manifest and applicable redistribution terms
cover them. Installation must complete without Internet access only for the
specific verified bundle and procedure; this is not established by source-tree
tests alone.

An entirely disconnected cluster cannot send live inventory or receive new
central commands. Do not describe stale observations as current health.

## C — Customer-managed PostgreSQL and OIDC

Use the existing production Helm or Kustomize deployment with the customer's
PostgreSQL, OIDC provider, ingress, TLS/PKI, and secret manager. Supply
credential references through the documented Secret contract; do not place
passwords, private keys, bearer tokens, or generated credentials in values
files or command output. Configure TLS verification and the exact OIDC issuer,
audience, token mode, and recovery assurance expected by the deployment.

The customer owns database availability, grants, backups, restore testing,
identity-provider availability and MFA policy, ingress/DNS, certificate
rotation, and private-registry access. KORDEX owns its API contracts, schema
migrations, local Operator safety, authorization checks, and audit behavior.
Review the [Helm](../deployments/helm/README.md),
[Kustomize](kustomize-hub.md), [upgrade](community-upgrades.md), and
[backup/restore](community-backup-restore.md) instructions before deployment.
General in-place upgrade and production disaster-recovery procedures remain
unqualified unless the exact compatibility matrix says otherwise.

## Image, TLS, and change controls

- Install only digest-pinned images from a verified release manifest. A tag
  alone is not an image identity.
- For private registries, preserve the image digest and verify the mirror
  mapping using the bundle's signed evidence.
- Use customer-trusted TLS roots and verify server names. Do not disable
  certificate validation to work around routing or CA errors.
- Keep Hub, database, OIDC, and signing credentials in the approved secret
  store. Never copy a reusable token into a shell transcript or diagnostic.
- Back up the database and separately protect identity-provider configuration,
  TLS trust, and signing keys before a version change. Restore only into an
  isolated target using the documented procedure.
- Do not enable host, kernel, or Kubernetes upgrade operations unless the
  exact platform and operation are runtime-qualified and enabled by policy.

## Known boundaries

Profile A requires outbound registry access and is intended for evaluation.
Profile B requires a complete, signed bundle and customer-managed internal
services; a private registry by itself does not make a deployment air-gapped.
Profile C is designed to adopt existing customer services, but each external
provider and configuration must meet the published compatibility matrix.
Cross-profile or version upgrades are not implied by successful fresh
installation. See [known limitations](community-known-limitations.md) and the
[capability matrix](community-capability-matrix.md).
