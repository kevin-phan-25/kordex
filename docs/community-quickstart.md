# Kordex Community Quickstart

This guide is for a disposable evaluation cluster. Use only a published,
verified Community candidate. Candidate qualification is not production
qualification.

For the packaged one-command path, start with [START-HERE](START-HERE.md). No
Community bundle is currently authorized for public download. Check the
[capability matrix](community-capability-matrix.md) and
[known limitations](community-known-limitations.md) for the exact tested
scope.

## Prerequisites

- A supported Kubernetes cluster and `kubectl` configured for the intended
  context.
- Helm for chart installation; Kustomize is included in `kubectl` for the
  manifest path.
- A verified Quickstart bundle and outbound access to the digest-pinned
  Community and upstream supporting images named by its release manifest.
- A trusted browser path to the installer-provided HTTPS endpoint. Quickstart
  provisions its evaluation TLS, PostgreSQL, and Keycloak OIDC dependencies;
  it does not require customers to create database grants, signing keys, or
  bearer tokens manually.
- Permission to install the selected Kordex resources. Read-only enrollment
  does not grant node maintenance mutation permissions. Maintenance execution
  requires a separate explicit configuration and the operator/admission
  components.

This is **Profile A: Connected Quickstart**. For production deployments that
reuse customer-managed PostgreSQL, OIDC, ingress, certificates, and secret
storage, use the existing Helm or Kustomize production path instead; see
[KORDEX deployment profiles](deployment-profiles.md). Quickstart's bundled
services are for evaluation and do not provide the customer's HA, backup,
retention, or identity-provider operations.

## Verify the candidate

Obtain the release archive and its independently distributed verification
material through an approved channel. Verify the archive signature and
checksums before extracting it. Compare the image references in
`release-manifest.json` with the artifacts you install. Do not install images
from mutable tags.

For an approved private registry, the image repository may be relocated while
the digest remains fixed. The mirror must provide the exact manifest digest in
the release manifest. For a disconnected transfer that requires an OCI-format
conversion, follow the signed image-lock procedure in
[Air-gapped deployment](air-gapped-deployment.md); do not edit the digest or
disable signature, provenance, or digest verification. Stop if the imported
image and its signed mirror record cannot be verified.

## Install and connect

Follow the candidate's `INSTALLATION.md` for the selected profile. Profile A
uses the bundled evaluation PostgreSQL and Keycloak path described above.
Profile C provisions no customer secrets: prepare PostgreSQL, OIDC, TLS, and
secret references through your existing services. Helm values must contain
secret references, not secret contents. The Kustomize guided enrollment uses a
short-lived token and a packaged helper to initialize the agent's public
empty-state marker. See [deployment profiles](deployment-profiles.md) for the
dependency owner and limitations of each path.

For Kustomize, keep the `observe` component set for inventory-only operation.
To enable supported maintenance in a private copy of the self-managed overlay,
set `maintenanceEnabled: "true"` and add
`../../components/agent-maintenance`; Helm uses `maintenance.enabled=true`.
Both opt-ins add the narrowly scoped maintenance permissions. Do not enable
them until the operator, admission webhook, trust material, and separate
approver are configured.

Start with the agent-only **observe** profile. It reads inventory and leaves
maintenance disabled. It retains the signed recovery request permissions needed
for recovery evidence; only the operator and fail-closed admission path can
authorize the protected Lease transfer. Review the rendered manifests and effective permissions
before applying them. Confirm that cluster enrollment is connected and that
node and workload inventory is fresh in the dashboard.

Kustomize namespace fields are intentional. Do not set a global namespace
override: the operations ledger and its cross-namespace RoleBindings must stay
in `kordex-operations-ledger`.

## Maintenance evaluation

For an initial evaluation, inspect readiness and blockers without authorizing
execution. To test a supported worker operation in a disposable cluster, first
install the operator, admission configuration, and trust material using the
candidate instructions. Then explicitly enable maintenance, configure the
approved signing key, and require a distinct authorized approver. Run
ValidateOnly before any signed drain request. Check the PDB, workload recovery,
node readiness, audit record, and reservation cleanup after the operation.

Do not use this Community candidate to perform host package, kernel, reboot, or
provider upgrade operations unless that exact operation and environment are
qualified by the current capability matrix.

## Remove Kordex

Use the candidate's [safe removal guide](community-uninstall.md) and the
deployment-specific operator instructions. Do not run a blanket
`kubectl delete -k` against an installed bundle: it can remove cluster-scoped
CRDs and safety state along with workloads.

## Troubleshooting and feedback

Start with Kubernetes events, deployment readiness, agent connectivity, and
inventory freshness. Do not share kubeconfigs, tokens, secrets, private keys,
or unredacted customer data. Use the repository's installation and security
issue templates for sanitized reports. Kordex does not require telemetry.
