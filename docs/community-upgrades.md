# Community upgrade status and safe procedure

KORDEX Community Preview does **not yet have a qualified general in-place Hub,
Agent, Operator, or database upgrade and rollback procedure**. Do not use an
unverified candidate to upgrade production infrastructure.

Repeated installation of the same Quickstart source was tested and preserved
the disposable Hub state. The existing-Keycloak reconciliation and recovery
flow also passed its exact-source regression. Neither result proves a general
version upgrade, a database rollback, an Agent/Operator version-skew window,
or recovery of customer data after a failed rollout.

## Before changing versions

1. Confirm the exact source version, chart versions, image digests, Kubernetes
   versions, and database schema in use.
2. Review the exact candidate's `release-manifest.json`, signatures, provenance,
   SBOMs, and checksums through independently trusted verification material.
   Do not install mutable tags.
3. Ensure the current release has a version-specific supported-upgrade guide
   and that the exact source-to-target path is listed in the capability matrix.
   If either is missing, stop; the path is not qualified.
4. Before any separately authorized evaluation, create and verify an encrypted
   PostgreSQL backup and separately protect the customer-managed OIDC, TLS,
   signing, and secret-manager material. See
   [Backup and restore](community-backup-restore.md).
5. Test the exact candidate and restore plan in an isolated disposable
   environment with representative data. Verify migrations, login, tenant
   access, enrollment, inventory, audit verification, and Agent reconnection.

## Failure and rollback boundary

Helm rollback does not reverse PostgreSQL schema migrations. Do not roll back
charts across an incompatible schema and do not restore over the original
database. Keep the source database and backup intact, stop maintenance
dispatch, and use the exact candidate's tested recovery instructions. If those
instructions do not cover the observed migration state, preserve the evidence
and stop for an authorized recovery plan.

The current Community matrix disables host package, kernel, reboot,
Kubernetes-version, and provider upgrade operations. This page does not enable
or qualify those actions.
