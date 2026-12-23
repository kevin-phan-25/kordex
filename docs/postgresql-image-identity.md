# PostgreSQL image identity configuration

KORDEX does not run a PostgreSQL workload in its production Helm charts. The
Helm Profile C charts consume the customer's existing PostgreSQL service through
the credentials Secret. PostgreSQL process UID/GID and persistent-volume
ownership therefore remain customer database deployment settings; no KORDEX
Helm UID/GID values are applicable. The customer supplies separate runtime and
migration database URLs with `sslmode=verify-full`, the required CA trust, and
the roles/grants defined by the bundled `postgres-runtime-grants.sql` contract.
The customer also owns database backup, restore, patching, and availability.

The connected Quickstart does manage a PostgreSQL pod. Its digest-pinned image
lock determines the exact image. The TLS-copy init container asks that image
for the `postgres` account's UID and GID at runtime and uses those values for
the ephemeral TLS files. It exits if the account is absent or root, so image
metadata is not a substitute for the actual account database. The currently
locked Alpine image reports `70:70` on both architectures; a compatible Debian
image normally reports `999:999`. Changing image locks still requires the
normal exact-digest scan, SBOM, compatibility and release qualification.

The `gke-private-lab` Kustomize overlay separately pins its PostgreSQL image
and applies `postgres-security-context.patch.yaml`. Its existing
Debian-oriented default is `runAsUser: 999`, `runAsGroup: 999`, `fsGroup: 999`, and
`runAsNonRoot: true`. If an independently qualified Alpine image is selected,
change all three numeric fields in that patch to `70` and change the image pin
in the same reviewed overlay change. Render with `kubectl kustomize` and verify
the exact image digest and security context before applying it.

## Persistent-volume safety

Do not change the UID/GID patch for a StatefulSet backed by existing PostgreSQL
data until the storage driver's `fsGroup` behavior and the volume's ownership
have been reviewed. `fsGroupChangePolicy: OnRootMismatch` avoids repeated
recursive ownership work when the volume root already matches, but Kubernetes
or a CSI driver may change group ownership when it does not. KORDEX does not
run a recursive `chown` against a PostgreSQL data volume and does not migrate
volume ownership automatically. An existing database image or identity change
requires a verified backup, an explicit storage-specific ownership migration
plan, and an isolated restore/upgrade qualification first.

For a CSI driver that does not apply `fsGroup`, remove `fsGroup` and
`fsGroupChangePolicy` from the site overlay and have the storage administrator
provision the data directory with the selected image user's numeric UID/GID
before PostgreSQL starts. Keep `runAsNonRoot`, `runAsUser`, and `runAsGroup`;
do not compensate by running PostgreSQL as root or changing an existing volume
owner automatically. Verify the mounted volume's numeric owner in a disposable
restore before applying the site-specific change.

Both the Quickstart and Kustomize database deployments use non-root PostgreSQL
server processes. The upstream Quickstart image's entrypoint may perform its
documented initial volume setup before dropping to its locked non-root user;
forcing the entire entrypoint to run under `runAsUser` is not supported by the
current Quickstart profile. Database runtime grants and schema migrations are
independent of the operating-system UID/GID and remain managed through the
existing initialization and migration contracts.

The self-hosted Helm profile and customer-managed database path do not create a
database PVC or alter database ownership. PostgreSQL image and storage
qualification remains specific to the exact image digest, architecture,
Kubernetes storage driver, and upgrade path; this configuration documentation
does not qualify an experimental image or authorize changing a retained
database.
