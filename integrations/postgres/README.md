# PostgreSQL 17 image candidate

The PR candidate adds a native ARM64 BusyBox source-build path from the pinned
Alpine aports recipe in `../alpine-busybox/source.lock`. Before release, the
image must verify package hashes and the ephemeral APK signature, then pass
the existing image scan, SBOM, and runtime checks. The signing private key is
confined to the disposable builder; the final image must not retain that key.

The current GKE private-lab overlay pins PostgreSQL image index
`sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32`.
The candidate base is
`docker.io/library/postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73`.
Registry inspection confirmed that the AMD64 and ARM64 child-manifest digests
are identical between those indexes. This keeps the current PostgreSQL 17.12,
Alpine/musl, PGDATA, entrypoint and UID/GID deployment contract; it is not a
Debian-to-Alpine persistent-volume migration.

The derivative replaces only hash-locked Alpine packages and rebuilds the
official `gosu` source at a pinned commit. The PostgreSQL data directory and
entrypoint remain supplied by the pinned Docker Official Image. The release
candidate still requires independent review, hosted multi-platform build and
scan evidence, and build-authority approval. Do not deploy it to a persistent
volume whose actual initializer image has not been verified against this
platform-manifest contract.

## Persistent-volume compatibility

Do not decide compatibility from PostgreSQL major version, a successful server
start, or the image tag currently present in a manifest. For an existing volume,
the operator must verify its actual initializing image (from retained Pod
`imageID`/deployment evidence), architecture child digest, PostgreSQL major,
numeric server UID/GID, `PGDATA` relative to the mount, libc/collation provider,
database locale metadata, and all user-defined collations. If any source fact is
unknown, stop and use a new volume plus a reviewed logical migration. Never
reinitialize or recursively chown an existing volume as a compatibility test.

For the GKE private-lab contract, the Pod overrides the Alpine image's
`postgres` account (70:70) with numeric UID/GID 999:999. The candidate preserves
that override, the `/var/lib/postgresql/data` volume, nested
`PGDATA=/var/lib/postgresql/data/pgdata`, and the upstream entrypoint/init
scripts. In a disposable volume initialized by the exact currently pinned
Alpine PG17 image index (`sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32`), the source and candidate AMD64 child digests matched. The
server ran as numeric 999:999 and `PGDATA` remained owned by 999:999. Alpine's
`postgres` account is 70:70. The names `systemd-oom` and `ping` previously
reported for numeric 999:999 were injected by Podman's host passwd/group files;
they are not Alpine identities or part of the Kubernetes contract. A table
with accented, composed/decomposed, and case-varying text, a B-tree text index, and a
fixture recording migration 017 retained its locale metadata, index ordering,
and migration marker across this exact-image replacement. This is evidence for
that Alpine-to-derived-Alpine path only. It does not prove compatibility for an
unknown initializer or every application collation.

### Debian/glibc to Alpine/musl: no in-place replacement

A disposable PostgreSQL 17.12 Debian/glibc database was initialized with
`en_US.utf8` and populated with indexed text containing case, accents,
composed/decomposed characters, and locale-sensitive letters. The same data
volume was then started with the candidate as UID/GID 999. PostgreSQL started
successfully, but retained `datcollversion=2.41` while the target's actual libc
collation version was `NULL`; the server emitted no warning. A forced sequential
sort and a forced scan of the existing B-tree index returned different orders.
This demonstrates that startup and readiness do not establish compatibility.
Direct PVC replacement and `pg_upgrade` across this libc/provider boundary are
not supported. Running `REINDEX` after mounting the old cluster is not an
approved generic conversion: it changes ordering semantics, does not create
missing locales, and requires complete coverage of database and system
collations and their dependent indexes.

Use this bounded logical-migration path when moving a verified Debian/glibc
cluster to this Alpine image:

1. Quiesce application writes. Capture and verify a PostgreSQL backup and
   record `server_version`, each database's `datlocprovider`, `datcollate`,
   `datctype`, `datcollversion`, extensions, and every non-default collation
   (`pg_collation` provider, locale, and version). Preserve the source volume
   unchanged.
2. If any required source collation cannot be mapped to an explicitly reviewed
   target collation, stop. Do not restore traffic to a partially converted
   database. The example below uses ICU `en-US`; it is not asserted to be
   semantically identical to glibc `en_US.utf8` for every application.
3. Initialize a **new** target data volume with the candidate and a target
   locale selected by the application owner, for example
   `POSTGRES_INITDB_ARGS="--locale-provider=icu --icu-locale=en-US --encoding=UTF8"`.
   Create target databases explicitly with the matching ICU provider/locale.
   Restore roles/globals through the approved secret-handling procedure; do not
   put passwords in shell arguments or commit credentials.
4. Export each database logically and restore schema/data into the target (the
   disposable check used `pg_dump -Fc` and `pg_restore --no-owner --no-acl`).
   Normal indexes are recreated from the schema on the target and therefore
   built under its collation. Explicit source libc `CREATE COLLATION` objects
   require a reviewed locale mapping before restore; otherwise restore must
   fail closed. Do not copy `PGDATA` or use a physical restore for this
   cross-libc migration.
5. Verify extensions, ownership/grants, schema and migration history, row
   counts or application-specific consistency checks, target collation
   metadata, and equality between indexed and sequential sort results for
   representative application data. Keep writes stopped until an operator
   accepts those checks. Cut over only to the new volume; retain the source
   read-only and unchanged through the rollback decision. Once the target accepts
   writes, returning to the old volume requires a separate data-reconciliation
   plan, not a blind endpoint rollback.

The disposable logical-restore check created a fresh Alpine target using ICU
`en-US`, restored the indexed text and migration-017 fixture, and verified that
the restored sequential and indexed order agreed. This is a migration-path
smoke test, not production data qualification. Same-provider libc version
changes may also require rebuilding affected indexes before refreshing recorded
collation versions; that procedure is outside this candidate's deployment
approval.
