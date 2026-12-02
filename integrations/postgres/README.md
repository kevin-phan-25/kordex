# PostgreSQL 17 image candidate

The current GKE private-lab overlay pins PostgreSQL image index
`sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32`.
The candidate base is
`docker.io/library/postgres:17.12-alpine3.24@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73`.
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
