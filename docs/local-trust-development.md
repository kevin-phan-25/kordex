# Local development trust integration

This profile runs real PostgreSQL instances with the existing real-process
trust-state, recovery-signer, and replay-registry integration suites. It is a
disposable development workflow, not production trust bootstrap, a customer
deployment, or M3 acceptance. The tests also use an in-process test witness;
that fixture is not an independently administered production witness.

## Prerequisites

- Linux with Podman and its local container engine available.
- Go, Python 3, OpenSSL, and the Python standard library.
- Enough local disk for the pinned PostgreSQL image and three database volumes.
- No Docker daemon or public image publication is required. The PostgreSQL
  image is pinned by digest; Podman pulls that exact image only if it is absent.

The profile binds PostgreSQL ports to `127.0.0.1` on dynamically assigned
ports. It does not alter existing Kordex containers. Each resource has a
random project ID and ownership labels; cleanup refuses resources with other
labels.

## Start and verify

```sh
make dev-up
make dev-check
make dev-status
```

`dev-up` generates distinct disposable signing and mTLS identities and starts
three separate PostgreSQL clusters for authority state, recovery authority, and
the witness test database. Private keys and generated database credentials are
stored under `${XDG_STATE_HOME:-~/.local/state}/kordex/dev-trust` with private
directory and file permissions. Override that location with
`KORDEX_DEV_STATE_DIR` before the first start. Do not place it inside the Git
worktree or a synchronized/public folder.

`dev-check` executes the existing PostgreSQL-backed Go service integration
tests. Those suites build and run actual trust-state, recovery-signer, and
replay-registry processes; verify TLS client authentication, bearer
authentication, durable compare-and-swap, concurrency, replay rejection,
service restart, PostgreSQL restart, stale-state rejection, and recovery
behavior. Test-specific databases use unique names in the persistent local
clusters. Full test logs are retained outside the repository under
`diagnostics/` with mode 0600. Database URLs are passed only through the child
process environment and are scrubbed from captured diagnostics. Scratch
databases from successful checks are removed; databases from failed checks
remain available for diagnosis.

The test suites generate separate short-lived principals for each run so test
keys cannot accidentally become service credentials. The persistent fixture
is intended for local service integration and is checked to remain explicitly
development-only. Neither set of keys is valid production or qualification
material.

## Shutdown and state

```sh
make dev-down
make dev-up
```

Normal shutdown stops only this profile's labeled PostgreSQL containers. It
preserves the named volumes, generated identities, credentials, and logs.
Restarting the profile reuses the same database clusters and identity fixture.
The E2E suites independently restart services and PostgreSQL and verify durable
state. Runtime state should be backed up with the same care as other local
development data.

For explicit destructive cleanup only, first inspect the project ID in
`stack.json`, then supply that exact ID:

```sh
KORDEX_DEV_RESET_PROJECT_ID=<exact-project-id> make dev-reset
```

Reset removes only containers and volumes carrying the matching stack and
project labels, then removes this profile's local credentials and development
identities. It is intentionally separate from `dev-down`.

## Troubleshooting

- `podman info` should succeed for the current user. Rootless Podman is
  supported when its user service is available.
- If `make dev-up` reports a missing prerequisite, install that named local
  tool and retry; no cloud account is needed.
- If PostgreSQL does not become ready, inspect the private diagnostics path
  printed by the command and the matching container logs. Do not remove its
  volume to force recovery.
- If a stack manifest or resource ownership check fails, stop and inspect the
  exact manifest and Podman labels. The bootstrap fails closed rather than
  adopting or deleting an unknown container or volume.
- `make dev-check` keeps failed-run databases and logs for diagnosis. A later
  run uses fresh, uniquely named databases; successful-run scratch databases
  are removed while the three PostgreSQL volumes remain intact.

This trust profile exercises the trust components and their actual database
boundaries; it does not itself start the control plane. A separate fresh
Community Compose installation was exercised on 2026-12-04 using the pinned
PostgreSQL digest and credentials outside Git. Migrations, readiness, and
health passed. The actual agent enrolled against the existing three-node K3s
lab through a temporary private IAP tunnel and delivered a complete three-node
snapshot before normal revocation. A separate process-level registration smoke
verified restart without the one-time enrollment token and then revocation.
PostgreSQL was restarted, and a full Compose down/up preserved its named
database volume; the control-plane container also recovered and the three-node
inventory remained available.
Evidence is stored privately at
`${XDG_STATE_HOME:-~/.local/state}/kordex/qualification/fresh-community-registration.json`.
This demonstrated installation, enrollment, inventory, and persistence; it did
not run a campaign, install an agent/operator into Kubernetes, execute host
maintenance, or establish production qualification. Podman Compose's direct
container restart is blocked by the completed one-shot migration dependency;
re-running the control-plane service with `up -d --no-deps control-plane`
reapplies the migration service and starts it successfully.

## Verification record

On 2026-12-04 UTC, `make dev-up`, `make dev-check`, `make dev-down`, and
`make dev-status` were exercised on Linux/amd64 with local Podman. Both
PostgreSQL-backed Go service E2E suites passed, including service and database
restart, durable CAS/replay behavior, fail-closed database outage, rollback
floor checks, and certificate/authentication rejection. The complete stack was
stopped and restarted without changing the fixture manifest or database
contents. Focused bootstrap/identity tests and race tests for the trust-state,
replay-registry, and signer command packages passed. Private run diagnostics
remain under the local state directory, not in Git. This is partial local
development evidence for UPG-12 and UPG-18; it is not customer trust
verification, formal qualification, or M3 acceptance. The test witness is an
in-process fixture, and no persistent control-plane/agent/operator installation
is launched by this profile.
