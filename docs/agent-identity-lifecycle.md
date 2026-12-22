# Agent identity lifecycle

The Agent's Ed25519 management identity is separate from the optional X.509
mTLS transport certificate. The management identity is short-lived (the Hub
currently issues it for 24 hours) and is used to authenticate signed Agent
requests. mTLS CA, hostname, certificate validity, and certificate-to-cluster
mapping checks remain mandatory when that transport profile is enabled.

## Renewal and disconnection behavior

The Agent rotates its Ed25519 identity while the current identity is still
accepted by the Hub. The default renewal window is 12 hours. Operators may set
`identityRenewalWindow` in Helm values or `identityRenewalWindow` in the
Kustomize Agent settings ConfigMap; the value is passed as
`KORDEX_AGENT_IDENTITY_RENEWAL_WINDOW`. Accepted durations are at least one
minute and less than 24 hours. The value controls when rotation starts; it does
not extend the server-issued expiry.

When the Hub or relay is unavailable, the Agent continues bounded retries with
exponential backoff capped at five minutes and jitter. Kubernetes workloads
continue independently. The Agent reports failed management synchronization
and does not start new Hub-authorized maintenance. The communication key has a
24-hour lifetime and is proactively rotated in the configured window. A
separate Ed25519 renewal key is provisioned only after the Hub advertises the
renewal contract. It is bound to the permanent managed-cluster ID, active
registration ID, and immutable Kubernetes UID; its signature is accepted only
by the renewal endpoints and it cannot authenticate ordinary Agent APIs or
authorize maintenance. The default renewal-key lifetime is 30 days, configurable
on the Hub from 8 to 90 days, and it is rotated with overlapping old/new proof
within the configured bounded rotation window (default 7 days).

If connectivity returns after the communication key expires but before the
renewal key expires, the Agent automatically obtains a fresh communication key
and resumes synchronization. The renewal request binds a new Ed25519 key,
cluster UID, registration, active renewal-key ID, expected current communication
key ID, and idempotency request ID. The expected current key is a transactional
compare-and-swap: concurrent distinct requests based on one identity cannot
both replace it, while an exact retry returns the durable original result. The
Hub checks current registration, revocation, trust expiry, replay state, and
key proof in one database transaction. Idempotency records remain retained
for the validity of the key that authorized them, even when the shorter retry
window has elapsed, so a late exact retry cannot become a new renewal. The
Agent persists its pending key and request before
network activity, so interruption retries the same request. After successful
renewal, the old communication key is rejected. Renewal keys are stored in the
same protected Agent state file (mode 0600), are never emitted in diagnostics,
and are revoked when the Agent registration is revoked, retired, abandoned, or
changed during recovery/transfer. If renewal authority expires or is rejected,
the Agent remains fail-closed and requires the existing audited registration
recovery process; it never accepts an expired or revoked key. This mechanism is
not offline maintenance authorization, does not bypass a local Operator veto,
and does not transfer Hub authority.

The protected Agent state stores the observed identity expiry, configured
renewal window, last successful rotation, and a bounded failure timestamp/code.
Failure codes contain no raw error, token, endpoint, key, or cluster identity.
Failure status is persisted at most once per 15 minutes per unchanged failure
code. The Agent `/readyz` response reports identity state and remaining seconds
alongside synchronization readiness; `/healthz` remains a liveness check. The
organization-scoped cluster inventory independently reports the Hub's
credential status (`Valid`, `Expired`, `Revoked`, `NotEnrolled`, or `Unknown`)
and the Hub-recorded identity expiry. Heartbeat connection is a separate
field; the dashboard keeps both separate from node health and inventory
freshness. Its summary counts expired identities and identities expiring within
24 hours. That is an early warning only: an Agent may have a custom renewal
window, which Doctor reports from the Agent's protected state. If every
registered cluster is disconnected or stale, fleet health remains unknown even
when retained workload history contains no active issue record.

## Doctor

`kordex-doctor --agent-identity-state PATH --output json` reads only selected
non-secret lifecycle fields from a protected Agent state file. It refuses
symlinks and files accessible to group or other users, never prints the file,
and reports communication-key expiry, bounded renewal-authority expiry,
remaining validity, renewal window, last rotation, and bounded renewal failure
code. An expired communication key with still-valid renewal authority is
reported as renewal pending and recommends restoring outbound Hub connectivity;
an expired/rejected renewal authority is an error and recommends the configured
registration recovery workflow. The state file alone cannot prove recovery
eligibility, protected Lease ownership, Hub/relay reachability, or trust-chain
validity; those require separate live checks. Use
`--security --cert PATH` for the configured X.509 certificate checks.

## Recovery and qualification limits

Routine rotation uses the still-valid Agent identity and does not require
manual approval. Expired identity replacement is a separate privileged
registration recovery, requiring the registered recovery authority, local
Lease validation, and a monotonic fencing advance. The default `two_person`
profile requires a distinct eligible human approver. A personal/development
deployment can explicitly configure `single_owner` only with OIDC, a strong
ACR step-up, and fresh independent evidence signed by a newly generated Agent
identity. Enterprise deployments remain locked to `two_person`. Account
presence does not establish that two people are available. Never lower a
saved policy during an incident unless an administrator explicitly changes it
through the audited, strongly authenticated configuration API before a
recovery request is pending. Never restore or reuse an
expired private key to avoid that workflow.
An unavailable Hub does not stop workloads. After an Agent upgrade, an existing
registration whose communication identity is still valid can authenticate to
the Hub and provision bounded renewal trust automatically; its registration ID,
cluster UID, audit history, and fencing state are preserved. A legacy identity
that has already expired before renewal trust was established cannot bootstrap
that trust and still requires the existing authorized recovery workflow once.
After bounded renewal trust is established, an outage may exceed the
communication-key lifetime and reconnect automatically while the separate
renewal authority remains valid. Expired or revoked renewal authority still
requires audited recovery.

The renewal implementation has focused Agent runtime tests and a disposable
PostgreSQL-backed HTTP API test covering trust registration/rotation, expired
communication-key renewal, idempotent retry, obsolete-key rejection, wrong-UID
rejection, and registration revocation. This is runtime evidence for those
paths, not deployment qualification: the persistent local Hub and managed
clusters have not been upgraded with this candidate. Multi-hour/day outage,
full backup restoration, and live cluster reconnection acceptance remain open.
