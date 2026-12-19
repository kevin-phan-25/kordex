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
and does not start new Hub-authorized maintenance. If connectivity returns
while the identity is valid, ordinary identity rotation and synchronization
resume automatically without new enrollment or manual identity action. A lost
rotation response is resolved by probing the persisted pending identity after
restart; if the rotation did not commit, the Agent retries that same key with
the still-valid identity. If the identity has expired, routine rotation is
rejected. The Agent must remain fail-closed until the supported, separately
authorized registration recovery process issues a replacement identity and
advances fencing. This is not offline maintenance authorization.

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
and reports expiry, remaining validity, renewal window, last rotation, and
bounded renewal failure code. An expired identity is an error and recommends
the configured registration recovery workflow. The state file alone cannot
prove recovery eligibility, protected Lease ownership, Hub/relay reachability,
or trust-chain validity; those require separate live checks. Use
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
An unavailable Hub does not stop workloads, but a disconnection longer than
the remaining identity lifetime will require authorized recovery before
management synchronization resumes.

The implementation and tests in the identity-lifecycle candidate are source
level only. The persistent local Hub and managed clusters have not been
upgraded with this candidate; no live renewal, outage, or recovery acceptance
is claimed here.
