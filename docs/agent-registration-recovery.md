# Agent registration recovery

KORDEX never transfers a connection Lease because its renewal time elapsed.
When an agent observes a Lease held by a different registration, it stops
operation synchronization and submits a signed snapshot through the restricted
registration-recovery endpoints. A pending replacement registration cannot use
inventory, ordinary agent APIs, or maintenance execution. The Lease remains
unchanged while an operator and an independent approver review the recovery.

KORDEX keeps these identities distinct:

- **Managed-cluster identity:** the permanent `clusters.id`. It owns the
  organization, site, fleet, policies, campaigns, operations, reservations and
  audit history. Recovery never replaces this value.
- **Kubernetes cluster UID:** the immutable API-server identity read from the
  `kube-system` namespace. The hub compares it with the registered UID and the
  local operator reads it independently.
- **Agent registration identity:** the active Lease holder and authenticated
  registration ID. It can change only through authorized recovery.
- **Agent key identity:** the Ed25519 key ID attached to the active
  registration. The replacement public key is persisted as pending evidence
  and is not an active API identity until completion.
- **Fencing generation:** a monotonic value stored with the permanent managed
  cluster and mirrored in the Lease. A completed replacement increments it.

For the existing Helm charts, `kordex-agent.clusterID` remains the permanent
managed-cluster ID and defaults the active registration. During an authorized
replacement, set `registrationID` to the new identity while keeping
`managedClusterID` unchanged. The operator uses `clusterID` for the permanent
identity and `registrationID` for the authorized target. Kustomize uses
`managedClusterID` on the agent settings and `registrationID` on the operator
settings; their initial values match `clusterID`.

## Recovery governance profiles

Organizations retain `two_person` recovery by default. This is also the
mandatory deployment profile when `KORDEX_REQUIRE_TWO_PERSON_RECOVERY` is
enabled (the default and required for Enterprise builds). A personal or
development deployment may explicitly permit a single administrator by setting
`KORDEX_REQUIRE_TWO_PERSON_RECOVERY=false` and configuring
`KORDEX_RECOVERY_REQUIRED_ACR` to the exact strong-authentication ACR emitted
by its OIDC provider. Configuration fails closed if OIDC or that ACR is absent.
This deployment setting does not silently change any organization's saved
policy.

An organization administrator then changes its policy from `two_person` to
`single_owner` through the authenticated recovery-policy API. The change uses
recent OIDC step-up, compare-and-set mode matching, an audit event, and is
blocked while recovery actions are pending. Enterprise deployments cannot use
the API to downgrade the enforced two-person profile. Account count is not
proof of independent human availability.

Single-owner mode does not accept an expired Agent certificate, a recovery key
as sole proof, or a self-asserted cluster snapshot. It requires recent strong
OIDC authentication and fresh independent evidence signed by a newly generated
Agent identity. The local Operator still checks the live Kubernetes UID, Lease
resourceVersion, fencing generation, operation state and safety finalizers. A
completed recovery keeps the existing permanent cluster registration and audit
history, advances fencing, and rejects the old identity and revoked recovery
key. If these prerequisites cannot be produced, the recovery remains blocked.

## Cross-Hub transfer governance

Hub authority transfer uses this same organization governance setting on each
Hub. `two_person` is the default: the source initiator and source releaser must
be different administrators, and the destination importer and activator must
also be different administrators. Each human mutation requires the configured
recent strong-authentication ACR. A personal or development Hub may use
`single_owner` only when its deployment explicitly allows it and its
organization has explicitly changed the audited recovery policy. In that
profile the same owner separately authorizes source relinquishment and
destination activation with fresh step-up authentication; the source and
destination policy snapshots and actor identities are included in signed
transfer protocol v2 packages. Enterprise enforcement rejects single-owner
configuration and transfer even if a database row is altered. A pending
transfer prevents governance changes through the supported policy API.

Both profiles retain the permanent cluster UID, signed source release,
independent local Operator consent, operation/reservation quiescence, Lease
resourceVersion binding, destination trust-key check, fencing advancement,
short-lived authorization, replay checks, and old-credential rejection. The
destination does not receive execution authority until its signed authorization
is applied by the cluster-local Operator.

The destination import persists the cluster's pinned recovery Operator key and
its generation-one lifecycle record in one transaction. The database also
checks this consistency at commit for both cluster insertion and later key
updates. Historical imports are eligible for the forward-only Community
migration 043 repair only when a single immutable destination-transfer record
matches the cluster identity and pinned key and no recovery-key history exists.
Conflicting, revoked, incomplete, or ambiguous history remains blocked; the
migration does not recreate approvals, signatures, receipts, or revoked keys.
Operators must resolve a blocked registration through the existing audited
recovery procedure rather than editing key rows directly.

Edition-specific migration histories must be reconciled by their complete
ordered version and checksum history. A Community migration number or SQL file
must not be copied into another edition's lineage based on the number alone;
edition transitions remain unsupported until their lineage and retained
authorization records are independently qualified.

## Organization decision

The operator starts a recovery using the permanent managed-cluster ID and
the mode supported by the evidence:

```http
POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries
Content-Type: application/json

{"mode":"independent-evidence"}
```

Use `old-identity` only when the management plane has verified a signature from
the former registration. If the old registration cannot participate, use
`independent-evidence`; the old identity is not inferred from the Lease expiry.

Before approving, a viewer or higher role can inspect the exact saved evidence:

```http
GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}
```

The response includes the permanent managed-cluster ID, both registration IDs,
the replacement public-key identity, the Kubernetes cluster UID,
connection Lease resourceVersion, fencing generation, operation digest, every
durable maintenance operation's phase and acknowledgement, reservation count,
and evidence observation time. Hub-side operation, reservation and campaign
state is independently checked again at approval.

A second administrator approves in the default `two_person` profile:

```http
POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve
```

Initiation requires the organization operator role. Approval requires the
approver role. In `two_person` mode the approver must have a different OIDC
subject. In explicitly configured `single_owner` personal/development mode,
the same administrator can approve only with recent configured ACR step-up and
the independent evidence described above. The server writes both decisions
to the organization audit chain and issues a short-lived signed authorization.

## Dashboard workflow

An organization administrator can change the recovery profile from the
**Recovery governance** section on the guided recovery page. The page shows the
currently configured profile, keeps enterprise-enforced two-person recovery
locked, requires an explicit reason and confirmation, and uses the existing
recovery step-up sign-in before the API records an audited change. Account
count is not presented as evidence of independent human availability.

From an expired Agent identity on Cluster details, open **Guided identity
recovery**. An operator can start a review after the local Operator has
submitted fresh signed recovery evidence. Choose `old-identity` only when the
former Agent signed the evidence and its key remains trusted; choose
`independent-evidence` when the old identity is expired, unavailable, or
suspected compromised. The API checks the saved evidence and current
operation/fencing state when the request is started and again when it is
approved.

The review link contains only the cluster and recovery request identifiers. It
does not contain credentials. An authorized approver opens the link, checks the
cluster UID, replacement key fingerprint, fencing generation, evidence time,
and unresolved operation counts, then approves through the dashboard. In
single-owner mode the same administrator completes a recent OIDC step-up; the
dashboard identifies this as single-owner approval and does not present it as
two-person authorization. The browser receives only the resulting recovery status; the
short-lived signed authorization stays in the Agent's authenticated recovery
channel. Approval does not transfer the Lease. The local Operator performs the
resourceVersion-guarded transfer after its independent live checks.

For a suspected recovery-key compromise, complete the separately authorized
recovery-key rotation first. The registration recovery page does not rotate
keys, cancel relay containment, enable maintenance, or restore an old identity.

## Hub transfer CLI

The `kordex transfer` command group uses the existing recovery-governance API
and verifies TLS against the supplied CA. It reads the existing current-user
token file; the Management API still verifies the signed OIDC ACR and freshness
on every mutating request. Tokens are not accepted as command-line values.

The source sequence is `kordex transfer policy-get`, `initiate`,
`approve-source`, then `export-package`. Export waits until the local Operator
has independently supplied consent. The package is created with mode `0600`,
refuses symlinked or existing output files, and contains signed public transfer
evidence only. At the destination, `kordex transfer import` creates the
observe-only registration; `kordex transfer authorize-destination` is a
separate action subject to destination governance and fresh recovery step-up.
`kordex transfer status` reads current state. Single-owner mode does not remove
the local Operator veto or combine source and destination authorization into
one implicit action.

## Local enforcement

The agent places that authorization in a `RegistrationRecovery` resource. The
local operator verifies the management signature and independently checks the
live `kube-system` UID, old Lease holder, exact Lease resourceVersion and
fencing generation, maintenance operation phases and acknowledgements, safety
finalizers, and maintenance-slot Lease. Independent-evidence recovery also
requires the foreign Lease to have expired. This expiration check is an
additional condition; it does not establish that an operation is safe.

The migration adds an active `registration_id` beside each existing permanent
cluster row and preserves the historical row and `cluster_uid` uniqueness.
Existing registrations backfill to their current cluster IDs. The proposed
registration and public key remain pending in recovery evidence; they are not
inserted into the active identity table during review.

Only the operator performs a resourceVersion-guarded Lease update. It records
the new holder, cluster UID, recovery ID, and monotonically increasing fencing
generation. The agent then reports the applied generation to the management
plane, which stores it before issuing later maintenance permits. Every new
permit carries that generation, and the local operator compares it with the
Lease before a disruptive boundary.

If evidence is stale, an operation is active or unacknowledged, a safety
finalizer remains, a reservation is held, identities differ, or the Lease
changes during takeover, recovery stays blocked or is rejected. Resolve the
condition through the existing supported maintenance controls and create a
fresh recovery decision. Do not delete Leases, reservations, operation
resources, or safety finalizers to force recovery.

The supported recovery flow assigns holder transfer to the operator's
resourceVersion-guarded reconciler. API-server admission authenticates the
agent and operator ServiceAccount identities: the agent may renew only its
existing holder and allowed renewal fields, while the operator may transfer
only with the valid signed recovery record and live local safety checks. The
admission webhook is scoped to this Lease and namespace and fails closed. Keep
the operator chart installed with `registrationRecoveryAdmission.enabled=true`
and its serving CA configured; the chart rejects unsupported Kubernetes
versions. The agent chart owns the Lease resource so installing or upgrading
the operator does not change Lease ownership metadata. When upgrading from an
older operator chart that rendered the Lease, follow the documented Helm
retention step before admission is enabled so cleanup of the old chart cannot
delete the durable Lease.
