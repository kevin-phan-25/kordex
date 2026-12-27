# Production upgrade requirements and delivery plan

# Operator-local replacement-capacity screening — 2026-12-25 (partial UPG-04/UPG-07/UPG-14): the Operator's live preflight screens each eligible peer independently using Node Allocatable, bound non-terminal Pod requests, Pod capacity, extended resources, restartable init sidecars, init-container peaks, Pod overhead, Pod-level requests, and fixed host-port conflicts. It distinguishes a known per-node shortage (`InsufficientReplacementCapacity`) from incomplete/invalid evidence (`ReplacementCapacityUnknown`). Required Pod affinity and hard topology spread remain explicit manual-review blockers; local/PVC storage checks retain their existing vetoes, and K3s-reserved nodes are excluded. The same preflight is repeated at existing local disruption boundaries; ValidateOnly continues to report blockers without bypassing them, and the Operator retains final veto authority. This request-based screen does not reproduce every scheduler plugin, does not guarantee the external scheduler will place a Pod after preflight, and cannot eliminate races with unrelated external scheduling changes. Post-drain workload verification remains authoritative. No GKE/K3s executor gate or production qualification status changed. `go test ./operator/... -count=1` and focused `-race` tests passed.
# Public capability-status provenance guard — 2026-12-26 (supporting truthful qualification and release reporting; no UPG requirement is marked complete): the public status validator now fixes the M3 matrix path and 22-row requirement, hashes the matrix blob at `evidenceRevision`, and requires that revision to be an ancestor of the candidate source. Community packaging takes the status JSON from the candidate Git tree rather than the separate workflow documentation checkout. Regression tests reject a fabricated 1/1 M3 completion and a split-root status substitution. M3 remains 0/22; this metadata control is not qualification or release authorization.

# Dashboard runtime closure and supporting-package CVE remediation — 2026-12-23
# (partial UPG-19/UPG-25): the Dashboard does not use `next/image`; its
# standalone trace excludes only the optional Sharp/libvips packages and the
# image optimizer is disabled. CI verifies the standalone output, final OCI
# layers, SBOM, HTTP route, and static asset, and scans each native architecture
# image under the existing HIGH/CRITICAL policy. The ARM64 Alpine 3.25
# runtime-package lock advances BusyBox and its split packages from r9 to r13
# using content-pinned upstream APKs; Alpine's security tracker lists r12 as
# resolving CVE-2026-124747. Local AMD64 build and scan pass with the current
# Trivy 0.69.3 database updated 2026-12-23. ARM64, authenticated OIDC/MFA/API
# routing, and hosted exact-source customer-journey verification remain pending
# until the focused PR runs. This does not qualify all dashboard routes or
# production support.

# Maintenance phase audit correlation — 2026-12-22 (partial UPG-05/UPG-14/UPG-18): the disposable PDB-aware maintenance drill now correlates every durable Hub audit row to the operation's event sequence and phase, so repeated `Blocked` and `Draining` transitions remain valid while missing, mismatched, or duplicated sequence records fail. The drill paginates the operation query, verifies the signed complete organization export with `kordex-audit-verify`, and checks that an identical operation retry leaves its audit rows and signed export checkpoint unchanged. Bounded sanitized diagnostics are retained on pass or failure and uploaded by CI. Regression evidence: `python3 tests/integration/test_smoke_diagnostics.py -v` (19 passed), `go test ./internal/auditchain -count=1` (passed), Python compilation, workflow YAML parse, and targeted verifier build passed. Hosted PDB maintenance rerun is pending; no real-host package, kernel, or Kubernetes upgrade was executed, so UPG-05/UPG-14/UPG-18 remain partial and production upgrade support remains unqualified.

# Bounded Agent renewal authority — 2026-12-21 (partial
# UPG-04/UPG-05/UPG-09/UPG-14/UPG-18): the Agent keeps a distinct Ed25519
# renewal key, bound by proof to the permanent managed-cluster ID, active
# registration, and immutable Kubernetes UID. The Hub accepts it only on
# dedicated renewal endpoints, with current registration/revocation checks, an
# 8–90-day bounded trust lifetime (30-day default), transactional replay
# protection, and short-lived communication-key replacement. Renewal
# credentials cannot call ordinary Agent APIs or authorize maintenance. The
# Agent persists pending keys and request IDs before network activity, rotates
# renewal trust with dual proof, and clears Hub-scoped trust during registration
# recovery or Hub transfer. Revoked, expired, wrong-UID, replay-altered,
# obsolete, and wrong-registration credentials are rejected. Focused Agent
# runner tests use controllable time and real HTTPS test servers for expired
# communication-key renewal, expired renewal authority, Agent restart state,
# and lost-ack retry behavior. A separate disposable PostgreSQL-backed HTTP API
# test applied migrations
# through 042 and verified renewal registration, rotation, exact idempotent
# retry after API/DB-pool restart, transactional compare-and-swap under
# concurrent renewal, obsolete-key rejection, wrong-UID rejection,
# changed-request replay rejection, ordinary-route isolation, and registration revocation. Doctor and
# Dashboard status distinguish renewal pending from recovery required without
# exposing key material. Focused Go and Python tests and the database runtime
# test pass. No persistent Hub has been upgraded; live Agent reconnection, real
# elapsed 24-hour/72-hour/seven-day outages, database restoration, transfer-race
# qualification, and independent security review remain open. This is an
# implementation and disposable-runtime increment, not production acceptance
# or a 10/10 claim.

# Agent renewal replay-boundary hardening — 2026-12-21 (source and disposable
# PostgreSQL runtime tested; partial UPG-04/UPG-05/UPG-09/UPG-14/UPG-18): a
# focused review found that the new-communication-key proof did not explicitly
# bind the active renewal-key ID, and idempotency cleanup could remove a request
# after 30 days while a configured renewal key remained valid for up to 90.
# The signed proof now includes the active renewal-key ID. Exact retry rows are
# retained until that authorizing key is rotated, revoked, or expires; the
# database guard independently enforces the same retention rule. The 90-day
# maximum lifetime is calculated from PostgreSQL transaction time, avoiding a
# boundary race between application time and the migration's database-side cap.
# Migration 041 remains unchanged after it was applied in the disposable test
# database; additive migration 042 installs the request-retention guard. Tests
# passed for wrong renewal-key proof, exact retry after an accelerated 31-day
# interval under a 90-day key, ordinary-route isolation, replacement-key
# rejection, revocation, and the configured 90-day bound. Protocol/Agent/Store
# race tests and `make vet` passed. This still is not a real elapsed 24-hour,
# 72-hour, or seven-day outage qualification, database restoration test, live
# Hub deployment, cross-Hub transfer-race qualification, or independent
# security review. No persistent Hub or managed cluster was changed.

# Public image build-context isolation — 2026-12-22 (runtime-tested; partial
# UPG-19): root Docker builds use `.` as their context, and the local Community
# checkout can contain `.worktrees/wt-com-*` with Enterprise source. The root
# `.dockerignore` now excludes `.worktrees`, `/commercial/enterprise`, and
# `/enterprise`. A regression test enforces these exclusions. Local Podman
# positive control copied a public source file; a probe attempting to copy
# the private worktree source failed because it was excluded. This protects
# local root-context builds; it does not replace moving Enterprise history to
# a separately access-controlled private repository. No Enterprise changes
# were committed or pushed.

# Recovery ACR callback binding and rejection diagnostics — 2026-12-21
# (source-tested; live deployment and owner recovery pending; partial
# UPG-04/UPG-14/UPG-18): the previous live trace
# `586b9416-1774-425d-888c-9a1c7d9f5ac2` retained only
# `recovery_acr_mismatch`, so its actual received ACR and `auth_time` cannot be
# reconstructed. A live isolated browser run against Keycloak 26.8.2 using the
# existing `kordex-dashboard` client emitted the configured
# `urn:kordex:recovery:mfa`, audience `kordex-dashboard`, and fresh
# `auth_time=2026-12-21T16:56:34Z`; the live API accepted that assurance and
# then returned the expected role denial for the disposable non-administrator
# test identity. The live realm uses `kordex-recovery-browser`, maps the
# recovery ACR to LoA 2, and requires OTP at LoA 2 with a 300-second maximum
# age. The deployed API and Dashboard both require the same ACR and use the
# same issuer and ID-token mode. This proves the provider/API path can satisfy
# policy, but does not reveal the claims from the owner's earlier rejected
# request or prove that the old Dashboard callback replaced its session.
# Dashboard step-up transactions now bind a one-use HttpOnly marker to the
# existing state/nonce/PKCE callback; after OIDC signature/issuer/audience
# validation, callback rejects missing, mismatched, or stale assurance before
# creating a replacement session and clears the previous session. The API now
# records only bounded required/received ACR values and UTC `auth_time` on
# recovery-assurance rejection; raw tokens are never logged. Focused Dashboard
# tests (167/167), typecheck, Go HTTP API tests, and `git diff --check` passed.
# A validly signed but mismatched or stale step-up now emits bounded
# required/received ACR and UTC `auth_time` diagnostics at the Dashboard
# callback and shows an actionable recovery login error; no token or session
# material is logged. Live deployment of this diagnostic increment, hosted CI,
# one owner step-up, candidate retirement, local cluster recovery, and
# seven-node inventory remain pending; no MFA, identity, Lease, fencing,
# recovery policy, or cluster state was changed.

# Existing Keycloak realm upgrade regression — 2026-12-22 (disposable Keycloak
# runtime passed locally; hosted exact-source journey pending; partial
# UPG-14/UPG-18): the exact-source Quickstart
# browser journey now enrolls a disposable OTP factor, simulates a prior
# persistent realm missing only KORDEX's recovery ACR mapping, and exercises
# the actual idempotent Keycloak reconciliation routine. It asserts unrelated
# realm attributes and other ACR mappings remain intact; the same enrolled
# factor must then satisfy the real recovery step-up and Management API check.
# No user credential is reset or emitted into journey evidence. Hosted run
# 50924029473 exposed a test-baseline defect: the test's simulated legacy PUT
# caused Keycloak 26.8.2 to materialize five default realm attributes
# (`clientOfflineSessionIdleTimeout`, `clientOfflineSessionMaxLifespan`,
# `clientSessionIdleTimeout`, `clientSessionMaxLifespan`, and `scimApiEnabled`)
# before the KORDEX reconciliation ran. The comparison now snapshots the
# persisted legacy realm after Keycloak normalization and includes an explicit
# unrelated sentinel attribute. The exact journey helper passed against a
# disposable Keycloak 26.8.2 runtime, preserving the sentinel and restoring the
# recovery mapping idempotently. Local OIDC/TOTP/recovery unit tests passed
# 18/18, Python byte-compilation and `git diff --check` passed. Hosted exact-
# source browser verification remains required before acceptance. This is
# disposable-realm upgrade evidence, not proof that every existing customer
# realm is qualified.

# Single-owner cross-Hub transfer governance — 2026-12-21 (implemented and
# focused source-tested; disposable PostgreSQL runtime and deployment
# qualification pending; partial UPG-04/UPG-05/UPG-14/UPG-18): transfer
# governance now follows the existing audited recovery policy on each Hub.
# Two-person remains the default and deployment-enforced profile; explicit
# personal/development single-owner requires the existing recent signed strong
# OIDC ACR separately for source relinquishment and destination activation.
# Migration 040 snapshots and freezes each transfer's profile while preserving
# existing rows as two-person. Signed transfer protocol v2 binds source and
# destination profiles and actors, preventing an unsigned policy change from
# altering the Operator's decision. Store checks deployment enforcement and
# current/snapshotted policy; policy changes are blocked during pending transfer
# states. HTTP mutations enforce fresh ACR before capability checks, and the
# authorization allowlist now includes the transfer endpoints. Dashboard and
# `kordex transfer` use the existing recovery governance and authentication
# paths; package files are protected 0600. Verification passed: protocol Go
# tests and race test; control-plane Store/HTTP API Go tests and race tests;
# Operator controller tests and race test; Dashboard tests (164/164), TypeScript
# typecheck, and recovery CLI Python tests (6/6). The source-to-destination
# single-owner transfer test also passed against the isolated PostgreSQL test
# service, applying migrations through 040 and exercising persisted transfer
# state. Hosted CI and deployment qualification remain required before claiming
# release or live-cluster qualification. No live GCP
# registration, volume, Lease, identity, or cloud hard-stop was changed.

# Recovery-only destination key discovery through the Agent relay — 2026-12-21
# (partial UPG-04/UPG-05/UPG-14/UPG-18): the closed Agent relay route table
# omitted `GET /v1/hub/registration-transfer-key`, which the Agent must call
# over its destination transfer transport to verify the Hub key named by a
# signed transfer release. Recovery-only mappings now allow this read-only
# endpoint while retaining candidate-registration and signing-key-header
# binding; the route remains closed to every other unlisted path. Positive and
# negative relay tests cover forwarding, old-registration rejection, and
# malformed candidate-key rejection. `cd integrations && GOWORK=off go test
# -race ./agentrelay -count=1` passed. This is source-level relay evidence
# only: hosted CI, deployment of a compatible relay, the real transfer flow,
# and live GCP inventory are still pending. The transfer also requires distinct
# real human authorization on source and destination Hubs; no authorization,
# Lease, identity, or fencing state has been changed.

AArch64 BusyBox source-build remediation — 2026-12-20 (partial UPG-19/UPG-25;
workflow-contract tested, hosted build and image qualification pending): the
pinned Alpine v3.25 AArch64 repository still serves BusyBox 1.38.0-r9 for
CVE-2026-124747. The PR candidate adds native ARM64 construction of
BusyBox 1.38.0-r13 from Alpine aports commit
`6237f7c2daa1e39a746a51cc3901a4545d61e3a5`. Its `APKBUILD` SHA-256 is
`2e0465297d357519f43ce1ee3466eb9c94a96ae7a0c082c457ab8d3c35490e41`; the
fixed wget patch SHA-512 and Alpine `build-base` image digest are pinned in
`integrations/alpine-busybox/source.lock`. CI creates and signs APKs with a
temporary key; runtime image builds check the package hashes and source
metadata, then let APK verify signatures before installation. Release source
construction runs in a separate contents-read-only job; the publishing job
downloads those same-run artifacts. Existing Trivy severity, SBOM, and runtime
checks are unchanged. GitHub-hosted ARM runners received HTTP 418 when cloning
Alpine's GitLab host, so the source-fetch step now uses Alpine's public GitHub
aports mirror at the same pinned commit. The exact commit is present on the
mirror's 3.25-stable branch; its APKBUILD and patch hashes were checked against
the pinned values. The first hosted run also found and fixed missing interactive
stdin on the Docker source-build wrapper. The mirror clone succeeded and
BusyBox compilation reached package signing. Alpine's key-install command
prompted for a key filename and exited in noninteractive CI. The updated
command installs the key using its noninteractive default path inside the
disposable builder and still exports only its public key. The updated hosted
run has not yet completed package construction or image qualification.
`python3 -m unittest scripts.test_release_image_workflow
scripts.test_container_base_lock scripts.test_offline_bundle_snapshot
scripts.test_offline_package_artifacts` passed 65 tests;
`bash scripts/test-stage-offline-assets.sh` and
`bash scripts/test-offline-bundle-integrity.sh` passed; workflow YAML parsing,
shell syntax, and `git diff --check` passed. The native package build has not
run yet, so no AArch64 APK, resulting runtime image scan, SBOM, or runtime test
is accepted. Until hosted CI succeeds, the two ARM64 image evaluations remain
blocked and UPG-19/UPG-25 remain partial.

Pending registration-recovery evidence expiration — 2026-12-19 (UPG-04/UPG-05/
UPG-09/UPG-14/UPG-18, partial): source `3248c8a7735e6056e869397a5b62b24a412fef7b`
adds audited server-side expiry for stale unapproved requests. They transition
from `PendingApproval` to `Expired`; bound candidate evidence is consumed,
immutable signed bytes and audit history are retained, and approval never
carries to a replacement candidate. The Agent's existing consumed-candidate
path persists a new candidate. Expired `Authorized` requests remain available
for local Operator reconciliation because the Hub cannot infer whether a Lease
transfer occurred; an expired authorization cannot pass protocol verification
and expiry does not advance fencing. The Dashboard polls recovery state and
clears expired reviews. Disposable PostgreSQL integration verified expiry,
immutable evidence, audit, replay rejection, fresh-candidate review, and expired
authorization fencing behavior. Existing recovery integration covers
concurrent evidence/initiation/approval, lost-approval-response retry, and
Operator receipt checks. Agent runner tests cover proactive renewal, bounded
outage retry across restart, and consumed-candidate replacement. Dashboard
tests passed 145/145 and TypeScript checking passed. The expiry and candidate-
retirement API from `f46e2d7afa9278d792741bf40454df0609d5cea2` and Dashboard
from `a3182f3c273788c085816d6b07da5503008678aa` are deployed to the existing
local Hub; API and Dashboard each report 1/1 Ready. The current API Pod image
ID is `sha256:c4ef6fc8d2310222355f1b00757e9340eb3b30d5c567ac734f55305ab4986885`
(imported OCI manifest `sha256:70969735e4dd9995662a1bec96089b198d66fe348ac085c18458789d849d9531`);
the Dashboard Pod image ID is `sha256:31bd96126ff35fe87eb32e2e6e4f3f78e0c872f9efe2decd53ac387a1cbdb8ae`
(imported OCI manifest `sha256:58e693edcd4aaea0f01eb32d89beab66655cc82c05b7c2f567f7f5351917a6b8`).
The Dashboard HTTPS endpoint returned 200 and `/api/session` returned 401;
both had TLS verification result 0. The Agents remain unrecovered, and no
cluster Lease or identity changed. Incident logs do not establish whether
either retained Agent attempted renewal before expiry; UPG-04/05/09/14/18
remain partial.

Retiring exposed unbound recovery candidates — 2026-12-19 (implemented,
focused-tested, and deployed; awaiting authenticated use; partial
UPG-04/UPG-14/UPG-18):
the recovery screen now offers an audited operator action to consume and retire
only replacement evidence that is unbound to a request or active identity. The
API requires a configured recent strong-authentication ACR before decoding or
mutating state, and refuses retirement while a recovery is pending or
authorized. The Dashboard directs the operator to strong sign-in before
enabling retirement, rather than requiring a failed request to reveal that
requirement. It preserves the permanent cluster registration and cannot
approve recovery, alter a Lease, or advance fencing. Retired candidates cannot
replay; the existing Agent consumed-candidate path can generate fresh signed
evidence.
HTTP authorization regression tests, focused Go tests, Go vet, Dashboard tests
(145/145), TypeScript checking, OpenAPI contract checks (92 operations), and a
disposable PostgreSQL integration test passed. The API is deployed from
`f46e2d7` and the MFA-guided Dashboard from `a3182f3`; the exposed Alma
candidate has not yet been retired because no authenticated operator action
has occurred. No recovery approval or Lease transfer is implied.

Recovery MFA assurance wiring — 2026-12-20 (source corrected, live Keycloak
configuration verified; owner recovery authorization and end-to-end step-up
still pending; partial UPG-04/UPG-14/UPG-18): API trace
`ce89db05-eb1a-4487-a8bb-fb82043f4fc3` was classified by the API as
`recovery_acr_mismatch`, not a missing token or lost Dashboard proxy header.
The signed OIDC token had passed the API verifier before the assurance-value
comparison; the prior Dashboard copy incorrectly conflated missing and
mismatched `acr` values. The local Keycloak startup guard also queried flow
executions with Keycloak's internal flow UUID, while its Admin REST endpoint
requires the active flow alias; the resulting 404 prevented the guard from
reaching ACR/OTP verification on persistent realms. It now queries the alias,
verifies required LoA 2 OTP with a maximum 300-second age, and idempotently
ensures the recovery ACR mapping. Quickstart now configures the same required
ACR in the API and Dashboard charts. The Dashboard explains a signed ACR
mismatch as an identity-provider mapping/flow failure rather than asking the
owner to repeat sign-in.

Evidence: on the current local Keycloak, the corrected guard passed over
CA-verified HTTPS; discovery advertised `urn:kordex:recovery:mfa`; API and
Dashboard deployment settings agreed on issuer, token mode, and recovery ACR.
`python3 -m unittest scripts.test_local_oidc scripts.test_local_oidc_up
scripts.test_authentication_contract scripts.test_kordex_quickstart` passed
58 tests; `python3 scripts/check_authentication_contract.py`, Dashboard tests
(162/162), Dashboard TypeScript checking, and focused Go identity/HTTP API tests
passed. The exact-source Quickstart journey now includes a real disposable
Keycloak OTP enrollment/step-up and Management API rejection/acceptance check,
but that hosted runtime journey has not yet passed. The owner's current signed
step-up, candidate retirement, recovery, and seven-node inventory remain
unverified; this change does not authorize or execute those operations.

Retained fleet check — 2026-12-19 18:38 UTC (runtime observation; recovery
blocked on owner strong sign-in): both retained local cluster identities are
expired; neither cluster has an active pending or authorized recovery. Each
has one fresh unbound candidate. The Mylab and Alma Kubernetes nodes are Ready
(six and one respectively); both Agents are 0/1 and both Operators are 1/1.
Recorded fencing generations remain 0. Agent logs report HTTP 404 while
awaiting independent recovery authorization, not a transport failure. No
approval, identity change, or Lease/fencing transfer was performed. Source
renewal tests cover proactive rotation and bounded retries across outage and
restart, but retained pre-expiry logs do not establish why these two
identities missed renewal.

The existing GCP qualification Hub remains unchanged: its managed cluster has
three Ready nodes, Agent and Operator each 1/1, and the Hub API is 2/2 Ready.
The local Hub has no GCP cluster registration, and no cross-Hub authority
transfer or secure route from the GCP Agent to the local Hub has been
demonstrated. No duplicate execution authority was created.

Fleet freshness display correction — 2026-12-19 (partial UPG-04/UPG-14):
the Overview previously labeled the summary-query timestamp (`now()`) as the
last Agent observation, making an all-stale fleet display “0 sec ago”. The
summary now separately reports the latest stored Agent heartbeat/inventory
report timestamp across the organization. The Overview labels that value
“Latest Agent report” and says “Never received” when no cluster has reported;
connection and readiness continue to use their existing per-cluster freshness
checks. A PostgreSQL-backed tenant-scoping integration case verified the
timestamp comes from the organization’s cluster records, and the focused
Dashboard regression plus TypeScript check passed. This corrects freshness
presentation only; it does not reconnect Agents or change the Hub’s authority.
The Dashboard suite passed 145/145. Source `fca17217a62f71180b14d65c948ce5785ac434c5`
was built and deployed to the existing local `kubernetes-admin-cluster.local@cluster.local`
Hub. API and Dashboard are Ready 1/1; runtime image IDs are
`sha256:06520200af9b3e1a6922356d8d229e665582097757a2753d073de78758ff9e8e`
and `sha256:961bb3faf08919a9d6709dd0b21b626bf3a75829bca0e1115ad8f4761f5e5497`,
with OCI manifests `sha256:64f15b1b2fbbdca9dcb5b8bf15b9043a97e5b8b5fd7f3d4d6f7729154f78c634`
and `sha256:29a49e0ce7b05069484ff823e9692303778637dedf8eb817aa2bd1f2c0f9e348`.
The TLS-verified Dashboard session probe returned the expected unauthenticated
401 with TLS verification result 0. The owner must reload the authenticated
Dashboard to visually verify its latest-report label; local Agents remain
disconnected pending authorized recovery, and multi-Hub centralization remains
unqualified.

Alma registration-recovery evidence freshness race — 2026-12-19 (partial
UPG-04/UPG-14/UPG-18): source commit
`abfc85417761e8a44d71fa1f69732a8f06e6b8bd` fixes a five-minute freshness race.
The Agent submitted newer signed evidence with the same replacement ID,
Lease resourceVersion, fencing generation, and operation digest. The partial
unique index correctly treated those snapshots as duplicates, but the store
only superseded a prior snapshot after it was already stale. The API therefore
returned accepted while retaining the older observation, and recovery start
later rejected it as stale. The store now marks every older unbound immutable
snapshot superseded before inserting a newer one, protects evidence already
bound to a pending/authorized recovery, and selects the newest signed
observation rather than relying only on arrival order. The Dashboard now labels
the API correlation value as a trace ID, not a recovery-request reference.

Verification: the focused PostgreSQL-backed registration-recovery integration
test passed, then the full `control-plane/internal/store` package passed against
a disposable PostgreSQL 17 container. All 144 Dashboard tests and Dashboard
TypeScript checking passed. The local Hub was privately updated from the same
source commit. Runtime image identities reported by containerd are control
plane `sha256:10aff21c8c4533760138ff7c569fa0cacf8d44acd29cc1f29e956f935cd43b8c`
and Dashboard `sha256:a7011aed9ee4bea6f6749bf0635497bc68470c950390d4a63c43b380ac1c99b6`;
OCI archive SHA-256 values are `cb1a678941bec0bfb0d06097ad8054abb2cf8223c0f422ef6877e99a08b852b7`
and `9bc7692fb1ad44d303d72a5fe0724809f4de8f41dd148d0fda7b1394600343e1`
respectively. Dashboard TLS verification succeeded and unauthenticated session
lookup correctly returned 401. At 2026-12-19 16:18 UTC, Alma's latest signed
evidence was fresh and unbound; the Agent remained pending authorization, as
expected. No recovery was initiated or approved, no Lease/fencing or identity
was changed, and no browser MFA was performed. These images are private
development artifacts without release signatures, provenance, SBOM, or a
vulnerability scan. UPG-04/14/18 remain partial; this does not qualify
registration recovery end-to-end.

Recovery completion after Agent key rotation — 2026-12-19 (partial
UPG-04/UPG-05/UPG-09/UPG-14/UPG-18): source revision
`918f1a31ca58660da3d94cb975e6ce5bddad0cc5` fixes an idempotent recovery
completion failure. The Agent had kept the recovery request identifier on its
Operator Lease and retried completion on every synchronization, while the
control plane compared the currently active Agent key with the original
recovery-evidence key. A valid later key rotation therefore prevented all
subsequent syncs. Completion now distinguishes the original authorized
transfer from an already-applied retry: retries require the current active,
unexpired, non-revoked Agent key and the exact previously recorded Operator
transfer receipt; they cannot rewrite recovery state or receipt history.
The initial completion still requires the evidence key, and revoked or
incorrect keys remain rejected.

The Agent suite passed, and disposable PostgreSQL-backed recovery store and
HTTP API suites passed, including rotation, idempotent retry, old-key rejection,
and invalid-key rejection. The exact source was built and privately deployed to
the existing GCP Community P1 Hub and managed cluster on 2026-12-19. OCI archive
SHA-256 values were `669d84641000f95b4b3c35125404a5b717ff8755a7802672745feae7c9b3148e`
(Agent) and
`19f79fb9415dc1d69a8272430c7a07e65120be050fd311c1aafce42d29a14f60`
(control plane). The deployed Agent manifest is pinned to
`sha256:1c2fc84bb6cb963789825c5a1f652598697cddaf7667e9f14e7910a51aaddf98`;
the control-plane API manifest is pinned to
`sha256:7727846acb4abdf4ecee06ac8b8065f7061e70f9e203bde825cea075515eb4c8`.
Containerd reports the imported OCI archive index as each running pod's
`imageID`, so that runtime index digest differs from the digest-pinned manifest.
After rollout, the API and Agent became Ready, recovery completion and sync
requests returned HTTP 200, the Agent repeatedly logged inventory
synchronization, and the connection Lease renewed under the recovered
registration at fencing generation 1. Hub PostgreSQL reported a fresh heartbeat
and node/workload snapshots for all three managed nodes. Hub dashboard HTTPS
and Keycloak OIDC discovery also succeeded over an IAP tunnel with the
development CA explicitly trusted by the probe.

This was a private development build without release signing, SBOM, provenance,
or vulnerability-scan evidence. The existing successful signed
`DrainAndVerify` operation
`op-ae93b12f-4033-46ae-8f0e-8185649d30e1` predates this source change and is not
claimed as a post-fix rerun. Authenticated browser login, a new maintenance
operation, and independent review remain unverified; these items do not close
UPG-04/05/09/14/18.

Expired Agent identity candidate recovery and relay transport — 2026-12-19
(source implemented and focused-tested; not yet deployed for live recovery):
when the Agent's persisted identity is already expired, it now persists one
fresh registration ID/key candidate before network activity and discards the
expired private key from its active state. The candidate survives restart and
cannot use the mounted bootstrap token. After trusted recovery completes, the
Agent adopts the candidate ID from protected state while retaining the original
deployment ID as a configuration-binding anchor. This lets recovery survive
restarts without hand-editing identity settings. The relay now forwards the
three existing signed registration-recovery routes. A temporary
`recoveryOnly` client-certificate mapping can reach only those routes and
binds evidence/completion payloads to the mapped old registration; normal
Agent routes and mismatched cluster requests remain denied. Agent runner/state
tests, relay route and scope tests, and Helm schema/lint validation passed.
This is not live identity recovery: the current Mylab mapping is still
disabled, its exposed mTLS credential must not be reused, fresh customer-PKI
transport credentials must be installed, and owner step-up plus local
Operator Lease/fencing checks remain required. No trust records or Leases
were modified by this change.

Agent outage and dashboard fleet-health handling — 2026-12-18 (partial
UPG-04/UPG-05/UPG-09/UPG-13/UPG-14/UPG-18): registered Agent identities are
valid for 24 hours; the Agent defaults to proactive rotation inside a 12-hour
window and retries failed cycles with bounded exponential backoff and jitter.
The pending replacement key is persisted before rotation, so restart and lost
response recovery can probe the same key. During a transient Hub or relay
outage, a still-valid identity can resume normal authenticated renewal when
connectivity returns. Expired, revoked, or otherwise rejected identities fail
closed; an existing registration cannot fall back to the mounted bootstrap
token. Expired registration recovery must use the protected Lease and approved
recovery workflow. The two reported identities expired during the Hub
connectivity disruption; retained Hub-side evidence does not establish whether
each Agent attempted rotation before expiry, so no incident-specific attempt
timeline is claimed. Expiration is also distinct from revocation or suspected
compromise.

The dashboard summary now reports registered and connected clusters
separately. Connected status requires a fresh heartbeat and inventory, a valid
non-revoked Agent identity, and a non-retired/non-abandoned registration; the
same lifecycle exclusions are used by per-cluster listing. If all registered
clusters are disconnected or stale, overview health is explicitly unknown and
links operators to per-cluster connection and identity recovery status. A
disconnected fleet is not reported as having no observed issues. The cluster
detail and inventory views remain observational; local Operator checks remain
the maintenance authority. Dashboard logic tests (4/4), dashboard typecheck,
OpenAPI validation/contract tests, and a disposable PostgreSQL tenant-scoped
summary integration test passed on the working source. No live identity
recovery, local deployment, cross-Hub inventory bridge, or GCP runtime test was
performed; these requirements remain partial.

Agent recovery usability increment — 2026-12-18 (source tested, not deployed):
the Agent now has a regression test for a transient Hub outage during
pre-expiry renewal followed by process restart and automatic renewal after
connectivity returns. It proves the persisted pending key is retried, the
mounted bootstrap token is not used for a registered identity, and renewal
failure state clears after successful rotation. Existing tests separately
cover lost rotation acknowledgments, restart reconciliation, expired-identity
rejection, and retry behavior. The dashboard summary now returns tenant-scoped
counts for expired identities and identities expiring within 24 hours, while
the overview gives recovery or renewal guidance and retains the all-disconnected
unknown-health warning. Doctor already reports the configured renewal window;
a regression test now asserts its upcoming-expiry warning. Focused Agent and
Doctor tests, OpenAPI and contract validation, dashboard typecheck/tests, and a
disposable PostgreSQL summary integration test pass. The fixed 24-hour API
warning is informational only; each Agent's configured renewal threshold is
reported by that Agent and may differ. The incident's historical Hub outage
does not establish whether rotation was attempted before either identity
expired. No live recovery was performed. Multi-Hub inventory transport and
installation-time recovery governance profiles are not implemented; the
existing live two-person policy remains unchanged.

Guided Agent identity recovery — 2026-12-18 (implemented and source tested,
not deployed): Cluster details now links expired identities to a customer
workflow that starts or reviews the existing registration recovery. The page
explains prerequisites, distinguishes old-identity from independent-evidence
review, shows only comparison metadata, requires a different approver, and
describes the local Operator's final Lease/fencing checks. The dashboard proxy
now allowlists only the recovery status and selected evidence summary; it
strips public-key/signature payloads and the short-lived signed authorization
from its responses and fails closed on malformed API data. API RBAC, distinct
OIDC subject enforcement, audit, signed authorization delivery to the Agent,
and local transfer validation remain authoritative. Proxy regressions pass
(15/15) and dashboard TypeScript checking passes. This is source-level UX and
proxy qualification only: no live recovery was initiated, no cluster identity
or relay mapping was changed, and no deployment or human approval was tested.
The registration recovery requires fresh cluster-local evidence; this page
cannot manufacture it. The open cross-Hub visibility requirement is
unimplemented.

Durable Agent attestation for upgrade evidence — 2026-12-18 (partial UPG-05/UPG-14): upgrade operation reports now carry an Ed25519 signature from the existing Agent identity over the full report and the digest of the exact signed maintenance permit. The control plane verifies the currently registered Agent key and permit digest before storing the report; changed checkpoint audit entries include the attestation. A disposable PostgreSQL run passed the full control-plane store test package plus focused signed-campaign, status-sync, restart, key-revocation, and audit-chain cases. The cases reject invalid signatures, wrong permit/fencing digest, wrong signer, wrong node and operation, conflicting same-sequence evidence, and replayed nonces; idempotent duplicates and concurrent duplicate delivery preserve one durable status/audit result. The database integration also passed audit-failure rollback and fresh-pool recovery. This authenticates the Agent's attestation of Operator-accepted receipt evidence; it is not a host-held signature and does not prove independent host origin. No real VM campaign has run; UPG-05/UPG-14 remain partial.

Kernel lifecycle readiness and execution contract — 2026-12-18 (partial UPG-02/UPG-03/UPG-06): kernel maintenance composes through the existing signed `UpgradePackages` lifecycle, not a separate `UpgradeKernel` or standalone reboot action. Readiness requires a fresh, digest-matched package policy with a kernel package, exact `ExpectedKernelVersion`, and explicit reboot policy; schema 2 binds package artifact digests. The baseline restricted Debian 13 profile has `RebootNever`. A separate opt-in restricted-kernel catalog now supports source-level Debian 13 amd64/systemd/GRUB execution using the exact digest-pinned `linux-image-<ExpectedKernelVersion>` package; only that new versioned kernel package may be absent before installation. BIOS and UEFI with Secure Boot disabled are accepted; enabled or unreadable Secure Boot state fails closed until image-signature verification is qualified. The host helper verifies current and target boot files, GRUB syntax, and a durable apply checkpoint, then requires the Operator-authorized continuation and verifies changed boot identity, installed package state, and the actual running kernel. Operator/EE workload recovery remains the final step before uncordoning. The EE can finish only the same already-admitted reboot continuation after permit expiry when the Operator derives explicit reboot authorization from its verified durable apply receipt; it still rejects expired package apply, target/plan mismatch, and pre-`notBefore` execution. Unit, protocol, playbook-contract, and offline policy-generator tests cover the source path. No real VM package installation, reboot, workload recovery, or interruption drill has run, so UPG-02/03/06 remain partial and no kernel lifecycle requirement is closed.

Ansible EE scanner attribution correction — 2026-12-17 (partial UPG-08/UPG-24):
the owner-approved Python 3.14.11 Alpine 3.25 base was copied by digest and
scanned with Trivy 0.69.3. The `CVE-2025-47273` finding for
`pkg:pypi/setuptools@70.3.0` comes from pip's `pip/_vendor/vendor.txt`
inventory string. Layer inspection found only pip's reduced
`pip/_vendor/pkg_resources` payload and no affected
`setuptools/package_index.py`. The initial attempt to add setuptools 84.2.1
was unnecessary and did not clear the vendored metadata finding. That extra
runtime dependency was removed; a narrowly scoped OpenVEX statement now marks
only the exact 70.3.0 PURL not affected because vulnerable code is absent.
Trivy 0.69.3 scanning the pinned base with the repository VEX returned zero
HIGH/CRITICAL findings. Exact-source hosted image scans on the resulting
candidate are still required; no scan suppression or severity-gate change was
made.

Hosted CI run `50107617408` on exact source
`6357cb62e9221e95951724ca6efb5c687749953a` confirmed both EE image builds and
runtime preflight reached the scanner, which still reported only the
pip-vendored metadata finding. The Kind registration test safely classified
the rejected report as `workload_inventory`; the API response now maps
protocol validation errors to bounded subcategories (pods, events, metrics,
resource versions, storage, node safety, or fixed fallback) so the next
disposable run can identify the failing evidence class without returning
report contents. These CI failures remain open pending the next exact-source
run.

The earlier Ansible EE preflight run `50103168310` on exact source
`816790384b724ec3561eab94d556d8606f6217df` confirmed the pinned package
fixtures and runtime checks execute once required versions and digest are
supplied. Its initial setuptools attribution is superseded by the OCI-layer
investigation above.

The same run classified the Kind registration failure as `invalid_report`.
The API now adds a fixed schema-category reason without reflecting inventory
values; the Agent maps only known categories into readiness and never exposes
response text. Agent and control-plane Go suites, six redaction/diagnostic
tests, 18 release workflow contract tests, `make contract`, and an isolated
hashed setuptools wheel install passed locally. The actual invalid-report
category awaits the next disposable Kind run; registration remains
unqualified.

Bounded Agent cycle-failure diagnostics and CI runtime-fixture correction —
2026-12-17 (partial UPG-04/UPG-14): Agent readiness now reports only a
closed-set cycle stage (for example, inventory collection or report upload)
when a cycle fails; raw errors and credential-bearing details remain excluded.
The registration smoke diagnostic allowlist exposes those stages safely.
Agent tests passed with `go test ./... -count=1`; four diagnostic tests passed,
including synthetic-secret omission. The exact PR #74 CI failure was the EE
runtime test being invoked without its required Debian package fixtures and
version/digest arguments. CI now fetches the two previously verified package
artifacts over HTTPS, checks exact sizes and SHA-256 values, and supplies all
required arguments in both component and multi-architecture evaluations. A
local fetch reproduced both expected package hashes and sizes; the workflow
YAML and Python syntax checks pass. Hosted runs `50103168310` and
`50103181091` on source
`816790384b724ec3561eab94d556d8606f6217df` executed the package/runtime checks
and safe Agent stage diagnostics. The runtime test passed through its
HIGH/CRITICAL scan, which then failed on the base-image setuptools finding;
the Kind run identified report upload as the failed stage. Later source
`8ab31823a13648d1f334537e4daa878225f058b8` narrowed the Kind response to
`invalid_report`; both issues remain open pending the next exact-source run.
No runtime maintenance qualification changes.

Agent identity lifecycle observability and renewal controls — 2026-12-16
(partial UPG-04/UPG-05/UPG-09/UPG-14/UPG-18): the Agent source now accepts a
bounded configurable proactive Ed25519 identity renewal window, persists
expiry, successful rotation time, and throttled non-secret renewal failure
status with its existing protected identity checkpoint, and exposes expiry
state through readiness diagnostics. The organization-scoped cluster inventory
and dashboard now distinguish an expired identity from disconnection and
inventory/node health. Kordex Doctor reads only selected fields from an
explicitly supplied protected state file and reports expired identity and the
supported recovery action without printing identity secrets. Focused Agent
state/runner/health and command tests and `go vet` passed; all eight Doctor
tests, all 100 dashboard tests, dashboard typecheck, 86-operation OpenAPI
validation, Helm lint/render, Kustomize render, and `git diff --check` passed.
The PostgreSQL-backed cluster-list query test was skipped because
`KORDEX_TEST_DATABASE_URL` is unset. This does not extend identity lifetime,
authorize disconnected maintenance, restore the expired Alma or Mylab
registrations, establish recovery eligibility, or qualify live renewal,
outage, relay, or recovery behavior. UPG-04/UPG-05/UPG-09/UPG-14/UPG-18 remain
partial and are not closed. The current local deployment has not been updated
with this candidate; independent review and runtime verification remain open.

Focused adversarial review of PR #73 found that a previously registered,
expired identity could reach the bootstrap-token enrollment fallback if a
token remained mounted. The candidate now persists an explicit
initial-enrollment-pending state and permits token enrollment only for that
unfinished bootstrap; expired or otherwise rejected existing identities remain
fail-closed for supported registration recovery. Regression tests cover the
expired-identity-with-mounted-token denial and clearing the bootstrap marker
after lost enrollment-response recovery. Focused Agent state/runner tests pass.
This fix remains in the unreviewed, undeployed PR candidate and does not qualify
live recovery.

This document tracks the production bar requested for Kordex as an infrastructure upgrade platform. A requirement is complete only when its code, failure behavior, audit evidence, and deployment evidence meet the acceptance criteria below. A Go interface or simulator alone does not count as an integration.

## Qualification status — authoritative record

Restricted Debian host-profile diagnostics — 2026-12-14 (partial UPG-11):
KORDEX Doctor's explicit `--host-executor` check validates ownership/modes of
the helper, profile, sudoers rule, replay state, operation markers and staged
package artifacts; verifies the exact no-argument sudo scope, profile schema,
public-key fingerprints, staged artifact digests and non-root service-account
groups; and runs read-only `visudo` syntax validation. The Community package
now includes the shared profile validator and administrator installer. Doctor
returns INCOMPLETE for Operator SSH Secret/known-hosts verification and Debian
repository-signature provenance because it does not read Secret contents and
a digest alone does not establish signed-repository provenance. The explicit
local run correctly returned INCOMPLETE because this management host has no
host-executor profile installed. Focused Doctor and package-render tests, the
installer test and Python/shell syntax checks passed. This does not install or
enable host execution, qualify a KORDEX package campaign, or change UPG-11's
runtime qualification status.

Current-source recovery-witness service and isolated runtime check — 2026-12-04
(partial UPG-12/UPG-18): the recovery-witness protocol now has a standalone
PostgreSQL-backed HTTPS service in the current development branch, plus Helm
and Kustomize deployment definitions. It verifies the root-signed witness
binding at startup, pins the authority and witness keys, requires verified
mTLS clients from an exact allowlist, restricts namespaces, validates signed
canonical requests and events, serializes compare-and-swap updates, records
consumed request IDs, verifies the complete event history on access, and
protects event and request rows from ordinary update/delete operations. Its
first SQL migration is embedded and checksum-recorded; changed or unknown
migration history causes startup to fail closed.

The development binary and trust/replay image candidates were built from
source revision `01a856527bf9906cac859eea5a81c01d80590978`, based on public
main `cf510e766e5a09d893aebc2436c6a23ba434d9da`. The witness is running as a
loopback-only user service against the existing dedicated development witness
PostgreSQL container. A real mTLS `truststate.WitnessClient` appended and read signed
checkpoints at sequences 0 and 1 across a witness-process restart, then at
sequence 2 after restarting the PostgreSQL container. The exact integration
test `TestPostgresWitnessHTTPProtocol` also passed under `-race` against that
PostgreSQL service after restart. The runtime uses disposable development
root, authority, witness, and TLS identities; its signed checkpoint events
are synthetic test data. The live service and checksummed responses are
preserved under the owner-controlled engineering state directory.

An additional isolated current-source development profile — 2026-12-04
(partial UPG-12/UPG-18): current-source trust-state, recovery-signer, and
recovery-witness binaries were built from `01a856527bf9906cac859eea5a81c01d80590978`
and run as loopback-only user services against three fresh databases on three
separate PostgreSQL clusters. Root-signed development bindings pinned the
authority PostgreSQL system identifier, authority and witness keys, endpoint,
customer, namespace, and validity. Trust-state, signer, and witness readiness
all passed with mTLS enabled. The existing Python transport performed a live
mTLS read; a disposable development-root-signed compare-and-swap committed
generations 1 and 2; the signed receipts were checked with the trust-state
attestor key; and a fresh read returned the same sequence and configuration
digest after restarting all three services and after restarting the witness
PostgreSQL container. The restarted witness database was backed up with
`pg_dump -Fc` and its archive catalog was verified with `pg_restore --list`.
The evidence is checksummed under
`execution/evidence/trust-stack-current-source-20261204/`.

These API writes use deliberately minimal development-only configuration
documents: they verify the backend protocol and recovery path, not the complete
customer trust-document validation flow or customer release authorization.
The trust-state namespace and all three PostgreSQL clusters still share one
host and administrator; neither database separation nor the development root
establishes independent rollback protection or production trust. The services
are not connected to the persistent Kordex hub. Current-source replay-registry
images are built, but a replay-registry service is not deployed in this profile.
No historical audit data was touched. UPG-12 and UPG-18 remain incomplete.

Replay-registry shared-witness compatibility and live local runtime — 2026-12-04
(partial UPG-12/UPG-18): a separately isolated current-source replay-registry
and `kordex-recovery-witness` profile exposed a protocol integration defect:
the shared witness validated only trust-state recovery events, while the replay
registry sent its distinct signed checkpoint event through the same witness
protocol. The witness now accepts the two explicitly versioned canonical event
formats, checks the authority signature and payload digest, enforces event to
checkpoint identity binding, validates replay genesis and operation structure,
and rejects unknown event protocols. Its durable history verifier uses the
same checks. A regression test covers a signed replay event and rejection of
an unknown signed format.

`go test ./...`, `go test -race ./internal/truststate ./internal/recoverywitness
./internal/replayregistry`, and `go vet ./...` passed. The current working-tree
recovery-witness and replay-registry binaries were then run as loopback-only
services with mTLS, bearer authentication for the registry, separate
PostgreSQL 17 clusters, a root-signed development witness binding, and distinct
registry, checkpoint-authority, and witness keys. The replay-registry
conformance harness passed all nine checks, including 12-way concurrent
reservation and acceptance, process restart durability, lost acknowledgements,
idempotent retry, and modified evidence rejection. It passed in a fresh
conformance namespace after a cold stop/start of the witness PostgreSQL
container. Both final database archives passed `pg_restore --list`; the two
database system identifiers differ. Runtime binary digests, conformance
results, database archive digests, and sanitized readiness evidence are stored
under the owner-only `execution/evidence/replay-witness-runtime-20261204/`.

This is isolated local development evidence only. The root, private keys, both
PostgreSQL clusters, and services remain under one workstation administrator;
the witness is not independently operated, the profile is not connected to the
persistent hub, and these runs do not establish non-rollback protection or
formal qualification. The conformance result intentionally reports
`qualificationAccepted: false`. No historical audit data or K3s resources
were changed. UPG-12 and UPG-18 remain incomplete.

This does not connect the witness to the persistent local hub's trust-state,
recovery-signer, or replay-registry processes. The witness, key material, and
database remain under the same local owner and host administration; PostgreSQL
restore and host rollback can therefore restore the witness too. The runtime
is not independently administered, production trust, non-rollback evidence,
or qualification. The Helm chart passed `helm lint`, and the Kustomize
trust-state-plus-witness composition rendered with the local Kubernetes
Kustomize renderer. No fresh Kubernetes installation of this component was
performed. UPG-12 and UPG-18 remain incomplete; historical audit records
remain unmodified and unverified from event 11.

The local disposable `make dev-check` now starts the compiled
`kordex-recovery-witness` process for the replay-registry PostgreSQL E2E when
the separate witness database is provided. That run uses the real root-signed
binding, authority key, mTLS identity, namespace allowlist, and durable witness
store rather than the in-process witness fixture. On 2026-12-04 both the
trust-state and replay-registry PostgreSQL E2E suites passed; diagnostics are
preserved in the owner-only dev-trust log
`~/.local/state/kordex/dev-trust/diagnostics/dev-check-20261204T235241Z-544e05382b39b680.log`.
The replay conformance restart hook stopped and relaunched both the real
registry and witness processes; the subsequent signed history read succeeded
from the separate witness PostgreSQL database. The disposable databases were
removed after success. This closes the test gap for the replay-registry/shared-
witness wire integration and witness-process restart, but remains single-host
development verification; it does not connect the witness to the persistent
hub or qualify rollback protection, recovery authority independence, or K3s
execution. UPG-12 and UPG-18 remain incomplete.

Dashboard navigation, fleet attention, and workload safety visibility —
2026-12-04 (partial UPG-13/UPG-14/UPG-23): an isolated candidate branch groups
the existing operational routes into Overview, Clusters, Nodes, Workloads,
Maintenance, Activity, and Settings; reduces the overview to five live summary
cards with links to existing cluster, node, and recovery views; and adds a
cluster-scoped Workloads page backed by the authenticated workload snapshot
API. The page reports only the API's existing controller, PDB, storage, PVC,
node-placement, and safety-blocker fields, and marks stale or incomplete
evidence as unknown/partial. It states that local operator checks remain the
maintenance authority. Dashboard typecheck, lint, package tests (72 passed),
production build, and `git diff --check` passed in the isolated worktree.
This is not yet deployed or browser-verified against the running hub. The
current agent protocol does not expose individual pod/container states,
Kubernetes events, logs, or resource metrics; OOMKilled, CrashLoopBackOff,
Pending, image-pull diagnostics, alerts, global search, and the guided
enrollment workflow remain unimplemented. No UPG requirement is complete and
no lifecycle qualification status changes.

Bounded pod status observations — 2026-12-04 (partial UPG-13/UPG-14/UPG-23):
the existing agent workload collector now reports pod identity (including UID),
owner, node, phase/readiness, conditions, container/init/ephemeral states,
restart counts, image references and observed image IDs, resource requests and
limits, and current/previous termination evidence. The collector does not read
Secrets, environment values, volume contents, logs, or events. A bounded issue
classifier distinguishes current CrashLoopBackOff, image-pull and container
waiting reasons, unschedulable pods, non-ready pods, prolonged Pending pods
(after a two-minute grace), stuck termination, and historical versus active
OOMKilled evidence; exit code 137 alone is not treated as OOMKilled. Excessive
restart counts are active only while waiting or with a termination in the last
30 minutes; otherwise they are historical. Pod, container, condition, report
limits, and a 768 KiB pod-observation wire budget
make truncation explicit. The signed
agent report carries these observations through the existing PostgreSQL-backed
workload snapshot. An organization-authorized, read-only HTTP endpoint provides
bounded filtering and pagination, and the Workloads page now defaults to active
issues with separate all-pods and historical-issue views. API contract, filter,
agent classifier, paginated collection, dashboard typecheck/lint/tests/build,
and `git diff --check` passed in an isolated candidate worktree. This endpoint
filters an existing bounded JSONB snapshot (at most 2,000 pod observations); it
does not yet provide normalized indexed workload storage or fleet-wide scale
qualification. Kubernetes event reasons such as probe, mount, quota, or detailed
scheduler messages, workload-controller health aggregation, metrics, log
access, multi-cluster issue aggregation, alerts, and detailed per-pod events
remain incomplete. No live candidate deployment, real unhealthy workload test,
browser verification, or lifecycle qualification was performed; the persistent
hub and existing cluster registration were not changed. This remains partial
evidence only and changes no qualification status.

Local candidate deployment and authenticated Workloads-page verification —
2026-12-05 (partial UPG-13/UPG-14/UPG-23): the persistent local development
hub's API and dashboard were upgraded in place to candidate source
`b7a9119c0fdf6e0e28807c2a83924d3a15a5d326`; their predecessor containers were
retained for rollback. Both candidate containers passed readiness checks. The
remaining hub services were not upgraded in this step: scheduler and agent
relay still run the earlier `cf510e7` image, while PostgreSQL and Keycloak
remain the existing persistent instances. An actual browser completed Keycloak
OIDC login, received a Secure and HttpOnly session cookie, and opened the
authenticated `/workloads` route against the live API. The page showed the
organization and the cluster's workload-safety summary, returned an empty pod
page as an array, and clearly marked pod-level observations incomplete; it
reported zero matching pod issues without implying that workloads were healthy.
This route exposed a null-to-array contract defect in the preceding candidate;
the API now emits `items: []`, the dashboard defensively normalizes absent items,
and an HTTP contract regression test covers the response. The API test, dashboard
typecheck/lint/unit suite/build, and authenticated browser check passed. Private
owner-only evidence records local image IDs, archive checksums, browser result,
and rollback container identities. The `kordex-spoke` Deployment is scaled to
zero; a separate `kordex-current-agent` and operator Deployment are running
with image digests distinct from the locally built candidate, and their source
revision was not verified. No candidate pod-level report was present. The
single-node local K3s cluster therefore does not demonstrate candidate agent
collection or qualify worker maintenance. This is not live unhealthy-workload
classification or lifecycle execution evidence. No real OOMKilled,
CrashLoopBackOff, Pending, or image-pull workload was tested. Fleet-wide issue
aggregation, normalized indexed storage, events, metrics, logs, alerts,
onboarding, scale qualification, and lifecycle qualification remain incomplete.
No UPG requirement is complete and no qualification status changes.

Signed pod-report PostgreSQL/API integration — 2026-12-04 (same partial
UPG-14/UPG-23): a disposable loopback-only PostgreSQL 17 container backed an
integration test that registered a cluster, enrolled an Ed25519 agent identity,
accepted a protocol-signed workload report through the real agent HTTP route,
read the persisted JSONB observations through the organization-authorized
paginated pod endpoint, and confirmed an unassigned tenant received HTTP 403.
The integration test passed. Its pod states are synthetic fixtures; it proves
signature verification, report validation, PostgreSQL persistence, query
projection, and tenant authorization, not Kubernetes collection on a live
cluster or dashboard browser rendering. The disposable database was removed.

Application-level restore and audit-integrity disclosure — 2026-12-04
(partial UPG-18): a private pre-deployment PostgreSQL backup was restored into
an isolated database, then migrations 015–017 were applied by current source
`6956624044da22a8638e6a27f50a756999eee51b`. The current control-plane image
(`sha256:09a43fe740ee2cc50649b38e682f4503b2bd2c8edd3b17c47ecfd2a4acae0d9f`)
returned authenticated readiness. A real Keycloak authorization-code/PKCE
login as an organization operator read the restored organization, two cluster
records, four nodes, three historical node operations, and 100 audit events;
cross-tenant access was denied. This fixture contained no campaign records.
Audit export correctly refused to sign the incomplete history with
`audit_integrity_unverified`, identifying event 8 as the first invalid event in
this separate local database copy. The dashboard now describes row hashes as
stored but chain-unverified and displays the first invalid event from an export
failure. This local fixture is distinct from the preserved GCP restore forensic
data, whose first mismatch remains event 11. Neither result authorizes rewriting
or rebaselining history. Evidence is kept in the owner-only engineering state
directory; no live hub database was modified.

New audit hash-v1 reproducibility — 2026-12-04 (partial UPG-18): the current
writer/verifier byte encoding is now factored as an explicit version-1 payload
routine and frozen with a golden payload/digest plus a separate-process test.
The disposable PostgreSQL JSONB round-trip and full audit store integration
tests passed under the race detector; the integration suite exercises
concurrent appends and tamper rejection. The live and restored historical chain
status is unchanged and remains unverified from event 11 in the GCP evidence;
no historical row or chain head was modified.

K3s SUC executor and admission candidate — 2026-12-04 (partial
UPG-01/UPG-04/UPG-05/UPG-06/UPG-14/UPG-24): draft PR #14 revision
`f1583f409932bcf501cce60bdc3b553cc023116b` adds signed policy schema v3
binding for both the SUC controller OCI manifest and runtime config digests.
The actual local K3s API server reported the SUC controller's containerd
`ImageID` as config digest
`sha256:117aa2b03eb165b3d0d602828041218b347b61557d3624dd89e5f9e6c1bb473f`,
which a manifest-only check could not match. Exact runtime digest matching now
accepts only the separately signed manifest or config digest. The change was
rebuilt and installed using the Kordex operator Helm chart in the disposable
Rocky Linux 10.3 KVM cluster running K3s `v1.37.2+k3s1`; source image manifest
digest is
`sha256:6dcca1aecfde7e70d110f1e60c2599a2add3eef5ed28a765e2cd7c4034f2f37a`.
The K3s upgrade executor remains disabled.

The local kube-apiserver admitted an unrelated non-target SUC Plan and an
unprivileged unrelated Pod. It rejected an unauthorized Plan, an unowned
privileged SUC Job, and an orphan controlled Pod. With the operator unavailable,
the API server rejected controlled Plan creation under `failurePolicy: Fail`;
after operator restart the webhook returned Ready again. The actual SUC v0.20.2
controller (source commit `96eced818739186f46a0ce1e343fe0aed6d499c7`) is Ready;
its approved OCI manifest digest is
`sha256:958ab323970750992e5f45e76cd04dfab089d405d54fd510805df212256af5a4`.
Kubernetes API-server envtest exercises the authorized Plan and Job/Pod
admission path with the runtime config digest as well as negative mutations.
Protocol, admission, controller, and store Go tests, focused race tests, full
Go suites, `go vet`, CRD generation, OpenAPI checks, and `make envtest` passed.
Checksummed live evidence is preserved in the owner-controlled qualification
evidence store (SHA-256
`f336010c1c62332fc77527f7ae1ba6ed9b5441f207ca536c5964ef77bf37b5e2`).

This remains admission and executor implementation evidence, not a K3s
lifecycle qualification. A single-node SQLite control-plane cluster with no
worker cannot qualify K3s maintenance; no native K3s mutation, workload-bearing
worker upgrade, application availability measurement, or host recovery was
performed. K3s mutation remains unsupported and disabled by default.

SUC controller reconciliation probe — 2026-12-17 (partial
UPG-01/UPG-04/UPG-05/UPG-06/UPG-14/UPG-24): source commit
`7cff416a094eb2506adf96dd342db37be2fdfe6` normalizes K3s `+k3sN` versions to
SUC's `-k3sN` `status.latestVersion` form before computing the Job version
label. The API lifecycle and Operator suites passed, including Kubernetes
1.37.0 envtest that rejects an SUC controller template whose safety settings
come from unverified `envFrom` data. In a disposable rootless-Podman Kind
cluster running Kubernetes 1.37.0, the pinned Kordex-patched SUC v0.20.2
controller (manifest digest
`sha256:c7100271ca0ea5b48dc13b716c91732016487bf7af5756eaf3984317f0649037`)
started Ready; its Plan CRD established, SUC RBAC objects were installed, and
the Kordex admission webhook was active. The installed upstream SUC role still
grants cluster-wide Node updates and Pod eviction/deletion; reducing those
permissions for Kordex's no-drain Plans remains open. An unowned Plan was
denied. SUC resolved a synthetic operation-bound Plan and attempted its native
Job; the current
admission path passed the Job-label/profile checks and rejected the request
because the synthetic signed permit had expired. No Job or upgrade Pod was
persisted. This confirms controller reconciliation and fail-closed expiry
behavior, not an authorized Job start: the fixture was not a Hub campaign and
had no distinct human approver. The target was synthetic and tainted against
scheduling; no K3s or host mutation occurred. The temporary Operator image was
an unreviewed development overlay, not an accepted or release artifact.

The disposable SUC manifest used inline controller settings and a test-only
scheduler affinity adjustment; it is not a supported customer installation
manifest. Live K3s upgrade, positive Job/Pod start, operation-status completion,
recovery, cancellation, and signed execution receipt remain unqualified.
SUC remains an adapter under the Kordex admission and safety boundary; no
autonomous Plan or GCP resource was enabled. Evidence is recorded in the
owner-only execution store. The existing 2026-12-04 admission evidence above
is preserved and was not rerun.

SUC node-mutation admission regression — 2026-12-17 (partial UPG-01/UPG-04):
source commit `c5965865c3006e3e41eb9135df9deab653ea9a0e` adds fail-closed
node-difference checks and the digest-pinned optional v0.20.2 installation
profile. On the changed source, `TestSafeSUCControllerTemplateRejectsAmbiguousSecuritySettings`
and `TestK3sPrivilegedPodClassificationFailsClosed` passed. The first attempt
without `KUBEBUILDER_ASSETS` correctly skipped the API-server test; rerunning
`TestK3sBoundaryIsInvokedByKubernetesAPIServerAndFailsClosed` with the already
installed envtest 1.37.0 binaries and `KORDEX_REQUIRE_ENVTEST=true` passed
against a real disposable kube-apiserver/etcd, rejecting SUC attempts to
modify the Kordex reservation label, annotations, taints, and pod CIDR. The
local Kind runtime is unavailable because rootless containerd is not running.
This verifies the admission regression slice only: no SUC controller, Plan,
Job, or Pod was deployed, and no signed campaign, positive execution, upgrade,
recovery, or audit receipt was qualified. The executor remains disabled by
default; no release status changes.

SUC chart permission contract — 2026-12-17 (partial UPG-01/UPG-04/UPG-06/UPG-24):
`scripts/test_suc_helm_rbac.py` renders the optional v0.20.2 chart and checks
that the default profile creates no controller or RBAC, while the enabled
profile requires a digest, dedicated namespace, one replica, and the exact
reviewed namespaced and cluster-scoped permission rules. It rejects invalid
digests, an alternate namespace, and multiple replicas. The check is wired into
the Helm CI job. This is a rendered-manifest regression test, not a live
Kubernetes authorization test or SUC execution qualification. The enabled
profile still depends on the fail-closed Kordex Node admission boundary to
constrain SUC's cluster-scoped Node update; no upgrade capability is enabled
by this evidence and no acceptance requirement is closed.

GCP API-server admission follow-up — 2026-12-04 (partial
UPG-01/UPG-04/UPG-14/UPG-24): a server-side dry-run against the actual managed
K3s API server exposed that an unowned SUC Plan in the dedicated
`system-upgrade` namespace was admitted by source revision `5d1b79e0`. No
object was persisted. The admission boundary was changed to deny every Plan
without a live Kordex operation binding in that dedicated namespace; unrelated
Pods and unprivileged Jobs remain admissible. Operator revision
`7cae4e1ca1706998ee0accb9f1787ef9f5e3de87` was deployed and the live API server
then admitted unrelated Pods/Jobs and denied an unowned Plan, a privileged
unowned SUC Job, and a privileged unowned Pod. Scaling the webhook service to
zero caused a controlled Plan request to fail closed; the operator was
restarted and its endpoint returned. All requests used API-server dry-run and
left no SUC Plan or Job. Checksummed owner-only evidence is in
`~/.local/state/kordex/engineering/2026-12-04/execution/gcp-current-source-deploy/evidence/api-server-admission-7cae4e1/`.

The current GCP lab was inspected through IAP: one K3s `v1.36.6+k3s1`
single-server cluster with two workers is connected to the hub; K3s execution
capability is still false. The operator gate is still off. The server uses the
single-control-plane topology for which this operator has no verified quorum
adapter, so server-first execution must remain blocked. No K3s Plan was
submitted and no native version transition was attempted. A real
authorization-code/PKCE login with the existing separate operator and approver
test identities read the organization, cluster, node, workload, and policy
APIs through the current hub; the identities and responses are preserved in
the owner-only evidence store. This is application/API authentication and
inventory evidence only, not a K3s lifecycle operation.

GCP API-server admission deployment — 2026-12-04 (partial UPG-01/UPG-04/UPG-14):
the current PR-head operator image
(`sha256:df7c694c8dd10e48c26ac18b3737c08d40ec183b16bac4bd98d88c96682bc7e5`)
was deployed to the existing private K3s qualification cluster with webhook
admission enabled and native mutation disabled. The live API server admitted
unrelated Plans, Jobs, and Pods and rejected an unowned privileged Job, a
Kordex-labeled Job without matching operation state, and an unauthorized
privileged Pod. A webhook outage rejected controlled Pods under
`failurePolicy: Fail`; after restart, admission recovered. Secret rotation was
exercised by replacing the serving certificate, restricting the webhook CA
bundle to the new certificate, and restarting the operator before a successful
API-server request. Evidence and checksums are preserved in the
owner-controlled store. This does not establish valid signed operation
admission or native execution. The managed cluster is K3s `v1.36.6+k3s1` with
one SQLite server and two workers. The current safety report blocks server
maintenance because cluster quorum evidence is unavailable and Kordex/system-
critical workloads are pinned to the server without matching disruption
budgets. SUC is not installed in this cluster, the operator reports K3s
mutation disabled, and no lifecycle operation was attempted.

GCP signed `ValidateOnly` campaign — 2026-12-04 (partial UPG-12/UPG-14/UPG-23):
the first real operator validation was correctly blocked with
`NoEligibleDestinationNode` while the disposable two-replica workload used
required anti-affinity. After preserving the deployment and making its
anti-affinity preferred while retaining its `minAvailable: 1` PDB, a fresh
OIDC authorization-code/PKCE requester previewed a single worker target. A
distinct approver authorized it; self-approval returned HTTP 403. The real hub
scheduler delivered the operation to the agent/operator, which completed
`ValidateOnly` with `ValidationPassed`. The K3s version did not change and no
node was cordoned. All three K3s nodes remained Ready and schedulable, and an
in-cluster HTTP probe recorded 51/51 successful responses across the
validation interval. Checksummed records are in the owner-controlled evidence
store. This demonstrates API-level approval separation, operation delivery,
local workload preflight, and safe validation only; it does not demonstrate
SUC execution, workload evacuation, a K3s upgrade, or recovery.

PR-head operator deployment and live admission verification — 2026-12-04
(partial UPG-01/UPG-04/UPG-06/UPG-14/UPG-24): source revision
`6482ad09fb4cd7fec939fdb333396747ac4c95c6` was built without cache. OCI labels
bind the image to API tree `d2640c82ba9a68a60fcff0ede1c6ceb5b6ef3a74` and
operator tree `08041e40bca9f4ae9aac6260d7c1dab0df113209`. The running local K3s
operator reports image config digest
`sha256:bd9d05dcafcd101dd5c7ff39a974b495d1f736bf6584dbde1c79e1efae9073d0`
(manifest digest `sha256:3e6f5177e1147c7bcd08c0d55c662cc6ef114f6f8552528179f2d7bca2446bb5`);
admission is enabled and the K3s executor is disabled. Against the actual
Kubernetes API server, unrelated SUC Plan and Pod dry-runs were admitted;
unauthorized Plan, unowned privileged Job, and unauthorized controlled Pod
dry-runs were denied. Scaling the webhook Deployment to zero made a controlled
Plan request fail closed because its service had no endpoint; the operator was
restored and its webhook endpoint returned Ready. Checksummed owner-only
records are `local-k3s-pr14-head-image-provenance.json`,
`local-k3s-pr14-head-admission.txt`, and `local-k3s-pr14-head-outage.txt` in
the private engineering evidence directory. This proves current-source
admission deployment and negative boundary behavior only: it does not prove a
valid signed K3s operation, native upgrade, worker recovery, or workload
availability.

K3s campaign-to-signed-operation wiring — 2026-12-04 (partial
UPG-01/UPG-05/UPG-08/UPG-11/UPG-13/UPG-14/UPG-18): the execution branch now
accepts an explicitly enabled `UpgradeK3s` campaign only with a complete
cluster target snapshot, fresh per-cluster K3s artifact policy digest, fresh
operator capability, and node-maintenance capability. The dashboard presents
whole-cluster targeting, including servers; the backend rejects node selectors,
topology canaries, incomplete policy coverage, already-cordoned targets, stale
inventory, and control-plane/worker identity drift. The immutable campaign plan
orders server targets before agents. At operation issue, PostgreSQL state and
fresh full-cluster inventory are checked again; node UID/name/role/readiness,
schedulability, version, and per-target campaign completion are bound into the
signed transition. Workers are rejected until each server is both reported at
the target version and marked successful by its own campaign operation. A
PostgreSQL-backed integration test exercised two server operations followed by
a worker operation and rejected out-of-band version and recreated-node
identity changes without creating an operation. A separate regression test
holds inventory at the old version after a verified operation report and
confirms the scheduler waits without pausing, then proceeds after refreshed
inventory arrives. These are control-plane tests using test-generated terminal
reports, not execution evidence: the operator gate remains false by default,
no signed campaign has reached the local agent, and no SUC lifecycle mutation
occurred. Dashboard typecheck, 71 tests, lint and production build passed;
full Go suites, PostgreSQL-backed store tests, focused race tests, API-server
envtest and `go vet` passed.

M3 qualification controller increment — 2026-11-22 (partial UPG-09/UPG-18/UPG-25):
`scripts/m3_qualification.py` now composes explicit local/customer stages and
emits all 22 canonical scenario/platform rows as NOT RUN until separately
accepted. Its version-1 customer input contract rejects missing/unknown slots,
caller-supplied statuses, unsafe paths, expired references, and hash mismatch;
a matching hash remains UNVERIFIED. The controller never invokes GCP,
Terraform, registries, or hosts. `scripts/m3_trust_state.py` now provides a
customer-rooted signed-receipt CAS client, a root-signed backend configuration
binding, and an isolated namespace conformance harness. Synthetic Ed25519
tests cover concurrency, rollback, sequence reuse, outage, and lost
acknowledgment. No customer backend has been selected or independently
verified, the replay registry remains unimplemented as a customer service,
and no customer artifacts, connectivity, cloud review, deployment, or host
maintenance were performed. These are implementation/contract increments,
not customer verification or qualification; all 22 rows remain NOT RUN and M3
remains NOT COMPLETE.

M3 trust-loader hardening increment — 2026-11-25 (partial UPG-12/UPG-18):
the production customer adapter loader now checks entry-point import origins
against the root-pinned installed distribution, verifies ancestor directory
ownership and non-writable permissions up to `/` (plus `O_NONBLOCK` file opens),
rejects preloaded or shadow modules and unpinned bytecode, rechecks loaded
origins and the package digest, and documents that the adapter remains
in-process trusted code rather than a sandboxed plugin. The trust role
validator now accepts the explicit `residual-risk-approver` role while
requiring it to be distinct from artifact, image, deployment, release-lock and
review authorities. The customer-backend conformance case sends a valid signed
same-sequence/different-digest CAS request directly to the backend and checks
for a signed conflict and unchanged state; this exercises backend behavior
rather than only client rejection. Synthetic fixtures and local tests are not
customer trust or backend conformance evidence. No customer adapter, root
trust, backend, independent approval, GCP operation, or host execution was
provided; all 22 real-host rows remain NOT RUN and UPG-12/UPG-18 remain
incomplete.

Recovery witness integrity increment — 2026-12-01 (partial UPG-12/UPG-18):
trust-state serving now requires a root-pinned HTTPS witness client, rejects
malformed or replayed checkpoint advancement, and reconciles authority history
forward-only against the witness head. The PostgreSQL integration path now uses
three distinct PostgreSQL clusters and covers committed witness state after a
lost acknowledgment, fixture reconstruction, and stale authority-database
restore detection. The complete `make test` target passed with all three test
database URLs set; the trust-state `-race` integration and `go vet` also passed.
This does not provide a production non-rollback witness: an ordinary third
PostgreSQL database can itself be restored, no independently administered
witness service is deployed. The current implementation candidate separates
authority signing into a restricted mTLS signer process; no production signer,
key custody, independently retained signing audit, or signer deployment has
been configured or independently reviewed. UPG-12/UPG-18 remain incomplete; no customer trust,
production acceptance, or M3 scenario row is established.

This document is the single source of truth for capability and qualification
status. Roadmap phases describe implementation history, not release support.
**No upgrade executor is production-qualified. Both execution gates default off.**

Live Helm spoke onboarding and inventory report — 2026-12-04 (partial
UPG-14/UPG-23): a real local K3s `v1.37.2+k3s1` spoke was installed from the
Helm chart and enrolled with its own machine identity. The first live report
was rejected because the local control-plane container was older than the
agent's `workloadInventory` report schema; this was a source/runtime skew, not
evidence of a current-source API defect. After backing up the PostgreSQL
database, applying current-source migrations, and deploying the control-plane
image built from source `5d1b79e0fc4490cc1920905540457be7dcd552e0`, the report
was accepted. The cluster and node APIs returned the actual cluster UID,
Kubernetes version, node UID, and Ready state; the workload API returned a
fresh observed snapshot with six workloads/six pods. The inventory exposed a
hostPath dependency, so this environment is not eligible evidence for a
disruptive upgrade. The consumed enrollment token was cleared, the persisted
machine identity survived an agent restart, and a subsequent report advanced
the durable snapshot version. Helm release revision 4 is `deployed`; the
control-plane `/readyz` endpoint returned HTTP 200. The source-built agent and
control-plane images carry the source revision label; exact local image IDs,
digests, database backup checksum, API observations, and checksums are
preserved in
`~/.local/state/kordex/engineering/2026-12-04/execution/local-spoke-lab/evidence/local-helm-spoke-current-source-20261204/`.
Regression checks `go test -race ./internal/inventory ./cmd/kordex-agent` and
`HELM=/tmp/kordex-helm-3.19.0/linux-amd64/helm bash
scripts/test-agent-inventory-rbac.sh` passed. This is a one-cluster local
Helm enrollment/inventory demonstration only: it does not verify Kustomize
installation, multiple independent clusters, K3s admission for a signed
upgrade, native K3s mutation, workload availability during host maintenance,
or recovery from a K3s upgrade. The executor remains disabled.

M3 operator execution increment — 2026-11-25 (partial UPG-04/UPG-05/UPG-10):
Ansible EE Job identity validation now accepts only the Job selector, generated
labels, and Pod/Job defaults observed from the local kube-apiserver API test;
all remaining Job spec fields stay exact, and mutation tests reject changed
selectors, labels, scheduler, termination path, and host networking. The
recovery terminal checkpoint now preserves `Failed` rather than mapping it to
success, reservation-owner lookup is scoped to the watched operation namespace,
and checkpoint timestamp monotonicity uses Kubernetes' persisted RFC3339
second precision. The API-server test, controller/execution/protocol Go suites,
`make test`, and `make vet` passed locally. No GCP, Terraform, or real-host
operation was performed; these tests do not qualify upgrade execution and all
22 M3 rows remain NOT RUN.

Historical M3 readiness audit — 2026-11-20: this record covered the then-selected
Ubuntu 24.04 supplemental profile. Ubuntu OS identity was checked by the signed
policy contract, operator admission, qualification runner, fixed EE catalog,
and Debian playbook. Offline artifact digest/tamper, runner
preflight/cancel/restart, and evidence-verifier contracts had local automated
coverage. A disposable Ubuntu VM and reachable hub were not available, so
package change, reboot, live recovery, and failure-matrix execution remained
**NOT RUN**. This historical profile does not satisfy the current M3 bar below:
Debian 13 and genuine RHEL 9.8 or later are required, and all 22 rows remain
**NOT RUN** until real-host evidence is independently accepted.

M3 deployment identity increment — 2026-11-22 (partial UPG-12): Terraform
provisioning, lifecycle power/inventory, and VM workload identities are
separated. Terraform consumes pre-created server/worker service accounts and
has no service-account create/update/delete permissions. Conditionable Compute,
DNS-record, and Secret Manager Terraform permissions are split from project-
scoped network/subnetwork/managed-zone permissions; the latter require an
isolated disposable project. Lifecycle power is a two-permission custom role
bound per VM, with separate read-only inventory and per-instance IAP/OS Login
access. Local contract tests and Terraform formatting passed. IAM roles were
not created or exercised, migration 016 was not deployed, billing headroom was
not provided, and all 22 M3 host rows remain NOT RUN; this is not deployment or
qualification evidence.

M3 deployment handoff increment — 2026-11-22 (partial UPG-12/UPG-18):
`docs/m3-control-plane-deployment.md` records the supported customer Helm
target, immutable-image release prerequisite, pre-install/pre-upgrade migration
hook, migration-016 checksum, readiness and authenticated read-only lifecycle
verification, and forward-only rollback constraints. The lifecycle IAM runbook
now separates project-IAM-owner commands from delegated per-resource bindings
and includes ordered revocation after approved lab teardown. This is a
repository-source review and operator handoff only: no signed image digest for
the current revision, customer deployment target, credentials, migration
execution, API authentication, IAM mutation, or billing-owner evidence was
provided or exercised. All 22 real-host qualification rows remain NOT RUN.

M3 platform baseline update — 2026-11-21: the required OS evidence is Debian
13 Trixie at the latest stable point release verified when provisioned and
RHEL 9.8 or later (prefer the latest verified RHEL 9 minor). The verified
Debian point release and exact RHEL image/minor are bound through package
preflight, guarded Terraform inputs, startup checks, and qualification evidence.
Ubuntu 24.04 is supplemental only. No real-host qualification is implied.

M3 selected-OS binding increment — 2026-11-21 (partial UPG-02/UPG-09/UPG-25):
the maintenance policy digest now includes the selected Debian 13 point release
or exact RHEL 9 minor, and the EE host receipt and qualification verifier bind
that identity to package policy, machine/platform evidence, and the concrete
lab image. Local protocol, executor, preflight, lab, and evidence tests cover
the binding and rejection of old/unsupported profiles. This is implementation
and local-test evidence only; no customer image, signed package set, or
real-host execution was verified. These requirements and every qualification
row remain incomplete.

M3 created-image evidence increment — 2026-11-21 (partial UPG-02/UPG-09/UPG-18):
the guarded qualification path now checks the live server and both worker
instances after authorized lab creation, reads each attached boot disk's
`sourceImage` and `sourceImageId`, and requires the approved image self-link
and server-assigned ID. It repeats that read-only check immediately before a
qualification operation and binds the timestamped three-node result into the
evidence verified by the canonical matrix checker. Local Python regression
tests cover matching disks, image-ID substitution, missing/duplicate node
records, and a stale or post-start check; the complete Python infrastructure
suite, the 101 integration tests, all five Go module test/vet suites and race
tests, Terraform `validate`/format, and the rootless offline OCI test passed.
No Terraform plan/apply, GCP query, host operation, or external service call
was performed. GCE boot creation still references the image self-link/name,
so the check detects but does not eliminate substitution between the final
pre-apply resolution and disk creation. Customer image approval, risk
acceptance, trust/replay integration, artifacts, private connectivity, and all
22 real-host results remain outstanding; no qualification row or execution
gate changed.

Node-maintenance RBAC readiness increment — 2026-11-19 (partial UPG-04/UPG-14):
the operator now checks its effective drain/recovery permissions with
self-subject access reviews and publishes `nodeMaintenance` through its
capability Lease and agent report. Campaign preview and scheduler admission
fail closed when the capability is missing, stale, or false. The local
operator and Kubernetes API remain authoritative; the probe currently runs at
operator startup and is not a continuous RBAC-change monitor. Operator unit
tests and the complete PostgreSQL-backed control-plane store package passed,
including withdrawal before scheduler dispatch. No cluster or host operation
was used, and all qualification rows remain NOT RUN.

Recovery-queue increment — 2026-11-19 (partial UPG-14/UPG-16/UPG-18): the
management API and dashboard now provide an organization-scoped, read-only
queue for `Blocked`, `RecoveryRequired`, and `Failed` operations. It shows the
reported phase/checkpoint and freshness context; it does not authorize retry,
uncordon, or reservation release. PostgreSQL query, tenant filter, bounded
pagination, UI typecheck, and dashboard build tests passed locally. Helm
v3.19.0 chart lint, Helm/Kustomize workload parity, and management-plane
availability renders also passed. This is not a verified recovery workflow or
qualification evidence. Recovery acceptance remains incomplete and all
host/provider qualification rows remain NOT RUN.

Observability increment — 2026-11-19 (partial UPG-17): the operator exports
bounded terminal outcomes, RecoveryRequired counts, operation/drain/reboot
durations, oldest active reservation age, and aggregate active RecoveryRequired
count/oldest-age gauges from a leader-elected Kubernetes API snapshot; API and scheduler emit
low-cardinality OpenTelemetry spans. The operator maintenance reconciler also
emits spans with bounded phase/action/outcome and normalized error class. OTLP
export is explicitly configured and off by default in Helm/Kustomize. Local
unit, database, render, and contract checks passed, but no Prometheus/Grafana
stack or OTLP collector was deployed, no alert/SLO threshold was measured, and
no trace retention or cross-service trace behavior was qualified. Agent
allowlisted outbound API spans and W3C trace-context propagation are now
implemented, but the agent-to-API collector path has not been exercised and
operator reconciliation is not correlated to a hub trace. UPG-17 remains
incomplete; no upgrade matrix row or execution gate changes.

Dashboard concurrency-policy increment — 2026-11-19 (partial UPG-20/§19):
organization administrators can review and update organization, fleet, site,
zone, and site-unavailability admission limits through an explicit,
revision-checked dashboard flow. Cluster and node concurrency remain fixed at
one. The API continues to enforce administrator authorization, optimistic
revision checks, validation, and audit persistence; scheduler admission and
local operator safety checks remain authoritative. This is not the complete
typed maintenance policy editor or circuit-breaker implementation. No executor
gate or qualification row changes.

| Path | Available verification | Real disposable upgrade evidence | Qualification |
|---|---|---|---|
| Self-managed Debian 13 Trixie APT + reboot; Ubuntu 24.04 supplemental only | EE contract/simulator tests, guarded runner/evidence tests, controller API-server envtest (local record below) | None recorded | Incomplete; Debian 13 host evidence required; Ubuntu does not substitute |
| Self-managed RHEL 9.8+ DNF + reboot | Contract/simulator and shared controller API-server tests; no OS compatibility proof | None recorded | Incomplete; exact customer image and repository inputs plus RHEL host evidence required |
| GKE node-pool version upgrade | Contract/simulator and runner guardrail tests; API-server tests do not exercise GKE | None recorded | Incomplete; defer expansion until the Debian 13 and genuine RHEL 9.8+ M3 evidence is accepted |
| Self-managed offline package transfer/staging/install | Local artifact, digest, packaging, and policy contract tests | No disconnected-site or VM upgrade record | Incomplete; include in Debian 13 and RHEL 9.8+ qualification |

Historical Kubernetes registration, validation, or drain drills do not establish
host package/reboot or provider upgrade qualification. No requirement is marked
complete by the preparation work below.

Supply-chain implementation note — 2026-11-18: runtime image base references
are now digest-pinned and checked in CI. A manual, explicitly gated image
release path is configured to scan candidate digests, attach SBOM/provenance,
sign with Cosign, and publish only after the existing CI jobs pass. An opt-in
Kyverno policy verifies release-workflow image signatures and digest references,
but no live admission test has been run. The release workflow has not been
dispatched and has no release evidence. This tooling does not qualify the host EE,
playbooks, package artifacts, or any upgrade executor; UPG-01, UPG-06, UPG-09,
and UPG-25 acceptance remains unchanged, and all qualification matrix rows stay
NOT RUN.

Restricted-egress manifest note — 2026-11-19 (UPG-19): an opt-in Kustomize
spoke overlay now renders agent/operator egress policies with bounded DNS,
Kubernetes API, and management endpoint rules. Exact endpoint addresses are
documentation placeholders until replaced for a site; optional dependencies,
DNS selectors, and CNI enforcement still require site validation. Nine Helm and
Kustomize render-contract tests passed, including checks that default spoke
manifests remain unrestricted. This is manifest evidence only: no live network
policy enforcement or offline host-upgrade case was run, so UPG-19 acceptance
and all qualification matrix rows remain unchanged.

Customer agent mTLS transport prerequisite — 2026-11-21 (UPG-19 partial only):
the agent can opt into a fail-closed HTTPS client certificate mode with an
explicit server CA and DNS identity. A standalone relay now requires verified
client certificates, maps a single URI SAN to an enabled cluster, compares
that mapping with signed request cluster IDs or the enrollment body, and
forwards only the five existing agent method/path pairs to a fixed internal
API Service. It adds no identity header and makes no API authorization change.
Synthetic relay and certificate tests, integrations `go test ./...`, `go vet`,
and race tests pass. The Helm chart renders only a ClusterIP Service and
restricted NetworkPolicy by construction, but Helm is unavailable for chart
render validation. No customer PKI, image release, private route, live
NetworkPolicy enforcement, customer deployment, or offline deployment was
tested. UPG-19 remains incomplete and all host/provider qualification rows
remain NOT RUN.

Recovery reservation note — 2026-11-19 (UPG-05/UPG-10): the operator now checks
that a recovering operation still owns the durable cluster-slot Lease before it
performs recovery verification or removes its node cordon. A missing Lease or a
Lease held by another operation records `ReservationLost` and keeps the recovery
fence; recovery does not reacquire the reservation or alter its new owner. When
a new operation encounters a held slot, it checks whether the holder UID still
has a `NodeMaintenance` record. A missing record produces
`OrphanedClusterReservation`; a live record keeps the ordinary
`ClusterConcurrencyLimit` reason. Lookup errors remain errors, and neither case
releases the Lease automatically. Controller tests cover lost recovery
reservations, live and orphaned holders, and failed owner lookup. This is
controller-level evidence only; it does not qualify host package/reboot
execution, and qualification rows remain NOT RUN.

Recovery audit-capacity increment — 2026-11-19 (UPG-05/UPG-10/UPG-14/UPG-18):
the operator switches to `RecoveryRequired` at its 240-event safety threshold
and now keeps a stable `AuditCapacityReached` blocker instead of appending a
new phase event for every later recovery reason. A forced checkpoint still
persists its structured checkpoint without growing the phase history. The
controller refuses any unrecorded transition if the hard 256-event report
bound is reached. A regression test exercised repeated recovery reasons and a
forced checkpoint, then verified the persisted operation report remained
valid. This is local fake-client/controller evidence; it does not qualify
restart recovery on a live cluster or change any host-upgrade qualification
row.

Durable operation phase-transition increment — 2026-11-19 (UPG-04/UPG-05/UPG-14/UPG-18):
the protocol now defines the maintenance phase graph, including legal blocked
resumption, pre-mutation cancellation, and verified provider cancellation.
The operator emits the terminal-to-recovery exception only when the original
node identity and cordon-owner annotation still match; hub report validation
requires the corresponding `TerminalRecoveryIncomplete` reason and rejects
other impossible phase histories. The operator checks each new status against
the graph and its last durable event. A missing original-cordon checkpoint
now remains in `RecoveryRequired` instead of being reported as a terminal
failure. Tests cover legal and illegal edges, blocked resumption, hub report
rejection, and retention of the reservation when recovery metadata is missing.
Full local Go/store tests and build/contract checks passed. These are
code/database tests only; live restart/recovery qualification and all
host-upgrade qualification rows remain outstanding.

Phase-event chronology increment — 2026-11-19 (UPG-05/UPG-14/UPG-18):
shared operation-report validation now rejects backwards event times and
allows equal times for coarse-resolution clocks. Operator phase persistence
clamps event time to the preceding event when the wall clock moves backwards.
`make test`, `make vet build contract`, and the full control-plane store suite
against temporary loopback PostgreSQL 17 passed; the temporary container was
removed after the run. This is local contract/database evidence, not
clock-synchronization or live restart qualification; these requirement
acceptance criteria remain incomplete and all host-upgrade rows remain NOT RUN.

The hub also rejects report phase/checkpoint/receipt timestamps more than the
existing two-minute `ClockSkew` allowance ahead of PostgreSQL
`clock_timestamp()`. The operation-sync response returns current database time
using `clock_timestamp()` instead of transaction-start time. Protocol tests
cover future phase, host checkpoint, host receipt, and provider checkpoint
evidence; the PostgreSQL-backed operation test verifies a future-dated report
conflicts while a subsequent valid report is accepted. This is local input-
validation evidence, not clock-synchronization or live recovery qualification.
UPG-05, UPG-14, and UPG-18 remain incomplete; all host-upgrade rows remain NOT
RUN.

Hub report ingestion validates action-specific phase transitions and successful
terminal paths. Drain/host success requires recovery verification and uncordon;
host success also requires its terminal upgrade checkpoint. Provider success
requires workload verification and a terminal checkpoint with original node
identity evidence, except when the target version was already present. A
PostgreSQL-backed store test rejects drain phases attached to a ValidateOnly
request, while protocol tests exercise the accepted/rejected action matrix and
success paths. This is central audit-consistency evidence only; the operator's
local checks remain authoritative, and no qualification row changes.

Successful host-upgrade report acceptance additionally requires ordered
preflight and apply receipts, an apply action marker bound to the operation,
plan, node, machine, and boot identity, and agreement between the receipt,
checkpoint, and outer operation about whether a reboot occurred. When a reboot
was requested, the report must include the `Rebooting` phase and a verified
reboot receipt with the changed boot ID and matching action marker. Protocol
tests reject missing, reordered, or mismatched evidence, including an expected
kernel mismatch when the plan pins one or package-version drift across reboot;
PostgreSQL-backed store and campaign tests cover report ingestion and valid
success fixtures. Receipt
timestamps are independently bounded but are not ordered against operator
timestamps because they originate on different clocks. This strengthens audit
consistency; it does not independently attest cluster-local execution or
qualify package/reboot behavior. UPG-02/03/04/05/14/18 and all qualification
rows remain incomplete/NOT RUN.

Deployment-parity implementation note — 2026-11-19 (UPG-19): CI now renders
the five agent, operator, API, scheduler, and dashboard workloads through both
Helm and Kustomize, then compares their shared security, resource, probe, port,
service, disruption-budget, runtime image-tag, and default-off execution
contracts. Paired render inspection exposed stale Helm control-plane/dashboard
tags (`0.6.0` and `0.5.0`) relative to Kustomize/offline bundle `0.8.0`; the chart image
defaults and `appVersion` now match `0.8.0`, with chart package versions bumped.
Four local render-contract tests passed. The comparison excludes
packaging-specific environment references and optional metrics endpoints, and
is not a deployed availability or host-upgrade qualification; UPG-19 and every
qualification matrix row remain incomplete/NOT RUN.

Tenant-read isolation implementation note — 2026-11-19 (UPG-16, UPG-18): a
PostgreSQL integration now seeds two organizations and verifies that site,
fleet, cluster, node inventory, audit, and dashboard aggregate reads stay in
the requesting organization, including an explicit foreign-cluster filter.
The test passed against a temporary loopback-only PostgreSQL 17 container.
This adds local database evidence but does not complete UPG-16 or UPG-18,
prove concurrent isolation under load, or change any upgrade qualification row.

## M3 qualification — Debian 13 and RHEL 9 disposable hosts

The [Fleet Platform roadmap](KORDEX-FLEET-PLATFORM-ROADMAP.md) expands the product
direction in reviewable increments. The current read-only discovery/compatibility
foundation and security patches address UPG-04, UPG-12, UPG-14, UPG-18 and UPG-19;
[actual checks and limitations](KORDEX-PRODUCTION-READINESS.md) do not complete
those requirements or qualify any additional driver. Unsupported catalog entries
never become executable merely by registration. The former Ubuntu-first plan is
superseded: the M3 matrix requires all eleven cases on Debian 13 Trixie at the
latest approved stable point release and RHEL 9.8 or later, preferably the latest
verified 9.x minor. Ubuntu 24.04 is supplemental and cannot substitute.

Scope: run one selected OS profile at a time in a dedicated three-node K3s lab
with one control-plane server and two same-profile workers. The unmaintained
worker must remain a Ready, eligible peer while its counterpart is maintained.
Use the exact recorded image, architecture, OS point/minor, kernel, package and
repository snapshot, and pinned K3s release. Debian and RHEL results apply only
to their separately identified image/package combinations. Ubuntu remains
supplemental. Do not add executors/providers or expand GKE. A connected VM run
alone cannot qualify air-gapped delivery.

Traceability: UPG-01–06, UPG-09–10, UPG-12, UPG-14, UPG-18–19,
UPG-24–25. This is a qualification plan, not acceptance evidence for these IDs.

### Entry checklist

- [ ] Identify a dedicated disposable cluster and worker, independent reviewer,
  lab owner, VM snapshot/reset procedure, serial-console access, and network
  fault controls. Keep management/control-plane nodes out of the target set.
- [ ] For the GCP self-managed lab, review that the selected project contains
  no shared or non-disposable infrastructure before designation. The project
  must carry the live `kordex-disposable=qualification` label, appear in the
  Terraform `allowed_project_ids` allowlist, and match the separate
  `project_id_confirmation`. Review the saved plan before applying it. Before
  an upgrade, recheck the project designation and separately confirm the exact
  cluster/node/UID from preflight. These project checks are lab-entry safety
  controls, not production qualification evidence.
- [ ] Record source commit plus the hash and retained patch/archive of any
  uncommitted inputs, including any untracked dependencies; review and capture
  them before building a qualification release. Record UTC
  times, architecture, OS image digest, kernel, Kubernetes, runtime, EE image,
  playbook/collections digests, policy UID/generation/digest, cluster UID, node
  UID, machine-ID, boot-ID, timeout bounds, and workload baseline.
- [ ] Verify trusted signing keys, exact image allowlist, pinned SSH host keys,
  fixed local credentials, independent campaign approvals where applicable,
  and signed cancellation. Test altered/stale/wrong-target authorization and
  digest mismatch rejection with no host mutation; retain actual results.
  A signed manual operation is not evidence of independent campaign approval.
- [ ] Transfer and verify the signed offline bundle and policy-bound package
  archive; stage all dependencies on the worker. Record every artifact digest
  and exact target version, including a package that actually changes and a
  controlled reboot (`Always`, plus expected kernel for a kernel package plan).
- [ ] Deny public egress and package repositories during installation/recovery;
  retain firewall/DNS/flow logs proving this. Allow only documented site-local
  management, Kubernetes, registry, and EE-to-worker SSH flows. First-boot
  downloads in an optional cloud lab are not disconnected installation evidence.
- [ ] Configure and review the disposable lab target, enable host execution only
  on its operator, then run the read-only readiness preflight below and review
  its exact cluster/node/UID confirmation before submitting an operation. Leave
  repository defaults and provider execution gates disabled. Confirm a workload
  with a PDB can drain and recover and that the management plane survives the
  worker's loss.

### Exact case checklist and pending results

Start each independent case from the reviewed baseline with a new operation ID
and signed authorization; preserve the original operation and host journal
throughout a restart/recovery case. Do not reset the VM until evidence is saved.
`Runner` means the existing runner supports the case; `External` requires lab
fault injection and the recorder. Runner and manual supplements are outside
the pinned matrix and must be recorded separately, without relabeling them as
matrix cases. Every row is **NOT RUN** on both required platforms as of
2026-11-21.

| Case | Method / trigger | Required observation and safe result | Result / evidence |
|---|---|---|---|
| `clean-upgrade` | Runner; real package change and required reboot | Exact packages; same machine-ID/node UID; changed boot-ID; expected kernel; Ready node and workloads; owned cordon and reservation released; `Succeeded` | NOT RUN / none |
| `cancel-during-executing` | Runner `--cancel-on-phase Executing` | Signed cancellation observed; no repeat apply; verified `Cancelled` recovery or fenced `RecoveryRequired` | NOT RUN / none |
| `cancel-during-reboot` | Runner `--cancel-on-phase Rebooting` | Cancellation cannot assume reboot stopped; verify host identity/boot and recovery or retain fence/reservation | NOT RUN / none |
| `operator-restart-during-executing` | Runner; restart Deployment after durable `Executing` | Different Ready pod UID; same operation/checkpoint; no duplicate mutation; verified success or intervention | NOT RUN / none |
| `ssh-loss-during-apply` | External; block TCP/22 during `Executing`, then restore | Durable intent and timed drop/restore logs; read-only inspection; no apply replay; matrix requires `RecoveryRequired` | NOT RUN / none |
| `partial-package-application` | External; package-manager failure after one pin changes | Exact changed packages and exit code; no replay; `RecoveryRequired` with fence/reservation | NOT RUN / none |
| `reboot-never-returns` | External; prevent return after durable reboot intent | Record unavailable interval through configured timeout; `RecoveryRequired`; reservation retained | NOT RUN / none |
| `ssh-loss-after-reboot-request` | External; drop/restore SSH after reboot intent | Prove intent, network interval, boot/host observations; no second reboot; matrix requires `RecoveryRequired` | NOT RUN / none |
| `wrong-machine-id` | External; present a different machine during recovery | Identity mismatch rejected; `RecoveryRequired`, original ownership retained | NOT RUN / none |
| `node-replaced-during-recovery` | External; replace Node object | Changed UID rejected; replacement untouched; original reservation retained | NOT RUN / none |
| `wrong-kernel-after-reboot` | External; boot different kernel | Exact expected/observed kernel; `RecoveryRequired`, fence/reservation retained | NOT RUN / none |
| EE process interruption | Manual supplement; terminate runner process inside EE after `apply-intent` | Retain Job/process exit and journal; inspect same operation read-only; no repeat install; recover only with matching evidence, otherwise intervention | NOT RUN / none |
| Qualification observer restart/timeout | Manual supplement; stop local observer while apply/reboot continues | Observe the existing operation ID via API/kubectl after restart; timeout does not cancel or authorize another apply | NOT RUN / none |
| `cancel-before-apply` | Runner supplement; `--cancel-on-phase Draining` | No apply/reboot intent or package change; any acquired cordon/reservation released only after verified safe recovery | NOT RUN / none |
| `cancel-during-recovery` | Runner supplement; `--cancel-on-phase VerifyingWorkloads` | No premature uncordon/release; ready identity/packages/kernel/workloads required, otherwise intervention | NOT RUN / none |
| Reboot not issued / lost response | Manual supplement; block delivery after reboot intent or lose response | Distinguish unchanged boot-ID from completed reboot through read-only evidence; no blind reboot retry; unresolved state fenced | NOT RUN / none |
| Agent process restart | Manual supplement; restart agent during execution | Durable inbox/ack and same operation identity; no duplicate host action; verified recovery or intervention | NOT RUN / none |
| Offline transfer/staging tamper rejection | Manual supplement; alter one package/archive or signed digest before mutation | Digest/signature failure blocks install; retain rejection and no-mutation evidence, then restore baseline for other cases | NOT RUN / none |

For every ambiguous case, capture the root-owned action journal, immutable
receipt references/digests, local checkpoint and durable event history, Job UID
and logs, host package state, machine/boot/node identities, Node cordon owner,
and live `kordex-maintenance-cluster-slot` holder. Demonstrate that missing or
contradictory evidence retains the fence and reservation. Do not manually
uncordon, delete the journal/checkpoint, or resubmit mutation to obtain a pass.
After connectivity returns, use the documented read-only recovery procedure;
record the intervention and resulting state. `RecoveryRequired` proves safe
fencing only, not successful restoration or automatic rollback.

The runner's `--execute` always creates a new operation; it is **not** a resume
command. Execution now requires a new evidence output path and persists its
operation ID before the submission request, then saves redacted observations
while polling. After observer loss, inspect the existing operation with the
read-only command below. Process-interruption supplements still need reviewed
manual fault injection. Cancellation supplements now have runner triggers, but
their host journal, reboot, and workload evidence still requires review.

Use fresh baseline VMs and new evidence paths for the cancellation supplements:

```sh
python3 tests/integration/self_managed_upgrade_smoke.py --execute \
  --cancel-on-phase Draining --evidence ./qualification/cancel-before-apply-debian.json
python3 tests/integration/self_managed_upgrade_smoke.py --execute \
  --cancel-on-phase VerifyingWorkloads --evidence ./qualification/cancel-during-recovery-debian.json
```

Run one command per independently restored baseline, using the same exact
disposable-target confirmation required for other execution cases. These
reports have `qualificationScope: supplemental` and cannot satisfy a pinned
matrix case. Use controlled workload termination/readiness delays to make the
requested phase observable. If polling misses it, or the operation succeeds
instead of cancelling, the runner fails the cancellation drill rather than
reporting a pass. A pre-apply cancellation also fails if durable history or
receipts show host execution raced ahead. Retain the host journal to establish
absence of mutation; controller history alone cannot prove the host was untouched.

Cancellation intent and a redacted phase snapshot are persisted before the API
request. A lost response stays `SubmissionUnknown`; do not automatically repeat
cancellation or invoke a new execution to resolve it. Observe the same operation.

To observe an interrupted run without creating another operation:

```sh
python3 tests/integration/self_managed_upgrade_smoke.py \
  --observe-evidence ./qualification/clean-upgrade-debian.json \
  --timeout-seconds 14400 --evidence ./qualification/clean-upgrade-observation.json
```

Keep `KORDEX_API`, `KORDEX_ORG_ID`, `KORDEX_CLUSTER_ID`, and
`KORDEX_EXPECTED_CONTEXT` set to the original run and provide a valid API token.
The observer verifies the saved management origin, tenant, cluster UID, context,
node UID, policy identity, and exact request against read-only live observations.
It does not require current executor capability, policy availability, or node
schedulability, since the worker may be rebooting or fenced. A different Node
UID blocks this observer; use the separate replacement-node drill and manual
inspection rather than treating it as recovered. Original records lacking the
saved origin/organization/target fields also require manual inspection.

The new output is a separate `self-managed-linux-upgrade-observation` report,
not an execution case accepted by the qualification verifier. It cannot prove
an injection happened while the observer was down. Missing operations, lost
submission responses, and timeouts never authorize resubmission. No new
execution, signed cancellation, rollout restart, or recovery action is issued
by observation; host recovery itself still requires the existing operator and
verified recovery procedure.

### Evidence record and exit checklist

For each row, replace `NOT RUN / none` only with a measured result, UTC interval,
run/operation IDs, relative evidence path, SHA-256 manifest, reviewer, and
remaining limitations. Retain runner JSON, copied fault-control logs, host
journal/package/reboot evidence, Kubernetes snapshots, workloads, audit events,
and egress-denial evidence in a durable lab archive. Keep tokens, keys, and
signatures carrying reusable authority out of the archive. Unit-test fixtures
are synthetic and must never be used to fill these rows.

- [ ] Review every Debian and RHEL case and supplement against UPG-01–06,
  UPG-09–10, UPG-12, UPG-14, UPG-18–19, UPG-24–25; record unmet acceptance
  criteria.
- [ ] Use `<case-id>-debian.json` and `<case-id>-rhel.json` for the eleven
  existing matrix cases; retain supplemental Ubuntu reports separately. The
  pinned verifier requires **both** Debian 13 and RHEL 9.8+ evidence for every
  case. Do not change the matrix/digest or fabricate records to bypass this.
  A result from one required OS does not qualify the other.
- [ ] Have a second operator check raw fault logs, actual package changes,
  reboot identity, no repeated mutation, recovery/fencing, and offline egress
  evidence. Record failures as failures, including unsupported recovery paths.
- [ ] Record whether each fenced VM was subsequently restored or deliberately
  destroyed after evidence retention. Disable the lab execution gate and remove
  credentials/resources at teardown. Qualification does not change defaults or
  authorize a production rollout.

### Preparation verification — 2026-11-17

This session removed the accidental root `--digestfile` (synthetic digest),
classified all 77 initial untracked files, and preserved 76 substantive source,
test, documentation, and deployment files pending focused review. The proposed
commit contains only README, this document, and the historical roadmap; no
execution code or default gate changed. Untracked dependencies are not release
or qualification evidence.

Command: `python3 -m unittest discover -s tests/integration -p 'test_*upgrade*.py' -v`.
Result: **42 tests passed**, covering host/GKE runner guards, fault recorder,
evidence validation, and operator-restart tooling. These are local synthetic
checks only. `kubectl config get-contexts -o name` returned no configured
contexts; no disposable worker, host mutation, failure injection, disconnected
installation, or infrastructure qualification was performed this session.
All case results above remain pending; no requirement completion is claimed.

### Observer interruption preparation — 2026-11-17

Addresses tooling for UPG-04, UPG-05, UPG-09, UPG-10, and UPG-18; none is
complete. The qualification runner now uses mode-0600 atomic writes with file
and directory fsync, records the operation ID before submission, refuses to
reuse an existing evidence output, and checkpoints observations. Read-only
observation of a saved operation produces separate supplemental evidence.
Execution code, provider paths, default gates, and the pinned failure matrix
are unchanged.

Verification: `python3 -m unittest discover -s tests/integration -p 'test_*upgrade*.py' -v`
passed **56 tests**. Coverage includes lost submission responses, evidence-write
failure blocking submission, an actual child-process SIGKILL against a fake
transport with the ID retained, read-only observation, identity mismatch,
timeout/unknown outcomes, and live-fence/reservation requirements. These are
local synthetic tooling tests; the process kill did not interrupt a real EE,
host mutation, or Kubernetes operator.

A real read-only preflight invocation returned exit 1 at
`2026-11-18T00:50:40Z` because `KORDEX_ORG_ID` was unset, before any management
API request. Its local report is
`/tmp/kordex-ubuntu-qualification-2026-11-17/preflight-attempt.json`; it is a
prerequisite failure record, not a retained qualification archive. No
Kubernetes contexts, lab Terraform state, or lab variables were configured.
A read-only lookup in the configured GCP project found no VMs labelled
`application=kordex` and `purpose=disposable-qualification`; this does not
establish the absence of other infrastructure. The lab target, enrollment
identities, reviewed policy/artifacts, and disposable infrastructure must be
provided or prepared before execution. All VM results remain **NOT RUN**.

### Local reboot evidence validation — 2026-11-17

Cloud infrastructure remains off at the user's request. Local code changes
address qualification evidence checks for UPG-02, UPG-03, UPG-04, and UPG-24;
none is complete. The runner and standalone evidence verifier now require a
verified reboot for an `Always` policy even if the apply receipt says otherwise,
reject reboot or outstanding reboot requirements under `Never`, reject reboot
receipts that contradict apply evidence, and verify the exact package pins in
the reboot receipt. The verifier also rejects malformed or duplicate receipt
phases rather than silently overwriting evidence. Valid no-reboot results remain
accepted when the policy permits them and no reboot is required.

Verification command:
`python3 -m unittest discover -s tests/integration -p 'test_*upgrade*.py' -q`.
Result: **70 tests passed**. New regression tests first reproduced acceptance
of invalid reboot evidence, then passed with the stricter checks. These tests
use synthetic evidence only; they do not establish a real package change,
reboot, host recovery, or disconnected installation. The failure matrix,
execution gates, signed action protocol, and execution adapters are unchanged.
All disposable VM results remain **NOT RUN**. Resume infrastructure drills only
when the lab is available again; GKE is not required to qualify the self-managed
Ubuntu host executor.

### Cancellation drill automation — 2026-11-17

Addresses tooling for UPG-04, UPG-05, UPG-10, and UPG-18; no requirement is
complete. The runner now triggers signed cancellation through the existing hub
API during `Draining` and `VerifyingWorkloads`, in addition to `Executing` and
`Rebooting`. The two new case IDs remain supplemental; the pinned matrix and
its digest are unchanged. Cancellation phase, redacted operation snapshot, and
request intent are saved before submission. Missed phases, successful completion
after cancellation, stale terminal checkpoints, and observed pre-apply races
cannot produce a passing cancellation result.

Verification: `python3 -m unittest discover -s tests/integration -p 'test_*upgrade*.py' -q`
passed **79 tests**, including simulated full-runner tests for all four triggers,
fenced recovery/reservation checks, missing-phase and execution races, lost
cancellation response, CLI guards, and rejection of supplemental evidence by the
matrix verifier. All tests ran locally with fake API/Kubernetes observations.
No resources were started or cloud APIs contacted. Execution adapters, provider
paths, signed authorization, default gates, and actual recovery logic were not
changed. Real cancellation and host-journal evidence remains **NOT RUN**.

### Host qualification gap fixes — 2026-11-17

Addresses UPG-02, UPG-04, UPG-05, UPG-09, UPG-10, UPG-18, and UPG-24;
none is marked complete. A controller regression reproduced an outer
`Cancelled` operation whose upgrade checkpoint remained `Draining`. Cancellation
now checkpoints `CancelledBeforeApply` through the existing `RecoveryRequired`
and verified workload recovery/uncordon transitions. Signed cancellation tests
cover an available executor and a restart with execution disabled, retain the
owned cordon/reservation while safety is blocked, and verify eventual release.
Execution references, reboot intent, interrupted mutation, or mutating receipts
prevent this pre-apply recovery classification.

The Ubuntu EE's actual read-only host preflight queries installed versions with
fixed `dpkg-query` arguments and retains `baselinePackages` in its immutable
receipt. An empty version means not installed. This optional raw-receipt field
does not change signed-plan or CRD checkpoint schemas; older EE receipts remain
readable by the operator. Rebuild the reviewed EE, update playbook/image digest
pins and the allowlist, and regenerate the signed lab policy before qualification.
Old Ubuntu receipts without a baseline cannot qualify. The runner's default
readiness preflight does not launch an EE Job or query the host: the installed
package baseline is collected before cordon by the EE preflight within an
explicitly authorized execution.

The runner saves the baseline receipt JSON, reference, digest and host binding.
It snapshots healthy Deployment/StatefulSet/DaemonSet identities, generations,
replica targets and readiness counts before execution, then independently reads
them after recovery. The operator Deployment is excluded because its deliberate
restart has separate readiness evidence. At least one running workload controller
is required; other controller/pod kinds still require manual review. Success and
recovered cancellation require cordon-owner removal and release of this operation's
reservation, observed within a bounded 180-second follow-up. Another operation's
reservation is left untouched. Read-only observation uses the saved workload baseline.

The verifier rejects missing recovery/release evidence, missing or digest-invalid
Ubuntu package baselines, a clean-upgrade record with no package-version change,
and cancellation claims without a matching phase snapshot, host request,
acknowledgement, hub cancellation timestamp and preceding durable phase event.
Supplemental cases remain separate; the pinned matrix and digest are unchanged.

Verification: the initial regression failed with
`outer phase=Cancelled but upgrade checkpoint=Draining`, then passed after the fix.
`go test ./operator/internal/controller ./operator/internal/execution -count=1`
and `go vet ./operator/internal/controller ./operator/internal/execution` passed.
`python3 -m unittest discover -s tests/integration -p 'test_*upgrade*.py' -q`
passed **91 tests**. The Ansible EE contract suite passed **49 tests** with
Ansible Core 2.17.3 on PATH, including local task rendering against a fake
`dpkg-query` for installed/absent packages and query failure. The Ubuntu playbook
passed `ansible-playbook --syntax-check -i 'localhost,' integrations/ansible-ee/upgrade-debian.yml`.
Syntax checking also found and corrected an existing misplaced `fail_msg` in
the reboot-marker assertion. These are local synthetic/controller checks only;
no disposable host upgrade or failure drill was performed. All VM results remain
**NOT RUN**, execution defaults remain off, and no production qualification is claimed.

## kured interlock — optional, unqualified

Kordex can coordinate host package/reboot maintenance with an existing kured
DaemonSet using kured's documented [manual lock](https://kured.dev/docs/operation/).
Kured normally watches a sentinel, takes its own lock, drains, reboots and
uncordons. Its [single-owner annotation protocol](https://github.com/kubereboot/kured/blob/main/pkg/daemonsetlock/daemonsetlock.go)
is separate from Kordex's maintenance Lease. Reading that lock without acquiring
it would leave a race between the two controllers.

The interlock acquires the kured lock before host preflight/cordon and retains
it through package apply, the separately authorized reboot, cancellation,
ambiguity, operator loss, and verified recovery. The actual reboot remains the
existing signed Ansible EE phase. Kordex does not deploy kured or create a reboot
sentinel for it. Outside a Kordex-held lock, kured follows its own sentinel and
window policy; it does not validate Kordex permits. Sites requiring every reboot
to pass through Kordex approval must disable independent sentinel automation on
Kordex-managed nodes. Delegating reboot execution to kured needs a separate
signed handoff and qualification; it is not implemented by this interlock.

Enable only in a disposable lab, with an existing reviewed kured image pinned
by digest, one direct kured container, no envFrom, `--concurrency=1`,
`--lock-ttl=0`, and the default `weave.works/kured-node-lock` annotation. The
configured DaemonSet name/namespace must match kured's own arguments or explicit
environment. Every argument must use literal `--name=value` form, including
unrelated flags and booleans; split values, bare flags, positional arguments,
and any `$(...)` interpolation are rejected. Locking environment names must be
canonical uppercase and unique; their values must not use interpolation or
Secrets/ConfigMaps. The DaemonSet must be fully rolled out
and Ready before acquisition. No kured version has yet been compatibility-qualified.

Example operator Helm values (host execution remains independently opt-in):

```yaml
kured:
  enabled: true
  namespace: kube-system
  daemonSet: kured
  rbacEnabled: false
```

Equivalent operator environment: `KORDEX_KURED_ENABLED=true`,
`KORDEX_KURED_NAMESPACE=kube-system`, `KORDEX_KURED_DAEMONSET=kured`.
Other packaging must provide the same environment and a namespaced Role/Binding
allowing only get/patch on that named DaemonSet. Kubernetes RBAC limits the
resource, not individual patched fields; deployment security review must account
for the ability to patch this privileged DaemonSet.

The versioned `operations.kordex.local/kured-lock` operation annotation pins the
DaemonSet UID, spec digest, and unique `manual:kordex:<maintenance-UID>` holder.
Intent is persisted before the external CAS; acquired ownership is persisted
before host actions. The holder can never be an actual Kubernetes node name and
has no automatic expiry. Conflicts, foreign/malformed/expired locks, missing
objects, changed configuration/UID, or lost ownership block progress. A lost
acquisition response can be resolved by reading the exact holder, but a lock
lost after committed acquisition is never automatically reacquired. Recovery
keeps the cordon and local reservation until custody and host/workload evidence
are verified. Terminal cleanup removes only the exact owned annotation with a
UID/resource-version/value CAS; foreign owners are untouched.
If the DaemonSet is already absent during terminal cleanup, Kordex still releases
its local reservation. Reservation update errors retain the operation finalizer
for retry; only a successful release, an absent Lease, or a different Lease owner
allows cleanup to continue to the existing hub-acknowledgement check.

Keep the kured configuration and DaemonSet identity stable while operations are
pending. Do not remove this lock to bypass a fenced operation. After disabling
new interlock acquisition, existing operation references still require cleanup:
retain `kured.rbacEnabled: true` with the original name/namespace until all such
operations finish, then remove the optional RBAC. Do not delete the DaemonSet
before that cleanup. Default operator values enable neither the interlock nor
host mutation, and grant no kured patch permission.

Traceability: UPG-03, UPG-04, UPG-05, UPG-06, UPG-09, UPG-10. Implementation
and local fake-client tests are not acceptance evidence for these requirements.
Any future Debian/RHEL qualification that uses the optional kured interlock
must additionally retain the kured DaemonSet UID/spec/image/configuration,
manual-lock snapshots, and operation reference, and exercise competing
acquisition, restart, cancellation, API loss, changed ownership, and release
only after verified recovery. All real kured/VM cases remain **NOT RUN**; no
production qualification is claimed.

Local verification — 2026-11-17: `go test -race ./operator/internal/reboot ./operator/internal/controller ./operator/cmd/kordex-operator -count=1`
and `go vet ./operator/internal/reboot ./operator/internal/controller ./operator/cmd/kordex-operator`
passed. Fake-client cases cover intent/ownership persistence, signed host
cancellation with/without an executor and interlock, restart with acquisition
disabled, expired authorization before acquisition, foreign/malformed/expired
locks, CAS conflicts/concurrent ownership, lost acquire/release responses,
configuration/UID drift, custody loss during recovery, and owner-only cleanup.
`HELM=/tmp/kordex-helm/linux-amd64/helm bash scripts/test-kured-helm.sh` and Helm
lint with default and enabled interlock values passed. The Helm checks are also
part of CI and assert default-off permissions, resource-name-scoped patching,
cleanup-only RBAC, and independent host execution opt-in. These are local
contract/simulation checks; no kured Pod, VM, or cloud resource was started.

Local regression verification — 2026-11-18 (UPG-04, UPG-05, UPG-10): new
regressions first reproduced argument/configuration masking and terminal cleanup
removing the finalizer while retaining its reservation. After the fixes,
`go test -race ./operator/internal/reboot ./operator/internal/controller ./operator/cmd/kordex-operator -count=1`
and `go vet ./operator/internal/reboot ./operator/internal/controller ./operator/cmd/kordex-operator`
passed. Tests reject argument expansion, split/unprefixed forms, and duplicate or
noncanonical locking environment names, while accepting literal flags and an
explicit namespace field reference. Missing-DaemonSet cleanup covers reservation
release, an already absent Lease, and update conflict/NotFound errors retaining
the finalizer until a successful retry.
`HELM=/tmp/kordex-helm/linux-amd64/helm bash scripts/test-kured-helm.sh` passed;
both enablement defaults remain off. This is local fake-client evidence only:
all real kured/Ubuntu VM qualification cases remain **NOT RUN**.

## Current product boundary

Kordex supports inventory, approval-driven campaigns, constrained stateless-worker drain/recovery, opt-in Debian/Ubuntu and RPM-family Ansible EE package/reboot catalogs (including Amazon Linux 2023 through DNF), and an opt-in GKE node-pool Kubernetes version upgrade. `UpgradeFleet` freezes a concrete host or provider action per target, allowing one campaign to contain Debian/RPM-family host and GKE node-pool targets while sharing stages, approvals, windows, and concurrency budgets. The local operator remains authoritative and fail-closed. Both upgrade paths are unqualified: use disposable VMs or a disposable GKE cluster only. The operator consumes read-only Rook/Ceph health and manager metrics for OSD `up/in`, flags, and PG recovery/degradation evidence, plus optional live mTLS etcd membership/status evidence for self-managed clusters. OSD-host maintenance, control-plane execution, provider-native EKS/AKS managed-node-group upgrades, and real Rook/Ceph/etcd/GKE/Amazon-Linux compatibility qualification remain incomplete.

Self-managed host-upgrade OS identity is bound into the signed policy digest as normalized OS ID, major, minor, and the selected point release where applicable. For M3, the supported qualification targets are Debian major `13` (Trixie, current stable point release verified and recorded when the lab is provisioned) and RHEL major `9` with minor `9.8` as the minimum; prefer the latest verified RHEL 9 minor. Ubuntu `24.04` is supplemental only, and Amazon Linux `2023` remains a separate non-M3 compatibility target. Rocky Linux, AlmaLinux, CentOS Stream, and other derivatives do not satisfy RHEL qualification. Operator inventory matching, the qualification runner, the EE catalog, and live playbook preflight reject Debian 12 and RHEL earlier than 9.8. This tightens admission only; it does not qualify any release. All host-upgrade qualification matrix rows remain **NOT RUN** until real disposable-host evidence is recorded.

Amazon Linux 2023 uses the common SSH/DNF path and has no AWS API dependency. EKS managed node-group lifecycle operations are still unimplemented, and AL2023 host-upgrade compatibility still needs disposable VM failure and recovery drills.

### Local qualification tooling verification — 2026-11-17

The self-managed qualification harness passed its Ansible EE contract tests,
guarded drill tests, fault-evidence recorder tests, and failure-matrix verifier
tests. The verifier's pinned SHA-256 matches the checked-in failure matrix.
The controller package also passed envtest against a real Kubernetes API
server and etcd using the generated CRDs. These checks establish contract and
API-server behavior only; they do not establish that a host package update or
reboot succeeds. No disposable Debian/Ubuntu or RHEL VM was connected, no VM
failure case was executed, no database DSN was configured for this run, and no
disconnected-site installation was performed. The operator host-upgrade gate
therefore remains disabled by default and production qualification remains
incomplete.

Local lab-entry verification — 2026-11-18 (UPG-04, UPG-14, UPG-18):
`python3 -m unittest discover -s tests/integration -p 'test_*upgrade*.py' -q`
passed **96 tests**, including aggregate missing-setting/context diagnostics,
malformed digest rejection, execution-only confirmation, and observation-mode
requirements. A CLI invocation with an empty lab environment returned the
expected exit 1 and recorded all eight missing settings plus the context error
before any API access. Offline Helm rendering verified that the documented lab
override sets the operator host-execution flag while default rendering keeps
host/provider execution disabled. No Helm upgrade, operation submission, or
infrastructure creation was performed; all disposable Debian/RHEL results remain
**NOT RUN**, and none of these requirements is marked complete.

The current slice adds validated policy data to the shared protocol and `MaintenancePolicy` CRD, canonical policy digest binding in permits and campaign snapshots, and a durable operation checkpoint. The operator now has an opt-in execution path for fixed Debian and RHEL-family Ansible EE catalogs: read-only host identity and exact-package-resolution preflight, safe drain, exact package pins, a separate controlled reboot phase, receipt validation, and Kubernetes/workload recovery before uncordon. Package resolution uses the target's existing APT cache or DNF metadata in Ansible check mode before cordoning; it neither installs packages nor refreshes metadata. RHEL-family runs with `IfNeeded` or `Never` also require `dnf needs-restarting -r`: Kordex rejects a host that already needed a reboot during preflight, then checks again after package installation to detect update-triggered reboot requirements without enabling repositories. A missing or indeterminate DNF reboot detector fails closed. Kernel package plans must bind an exact `expectedKernelVersion`; the EE and operator verify the running kernel before reboot recovery can uncordon. Debian uses the kernel package set and `/var/run/reboot-required` marker when present. Each execution Job is deterministic, suspended until a local safety/authorization check passes, uses immutable request input, zero retries, a fixed catalog entrypoint, projected SSH key/known-hosts material, and a tokenless ServiceAccount. Verified phase receipts are now copied into immutable ConfigMaps in the retained `kordex-operations-ledger` namespace without a `NodeMaintenance` owner reference, so acknowledgement and deletion of the operation object do not garbage-collect its recovery evidence. Existing operation-owned receipts are read and migrated on access. This is cluster-local append-only evidence under the operator's get/create-only RBAC; it is not external immutable retention and does not protect against a cluster administrator deleting the ledger. An ambiguous mutating job first consumes a persisted completion receipt or runs a separate read-only inspection of exact packages and host identity; it never automatically retries package installation or reboot. Each inspection attempt pins an immutable snapshot of known-hosts data and includes a digest of the SSH credential input in its identity; the credential itself stays in the configured Secret. After host-key or SSH-authentication failure, changing either input permits a new read-only attempt with a distinct durable identity. After SSH transport failure, an administrator can set a fresh UUID in `operations.kordex.local/recovery-retry` after restoring connectivity; this permits exactly one new read-only attempt under a new immutable job identity. All inspection retries are capped at 100 attempts; they do not authorize package installation or reboot. Mismatched or missing inspection evidence keeps the node cordoned and reservation held. The execution gate defaults off. This path is not qualified for production: it has not passed disposable Debian 13 or RHEL 9.8+ VM upgrade, reboot, interruption, and recovery drills.

Maintenance policies now carry an explicit `allowedActions` list shared by the agent catalog, central campaign/operation admission, and local operator authorization. Missing, empty, duplicate, unknown, or mismatched action/plan configuration fails closed; a plan alone does not authorize an upgrade. The generated CRD and API contract expose the allowlist. Existing policies and older agent reports require an ordered migration; no qualification status changes as a result of this policy enforcement work. This advances implementation for UPG-04, UPG-06, UPG-08, and UPG-11; their full acceptance criteria and all host-upgrade qualification remain incomplete.

Policy target selection increment — 2026-11-19 (UPG-06/UPG-14): campaign assessment, central operation admission, operator policy status validation, local safety preflight, and the final local authorization boundary now use one pure Kubernetes `LabelSelector` evaluator. It returns stable allow/deny codes with human explanation and corrective actions; callers preserve their API-specific reason mappings. Tests cover label match, expression match, empty-selector Kubernetes semantics, mismatch, and invalid selector, plus local no-cordon denial. A PostgreSQL-backed campaign test against a temporary loopback-only PostgreSQL 17 container verified that changed selector evidence pauses an approved campaign before an operation is issued. This aligns target-selector semantics only; it is not the complete deterministic policy engine for windows, concurrency, approvals, PDB, quorum, storage, or recovery. It provides local code evidence and does not change qualification status.

Versioned maintenance-action decision increment — 2026-11-19 (UPG-04/UPG-06/UPG-11/UPG-14): the shared protocol evaluator now evaluates a requested action against an explicit allowlist and policy generation, returning an allow/deny result, stable reason code, explanation, evaluated generation and action, allowlist, and corrective actions. The operator checks it at reconciliation and authorization boundaries; campaign assessment and central admission use the same evaluator, with admission preserving its API reason contract. Protocol tests cover allowed, omitted, empty/malformed, unknown-action, and invalid-generation cases. A PostgreSQL-backed campaign test against a temporary loopback-only PostgreSQL 17 database verified that an approved campaign pauses without dispatch when fresh policy evidence removes its requested action. `make test` and `make vet build contract` passed. This is action-allowlist evaluation only; maintenance windows, fleet/zone concurrency, approval semantics, PDB, quorum, storage, and recovery are not covered by a complete shared policy engine. No qualification status changed, and host-upgrade defaults remain off.

Protected-node policy increment — 2026-11-19 (partial UPG-06/UPG-14): `MaintenancePolicy` now accepts an optional administrative `protectedNodeSelector`. A match is a hard maintenance veto in campaign assessment, central operation admission, local preflight, and the operator's final authorization boundary; a configured selector with missing label evidence also denies. A non-nil empty selector protects all nodes, while an omitted selector preserves existing policy behavior. The agent relays this selector in its fresh policy catalog, and the operator reports malformed selectors as an invalid policy. Protocol, agent-catalog, operator no-cordon, campaign admission, and generated CRD contract tests cover the behavior. This is one additional policy control, not the complete deterministic policy engine or protected-node dashboard workflow. No executor qualification or matrix status changed; host-upgrade defaults remain off.

Per-zone admission increment — 2026-11-19 (partial UPG-20/§12/§13): organization and campaign concurrency budgets now include a topology-zone slot limit. The scheduler binds each durable reservation to the fresh inventory zone, verifies that an approved snapshot still has the same zone, and applies the limit transactionally alongside organization, fleet, site, cluster, and node limits. Missing or contradictory zone observations are treated as overlapping every zone, which conservatively serializes them instead of allowing unknown topology to bypass a cap. Migration 013 backfills active reservation zones where possible and retains unknown values as wildcards. Tests cover distinct zones, same-zone blocking, unknown-zone blocking, legacy policy defaults, and zone-label conflicts. This is local PostgreSQL evidence, not fleet-scale or multi-replica qualification; UPG-20 remains incomplete and no executor qualification row changes.

Campaign concurrency UI increment — 2026-11-19 (partial UPG-20/§12/§13): draft creation now validates and sends the campaign's seven concurrency ceilings with both preview and create requests; users can inspect the same values during preflight review, persisted campaign detail, and start confirmation. Dashboard contract tests cover integer/range validation and fixed cluster/node limits; typecheck, lint, and production build pass. Server-side admission remains authoritative. This does not complete the shared policy engine, change any qualification row, or enable host-upgrade defaults.

Every executable host-upgrade plan requires `UpgradePolicy.actionMarkerVersion: 1`; markerless legacy plans are rejected. The signed plan and EE image bind this version to the root-owned host journal at `/var/lib/kordex/operations/<operation-id>.json`. The journal records `apply-intent` before package mutation, `packages-verified` only after package, machine-ID, boot-ID, and kernel checks, `reboot-intent` before reboot, and `reboot-verified` only after the host returns and postconditions pass. The EE catalog embeds its marker version, so the operator rejects a policy/image mismatch. Receipts include the marker's file SHA-256 and operation, plan, node, machine, boot, phase, and sequence identities. Replays of package apply are rejected when a journal already exists. Ambiguous outcomes use read-only inspection; an incomplete journal never authorizes a retry or a successful recovery by itself. This protocol has not yet been qualified on disposable VMs.

Provider-native GKE plans require a canonical project/location/cluster/node-pool path and matching Kubernetes provider ID, cluster name, topology, and node-pool label in fresh inventory. Campaign planning deduplicates a pool to one target. An opt-in GKE v1 REST adapter now uses attached Google Workload Identity, etag-guarded node-pool updates, durable pool-scoped checkpoints, operation observation, and replacement-node/workload verification. The plan pins SURGE settings (`maxSurge=1`, `maxUnavailable=0`) and the operator blocks unless the existing pool settings match; these limits apply per zone for regional pools. It is not yet production-qualified; cloud-operation correlation after a lost update response uses exact target and start-time correlation because the GKE update request does not expose a Kordex operation ID or client idempotency key. Keep it restricted to a disposable GKE cluster and a dedicated workload identity until the failure drills are completed. EKS/AKS remain unavailable. The self-managed executor supports fixed Debian/Ubuntu and RHEL-family catalogs; each still requires separate OS-family qualification. Host mutation must remain disabled except in a disposable qualification lab until the VM evidence below is recorded. Read-only inspection can verify exact package and host state after ambiguous execution, but it does not roll back partial package changes or replay mutation. Cases without matching inspection evidence still require operator intervention.

## Delivery sequence

### Upgrade 0 — immutable action contract (implemented; qualification ongoing)

Define policy pins, supported OS/EE catalog combinations, immutable EE image/playbook/collection digests, bounded timeouts/retries, fixed hook identifiers, canonical digest, durable checkpoint phases, host identity, and receipt formats. Bind the digest into signed permits, immutable campaign target snapshots, and local CRD policy. Maintain an explicit unsupported-action response until a complete executor vertical slice is qualified.

Acceptance: policy inputs reject shell fragments, floating package versions, duplicate packages, unsupported manager/OS pairs, unrecognized hooks, and unbounded timeouts; same logical policy produces the same digest; illegal checkpoint transitions are rejected; no executor can run from a validation permit.

### Upgrade 1 — self-managed Linux executor vertical slice (code path implemented; qualification incomplete)

The M3 matrix qualifies Debian 13 and RHEL 9.8+ catalogs on real disposable VMs; Ubuntu 24.04 is supplemental only. Run every canonical case separately on each required OS profile using the checklist above. The local Job adapter must recover ambiguous launches by operation and phase identity. Bind execution to the plan digest, node UID, machine-id, EE image digest, playbook digest, collections digest, and catalog ID. Enforce an operator-configured exact image-digest allowlist so policy authors cannot substitute another image that implements the same entrypoint. Keep SSH credentials in a fixed local Secret and never in campaign data or the dashboard. Do not accept arbitrary playbook text, role names, inventory, tags, extra-vars, or shell commands from users. Persist local/Kordex execution checkpoints and operation-owned markers. Policy schema v2 binds each offline package file digest; the executor verifies and installs only pre-staged artifacts without repository access. Offline archive generation and target staging tools are implemented and included in the generic release bundle. Operators must still transfer the policy and matching archive to the target site and stage it on the worker; qualify that workflow, package dependency closure, and recovery on disposable VMs before claiming a complete offline upgrade workflow. Require disposable VM failure drills before enabling package mutation in a deployment.

Acceptance: the executor proves the requested EE/playbook/collections digests and catalog ID match the signed policy; action is idempotent across process/runner/VM restart; duplicate, stale, wrong-host, wrong-policy, and altered-digest permits reject; package postcondition is verified; ambiguity remains reserved and blocked; no automatic retry repeats a partially applied operation without an explicit recovery policy. An offline package run must prove each installed artifact against its signed plan digest without contacting package repositories or public services, and the approved artifacts must have a repeatable signed transfer and staging workflow. Remaining evidence: run all eleven cases on Debian 13 and all eleven on RHEL 9.8+ disposable VMs and record them before enabling beyond the reviewed lab.

### Upgrade 2 — reboot and host recovery

Reboot is an explicit, separate action after package postconditions. Persist pre-reboot boot ID, machine-id, node UID, package receipt, marker sequence, and expected kernel before issuing reboot. On reconnect, require machine-id and node identity continuity; require boot-ID change only if reboot was requested; verify kernel/package versions and kubelet/Node readiness. A command success or node return alone never means success.

Acceptance: exercise reboot-not-issued, reboot-never-returns, network loss before/after reboot, machine replacement, wrong kernel, partial package state, operator/agent restart, and cancellation during each phase on disposable VMs. Every case ends succeeded, safely recovered, or explicitly intervention-required; reservation stays held otherwise.

### Upgrade 3 — provider-native node lifecycle paths

Add optional GKE, EKS, and AKS adapters as separate control-plane integrations. First support read-only discovery and preflight, then operation-owned provider requests. GKE COS uses provider node-image/node-pool lifecycle, not package commands inside COS. Cloud credentials use workload identity and narrowly scoped provider roles. Kubernetes-side drain, local safety veto, approval, campaign gates, and audit remain common.

Acceptance: each supported provider/version has a documented capability matrix and failure-injection record; provider operations are idempotent and correlated to Kordex operation IDs; out-of-band changes and provider timeouts become ambiguous/recovery states, never blind retries.

### Upgrade 4 — live storage/quorum safety

The read-only Rook/Ceph adapter is wired into local preflight, but its metric contract is not qualified against supported releases. A live etcd membership source is available when configured, but this is not permission to operate on control-plane nodes: static/mirror pod draining and topology-specific recovery are still unsupported. Next add storage enter/exit lifecycle with ownership tokens and verified recovery. Detect control-plane/provider-managed nodes explicitly; unknown topology blocks. Provider-managed control planes require provider-specific quorum semantics rather than inferred etcd membership.

Local preflight also recognizes OpenEBS LocalPV LVM/ZFS CSI provisioners and
legacy Hostpath PVs. It evaluates the PV's standard node affinity, blocks when
the PV is pinned to the target or its placement cannot be established, and
allows a target when the PV is pinned to another node. This is generic
placement evidence only; OpenEBS health/recovery, Mayastor and other replicated
engine health, and storage enter/exit mutation workflows remain unimplemented
and unqualified.

A read-only Longhorn v1beta2 adapter now checks node readiness timestamps,
volume health, expected replica count and placement, and rebuild, restore, and
migration signals. Missing, stale, contradictory, degraded, or active recovery
evidence blocks. It also blocks targets hosting Longhorn service pods, replicas,
or attached volumes because Kordex has no ownership-aware rebuild coordination
workflow. After Longhorn evidence passes, known remote Longhorn infrastructure
pods are omitted from the generic unknown-storage scan; unknown Longhorn pods
remain blocking. Helm and Kustomize grant only `get`/`list` on Longhorn nodes,
replicas, and volumes. Focused unit tests cover these decisions and Rook-path
composition. This is not Longhorn qualification; no real storage integration
or qualification row changed.

Acceptance: stale, absent, contradictory, degraded, and ownership-changed evidence blocks; noout/maintenance flags are removed only when Kordex owns them; recovery after operator loss is observable and safe.

### Upgrade 5 — campaign and dashboard upgrade workflows (partial foundation)

Bind campaign snapshot and each approval to exact action digest, target identity, policy generation, stage, and provider/host plan. Reuse canary/small/expanded/remaining gates; do not auto-advance on threshold breach. Fresh local policy catalog and executor-capability reporting, policy selection, organization switching with live membership validation, and upgrade checkpoint transport into campaign history are implemented. Upgrade campaign review exposes the pinned package versions, EE image, catalog, playbook and collection digests, reboot policy, retry count, timeouts, and aggregate plan digest. Simulation with per-node block explanations, upgrade-specific approvals, cancellation semantics during reboot, drift inventory, and full evidence freshness remain incomplete.

Acceptance: creator/approver separation is enforced in API and database paths; stale approvals and changed policy/action invalidate execution; dry-run has no side effects and explains every exclusion; cancellation during execution/reboot follows explicit recovery.

### Upgrade 6 — enterprise qualification

Complete immutable external audit retention, restore/HA drills, signed artifacts/SBOM/provenance, air-gapped delivery, global rate limits/circuit breakers, fleet-scale concurrency validation, topology-aware canaries, alerts/SLOs, and post-upgrade verification packs. Publish only measured compatibility and scale evidence.

Acceptance: independent security review, reproducible release, VM and cluster drill records, backup/restore evidence, and a documented support matrix exist for every claim.

## Requirement traceability

| ID | Requirement | Delivery |
|---|---|---|
| UPG-01 | Real node lifecycle executor, no general shell | Upgrade 1/3 |
| UPG-02 | Package/OS/kernel update and pinned target | Upgrade 0/1/3 |
| UPG-03 | Controlled reboot with boot/action marker verification | Upgrade 2 |
| UPG-04 | Explicit success/failure/ambiguous and fail-closed unknown | Upgrade 1/2 |
| UPG-05 | Durable checkpoints and idempotent restart recovery | Upgrade 1/2 |
| UPG-06 | Policy allowlists, hooks, timeout/retry/reboot controls | Upgrade 0/1 |
| UPG-07 | Live storage and quorum integrations | Upgrade 4 |
| UPG-08 | Campaign action binding and staged rollout gates | Upgrade 5 |
| UPG-09 | Immutable action ledger and host identity | Upgrade 1/2 |
| UPG-10 | Correct long-running reservations and recovery paths | Upgrade 1/2/5 |
| UPG-11 | Policy discovery/catalog | Upgrade 5 |
| UPG-12 | Separation of duties and exact approvals | Upgrade 5 |
| UPG-13 | Dashboard-led upgrade creation and controls | Upgrade 5 |
| UPG-14 | Fresh inventory, phase evidence, blocked explanations | Upgrade 5 |
| UPG-15 | Dry-run target simulation and blast-radius view | Upgrade 5 |
| UPG-16 | Multi-org and multi-fleet experience | Upgrade 5 |
| UPG-17 | Upgrade metrics, alerts, phase latency, reservations | Upgrade 6 |
| UPG-18 | Useful audit evidence and outcome | Upgrade 5/6 |
| UPG-19 | Backup, restore, HA, signed release, SBOM, air-gap | Upgrade 6 |
| UPG-20 | Fleet rate/concurrency controls and circuit breakers | Upgrade 5/6 |
| UPG-21 | Failure-domain-aware canaries | Upgrade 5 |
| UPG-22 | Optional GKE/EKS/AKS-native lifecycle adapters | Upgrade 3 |
| UPG-23 | Workload-aware PDB and critical-service reasoning | Upgrade 4/5 |
| UPG-24 | Post-upgrade verification packs | Upgrade 2/5 |
| UPG-25 | Offline package artifact digest binding, transfer, and staging | Upgrade 1 |

K3s version-transition preflight increment — 2026-12-04 (partial UPG-02/UPG-06/UPG-14):
`api/lifecycle.ValidateK3sUpgradeTransition` validates exact K3s release syntax,
forward-only same/next-minor transitions, observed control-plane skew, server
membership, and the requirement that every server reach the target before
agents advance. `BuildK3sSUCPlan` constructs a single-node Plan bound to the
operation, cluster UID, node UID/role, inspected SUC identity, and explicit
non-Rancher-managed status. It uses an operation-unique selector, exact target
version, and immutable target-version upgrade image; it leaves cordon/drain to
Kordex and emits no release channel.
`go test -race ./api/... -count=1` and `go vet ./api/...` pass. These are
contract and serialization tests only: no signed K3s campaign action, live
SUC identity/privileged-job verification, Plan submission, execution,
checkpoint/recovery path, or real cluster upgrade is implemented by this
increment; K3s mutation remains unsupported.

K3s signed-intent and executor-gate increment — 2026-12-04 (partial UPG-02/UPG-06/UPG-14):
the candidate protocol now carries the version transition inside the signed
maintenance request, publishes the K3s executor capability, and rejects
central operation admission unless a fresh local capability advertises it.
For a future enabled executor, hub admission also binds the signed role,
source version, and control-plane version set to the fresh, complete node
inventory rather than trusting those values from the request.
The current operator deliberately advertises this capability as false and
records `K3sExecutorUnavailable`; it cannot report mutation phases or success.
The API server admits a valid digest-pinned policy while the policy reconciler
keeps it not-ready. Unit, race, PostgreSQL operation-admission, OpenAPI, CRD
generation, and Kubernetes API-server checks cover the fail-closed boundary.
This candidate still does not inspect a live SUC Deployment or generated Job,
create or observe a Plan, reserve and drain a target node, persist a K3s
checkpoint, reconcile after restart, verify the running version, or recover an
ambiguous/failed upgrade. No K3s mutation or cloud operation was run; the K3s
executor remains unsupported and the capability remains off.

K3s mirrored-artifact binding increment — 2026-12-04 (partial UPG-01/UPG-02/UPG-06):
policy schema v2 binds the exact official upstream K3s upgrade image and its
immutable digest to a runtime image reference, requiring the mirror digest and
exact version tag to match. The policy digest covers both references, and the
single-node SUC Plan records source and runtime image identity. Existing schema
v1 remains upstream-only for serialization compatibility. Generated CRDs accept
both schema versions and constrain runtime references to digest-pinned
`k3s-upgrade` images. API lifecycle/protocol tests and `go vet` pass. This is
contract and manifest evidence only: registry content was not fetched or
cryptographically revalidated at execution time, no offline cluster was used,
and the SUC executor, privileged-workload admission, recovery, and real K3s
qualification remain incomplete; K3s mutation stays disabled.

K3s native-result verification increment — 2026-12-04 (partial UPG-01/UPG-04/UPG-05/UPG-24):
the lifecycle verifier now requires the persisted SUC Plan UID and Job UID,
operation and controller identity annotations, exact Plan spec, exact target
Node UID, successful Job state, SUC `Complete=True`, SUC latest target version
and plan hash, and a Ready target Node whose reported K3s version and
`plan.upgrade.cattle.io/<plan>` label match that hash. Plan creation, Job
success, or SUC completion alone cannot be treated as operation success. The
verifier has negative tests for changed identities/spec, failed Jobs, unknown
completion, stale node version/hash, and unhealthy nodes. `go test ./api/lifecycle
./api/protocol -run 'K3s' -count=1` passes. This is not wired to a native
executor or admission boundary: no live SUC version/controller identity or
generated privileged Job was available for compatibility validation, and no
K3s Plan was submitted. K3s mutation remains disabled.

K3s durable checkpoint and privileged-workload guard increment — 2026-12-04
(partial UPG-02/UPG-06/UPG-14/UPG-24): the signed operation report now carries
a monotonic K3s SUC checkpoint with immutable Plan, Job, node, artifact, target
version, and controller identities. The control plane binds it to the signed
action, node UID, and Plan digest, rejects checkpoint removal/regression, and
records checkpoint changes in the audit stream. Generated CRDs include the
checkpoint shape. A strict SUC workload validator checks operation-bound Plan
annotations, exact node UID and live operation-reservation label, hostname
affinity, a single privileged upgrade container, the approved host-root and
identity metadata mounts, no init or
extra containers, a tokenless execution ServiceAccount, explicit zero Job
retries, a bounded deadline, and a paused-to-running boundary tied to the
durable Job UID. The validator has adversarial unit cases; it is not yet wired
to an API-server admission webhook. Source inspection of SUC v0.20.2
(`96eced818739186f46a0ce1e343fe0aed6d499c7`) confirmed the upstream generated
Job defaults to two retries, so a live controller must explicitly be configured
to zero retries and be verified before Kordex can advertise or execute K3s.
The pinned v0.20.2 source also defaults the upgrade container pull policy to
`IfNotPresent`; the workload guard now matches that verified default while
requiring the exact digest-pinned Plan image. The SUC builder omits the
downward-API field-reference API version, which Kubernetes defines as v1; the
guard accepts that source form and its explicit v1 default while rejecting
other versions. A local generator probe using the pinned SUC v0.20.2 source and
zero retries produced a Job accepted by the guard. This establishes source
compatibility only; the generated Job is retained as a regression fixture at
`api/lifecycle/testdata/suc-v0.20.2-k3s-upgrade-job.json`, not live API-server
admission or cluster execution. A live override must be checked against the
admitted execution profile rather than silently accepted.
`go test ./api/... ./control-plane/... ./agent/... ./operator/... ./integrations/... -count=1`,
`go vet ./api/... ./control-plane/... ./agent/... ./operator/... ./integrations/...`,
`make envtest`, and `make test` pass; the broad suite reports environment-based
skips for PostgreSQL and the local dashboard build. There is still no installed
admission boundary, SUC Plan executor, durable local checkpoint writer, restart
reconciliation, or real K3s operation. K3s remains disabled, and no cloud
resource was started or mutated.

Per-target native executor policy increment — 2026-12-04 (partial UPG-06/UPG-08/UPG-14): a PostgreSQL-backed regression test exposed that policy validation rejected a single policy containing multiple independently pinned lifecycle plans, even though `UpgradeFleet` resolves one action and digest for each target using live OS/provider identity. This paused a mixed Ubuntu, GKE, and air-gapped Amazon Linux campaign at the second approval stage with `PolicyCatalogInvalidAtAdmission`. Protocol catalog and local policy validation now validate each configured plan independently; the signed per-operation action and exact plan digest still select one executor, and K3s remains independently gated off. Protocol and operator tests pass with `-race`; the reproduced PostgreSQL-backed campaign test passes three consecutive runs. This restores mixed-executor campaign admission only and does not qualify any executor lifecycle or change release qualification status.

## Compatibility and release rules

Signed action payloads, campaign snapshots, CRD fields, and local journals require explicit schema versions. Adding a new action must not make existing `ValidateOnly` or `DrainAndVerify` permits mean something different. Control plane and operator must reject an unknown action until both advertise support. A migration or conversion strategy is required before changing a released persisted format.

The GKE cluster currently used for the pilot is not a host package-upgrade target: its nodes run Container-Optimized OS. Use it for provider-native lifecycle preflight and Kubernetes drain/recovery qualification. Use disposable Debian 13 VMs for Trixie APT evidence and RHEL 9.8-or-later VMs for RHEL DNF evidence; Ubuntu 24.04 is supplemental only. The opt-in Ansible path requires routed SSH from the operator namespace to the node, a dedicated SSH user with narrowly scoped passwordless sudo for the fixed playbook, a private key in a Kubernetes Secret, and pinned host keys in a ConfigMap. Never point it at the current GKE COS nodes.

### Self-managed Debian and RHEL qualification runner

In a source checkout, the guarded first-pass runner is
`tests/integration/self_managed_upgrade_smoke.py`. In a verified offline release
bundle, use `qualification/self_managed_upgrade_smoke.py`. It targets one disposable self-managed Debian/Ubuntu or RHEL-family
Kubernetes worker and checks that the live node OS matches the selected policy catalog. It compares the
registered cluster and node identities with the live API server, checks fresh
operator capability and policy catalog data, and in execution mode submits
one normal signed `UpgradePackages` operation through Kordex. It writes
redacted JSON evidence and checks the immutable operator checkpoint, exact
package receipt, reboot evidence when required, expected kernel, node UID,
readiness, and schedulability.

#### Disposable Debian 13 and RHEL 9 lab setup (human-run commands only)

For a workstation-local management API reached from a disposable VM, follow
the private route, mTLS, loopback API and relay procedures in
[`private-management-connectivity-architecture.md`](private-management-connectivity-architecture.md)
and [`private-agent-relay-operations.md`](private-agent-relay-operations.md).
A public Cloudflare tunnel does not satisfy this private-route requirement.
Source and fixture tests are not live connectivity or qualification evidence.

Use a separately baselined, enrolled disposable cluster whose server and two
workers all use the same selected profile: Debian 13 Trixie or RHEL 9.8+.
Ubuntu 24.04 is supplemental only. Use the repository's self-managed Kustomize overlay as the single
recommended packaging path for this lab; do not mix it with the operator Helm
chart. Complete the entry checklist,
including snapshot/console access, recovered workloads on another worker,
reviewed `Always` reboot policy, and pre-staged offline artifacts. These commands
do not provision a lab. Replace every example below with the reviewed lab values;
the plan digest must come from that exact policy, not an arbitrary 64-digit value.
Keep the API token out of shell history by reading it interactively in Bash:

```bash
export KORDEX_API=https://kordex.example.internal
read -r -s -p 'Short-lived lab operator token: ' KORDEX_ADMIN_TOKEN
export KORDEX_ADMIN_TOKEN
export KORDEX_ORG_ID='ORGANIZATION_UUID'
export KORDEX_CLUSTER_ID='REGISTERED_CLUSTER_UUID'
export KORDEX_NODE_NAME='APPROVED_DEBIAN_OR_RHEL_WORKER'
export KORDEX_HOST_POLICY='APPROVED_SELECTED_PLATFORM_POLICY'
export KORDEX_HOST_PLAN_DIGEST='64_CHARACTER_POLICY_DIGEST'
export KORDEX_EXPECTED_CONTEXT='disposable-self-managed-context'
export KORDEX_NAMESPACE='kordex-system'
export KUBECONFIG='/secure/lab/kubeconfig'
kubectl config use-context "$KORDEX_EXPECTED_CONTEXT"
kubectl --context "$KORDEX_EXPECTED_CONTEXT" get node "$KORDEX_NODE_NAME" -o wide
```

The runner lists all unset/blank required settings and unusable/mismatched kube
context errors together before contacting the management or Kubernetes API. It
also rejects a malformed plan digest locally. The default mode is read-only,
but its full readiness check requires the operator to advertise `hostUpgrades`:
it will fail while the lab operator's execution gate is closed.

For the **disposable lab only**, supply the reviewed SSH user, existing
credential Secret (`id_ed25519` key), pinned-host-key ConfigMap (`known_hosts`
key), and exact policy EE image digest. The SSH user must have the fixed
playbook's required sudo access. Configure private registry pull secrets in
`upgradeImagePullSecrets` if needed. There must be no pending host operations
when enabling the gate.

The default Kustomize overlay keeps both host and GKE upgrade gates false and
does not grant host-execution RBAC. Keep it that way in Git. Once the lab
operator and agent are installed and the SSH Secret and known-hosts ConfigMap
are ready, create a temporary lab overlay under the Kustomize overlays
directory. This reuses the reviewed self-managed resources, adds only the
optional host-execution RBAC component, and applies the gate settings as a
temporary ConfigMap patch. The example uses the component's fixed Secret name
`kordex-upgrade-ssh`; use that exact name because the component limits Secret
read permission to it. Keep this temporary directory until both gates have
been closed and verified.

```bash
mkdir -p ./qualification
LAB_OVERLAY="$(mktemp -d deployments/kustomize/overlays/.host-upgrade-lab.XXXXXX)"
export KORDEX_LAB_SSH_USER='kordex'
export KORDEX_LAB_SSH_SECRET='kordex-upgrade-ssh'
export KORDEX_LAB_KNOWN_HOSTS='kordex-upgrade-known-hosts'
export KORDEX_LAB_EE_IMAGE='registry.example.internal/kordex/ee@sha256:REVIEWED_64_HEX_IMAGE_DIGEST'
export KORDEX_LAB_IMAGE_PULL_SECRETS='kordex-registry'
[[ "$KORDEX_LAB_EE_IMAGE" =~ @sha256:[a-f0-9]{64}$ ]] || { echo 'EE image must use its reviewed SHA-256 digest' >&2; exit 2; }
cat > "$LAB_OVERLAY/kustomization.yaml" <<'EOF'
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../self-managed
components:
  - ../../components/operator-host-execution
patches:
  - path: operator-host-execution.patch.yaml
    target:
      group: ""
      version: v1
      kind: ConfigMap
      name: kordex-operator-settings
  - path: agent-maintenance.patch.yaml
    target:
      group: ""
      version: v1
      kind: ConfigMap
      name: kordex-agent-settings
EOF
cat > "$LAB_OVERLAY/operator-host-execution.patch.yaml" <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: kordex-operator-settings
  namespace: kordex-system
data:
  upgradeEnabled: "true"
  gkeUpgradeEnabled: "false"
  upgradeSSHUser: "$KORDEX_LAB_SSH_USER"
  upgradeSSHSecret: "$KORDEX_LAB_SSH_SECRET"
  upgradeKnownHosts: "$KORDEX_LAB_KNOWN_HOSTS"
  upgradeExecutionEnvironmentAllowlist: "$KORDEX_LAB_EE_IMAGE"
  upgradeImagePullSecrets: "$KORDEX_LAB_IMAGE_PULL_SECRETS"
EOF
cat > "$LAB_OVERLAY/agent-maintenance.patch.yaml" <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: kordex-agent-settings
  namespace: kordex-system
data:
  maintenanceEnabled: "true"
EOF
```

Replace every example with reviewed lab values. Keep the operator settings
patch free of credential values; only Kubernetes Secret and ConfigMap names
belong here. Render and inspect the complete output, confirm the target context,
the single intended host-execution Role/RoleBinding, and the gate value before
applying. Because the temporary overlay deliberately references sibling
repository resources, render it with the load restriction used by CI, then
apply the reviewed output with an explicit context:

```bash
test "$(kubectl config current-context)" = "$KORDEX_EXPECTED_CONTEXT"
kubectl kustomize --load-restrictor=LoadRestrictionsNone "$LAB_OVERLAY" > ./qualification/host-upgrade-lab-rendered.yaml
grep -F 'upgradeEnabled: "true"' ./qualification/host-upgrade-lab-rendered.yaml
grep -F 'gkeUpgradeEnabled: "false"' ./qualification/host-upgrade-lab-rendered.yaml
kubectl --context "$KORDEX_EXPECTED_CONTEXT" apply -f ./qualification/host-upgrade-lab-rendered.yaml
kubectl --context "$KORDEX_EXPECTED_CONTEXT" rollout restart -n "$KORDEX_NAMESPACE" deployment/kordex-agent deployment/kordex-operator
kubectl --context "$KORDEX_EXPECTED_CONTEXT" rollout status -n "$KORDEX_NAMESPACE" deployment/kordex-agent --timeout=180s
kubectl --context "$KORDEX_EXPECTED_CONTEXT" rollout status -n "$KORDEX_NAMESPACE" deployment/kordex-operator --timeout=180s
```

This sets **the operator process environment** `KORDEX_ENABLE_HOST_UPGRADES=true`
and the corresponding executor inputs/RBAC on this disposable Kustomize lab
only. Exporting that flag in the runner's shell alone has no effect on the
operator. The temporary overlay is not a repository default. Never commit a
gate-on lab patch, and never use this overlay on GKE or a shared cluster.

At operator startup, an enabled host executor checks its own effective
Kubernetes permissions with self-scoped `SelfSubjectAccessReview` requests for
the configured SSH Secret, known-hosts ConfigMap, execution Jobs/Pods/Network
Policies, and durable receipt ledger. A denied, indeterminate, or unavailable
review disables the local executor and reports it unavailable to the hub. This
is an early capability check; each Kubernetes API request remains subject to
normal authorization when it is made.

Run the read-only readiness preflight; it checks context, registered cluster UID,
live node UID/OS, fresh host capability, exact named policy and plan digest, and
workload baseline. Wait for fresh operator capability/catalog observations after
the rollout if needed, then retry with a new evidence filename:

```bash
python3 tests/integration/self_managed_upgrade_smoke.py \
  --evidence ./qualification/preflight.json
```

For an offline bundle, replace the script path with
`./qualification/self_managed_upgrade_smoke.py`. Create the evidence directory on a
separate writable lab volume; do not modify the signed release bundle. The
qualification host needs Python 3 and network access only to the configured
Kordex management endpoint and the disposable cluster's Kubernetes API. It
does not need Google, AWS, Azure, or public registry access.

Only after the disposable project designation, cluster, VM snapshot, recovery
access, package repository snapshot, and policy have been reviewed, execute one
operation. For the GCP self-managed lab, use
`scripts/self_managed_lab.py execute --project-id ...`; the wrapper rechecks
the private project allowlist and live project ID, lifecycle, and disposable
label, then requires the interactive phrase
`EXECUTE IN DISPOSABLE PROJECT <PROJECT_ID>` for every case. This is separate
from the project's `project_id_confirmation` and the exact target confirmation.
Do not invoke the underlying smoke runner directly for that GCP lab. The
wrapper cannot replace the required human review that the project contains no
shared or non-disposable infrastructure. The runner refuses execution unless
the explicit target confirmation exactly matches the registered cluster UUID,
node name, and current node UID printed in the preflight evidence:

```sh
export KORDEX_SELF_MANAGED_DISPOSABLE_CONFIRM='CLUSTER_UUID/NODE_NAME/NODE_UID'
python3 scripts/self_managed_lab.py execute \
  --project-id kordex-fleet-platform-515416 \
  --target-confirmation "$KORDEX_SELF_MANAGED_DISPOSABLE_CONFIRM" \
  --qualification-case clean-upgrade --timeout-seconds 14400 \
  --evidence ./qualification/clean-upgrade-debian.json \
  --k3s-binary /verified/k3s \
  --k3s-artifact-lock /verified/k3s.artifact-lock \
  --k3s-artifact-signature /verified/k3s.artifact-lock.sig \
  --k3s-artifact-trust /trusted/customer-artifact.trust \
  --k3s-system-images-bundle /verified/k3s-airgap-images-amd64.tar \
  --k3s-system-images-lock /verified/k3s-system-images.lock \
  --k3s-system-images-signature /verified/k3s-system-images.lock.sig \
  --k3s-system-images-trust /trusted/customer-artifact.trust \
  --m3-artifact-inputs /secure/m3/customer-artifact-inputs.json \
  --m3-artifact-report /secure/m3/artifact-preflight.json
```

Replace every public artifact path with the file independently verified for
the selected platform; keep secrets out of the arguments and input map. Copy
the exact `targetConfirmation` from the successful preflight report into
`KORDEX_SELF_MANAGED_DISPOSABLE_CONFIRM`. Execution also requires this setting
at startup and rechecks the value against the live target before submission.
After all operations have completed recovery and released their reservations,
close the lab gate by changing only `upgradeEnabled` to `"false"` in the
temporary operator ConfigMap patch and `maintenanceEnabled` to `"false"` in the
temporary agent ConfigMap patch, then render, review, and re-apply the same
overlay with the expected context. Confirm the agent maintenance gate and
operator host-upgrade capability are disabled and the rendered settings still
have `gkeUpgradeEnabled: "false"`.
Do not delete the temporary overlay until that is verified. Remove the rendered
file only after review and off-host evidence retention is complete; it is a
deployment manifest and must not contain credentials. After confirming both
gates are off, remove only the optional host-execution Role and RoleBinding;
the rendered `kubectl apply` does not prune resources removed from a later
Kustomize output.

```bash
sed -i 's/upgradeEnabled: "true"/upgradeEnabled: "false"/' \
  "$LAB_OVERLAY/operator-host-execution.patch.yaml"
sed -i 's/maintenanceEnabled: "true"/maintenanceEnabled: "false"/' \
  "$LAB_OVERLAY/agent-maintenance.patch.yaml"
kubectl kustomize --load-restrictor=LoadRestrictionsNone "$LAB_OVERLAY" > ./qualification/host-upgrade-lab-rendered.yaml
grep -F 'upgradeEnabled: "false"' ./qualification/host-upgrade-lab-rendered.yaml
grep -F 'maintenanceEnabled: "false"' ./qualification/host-upgrade-lab-rendered.yaml
test "$(kubectl config current-context)" = "$KORDEX_EXPECTED_CONTEXT"
kubectl --context "$KORDEX_EXPECTED_CONTEXT" apply -f ./qualification/host-upgrade-lab-rendered.yaml
kubectl --context "$KORDEX_EXPECTED_CONTEXT" rollout restart -n "$KORDEX_NAMESPACE" deployment/kordex-agent deployment/kordex-operator
kubectl --context "$KORDEX_EXPECTED_CONTEXT" rollout status -n "$KORDEX_NAMESPACE" deployment/kordex-agent --timeout=180s
kubectl --context "$KORDEX_EXPECTED_CONTEXT" rollout status -n "$KORDEX_NAMESPACE" deployment/kordex-operator --timeout=180s
kubectl --context "$KORDEX_EXPECTED_CONTEXT" -n "$KORDEX_NAMESPACE" delete role/kordex-operator-host-execution rolebinding/kordex-operator-host-execution
```

Use `./qualification/self_managed_upgrade_smoke.py` in these commands when running
from the offline bundle. Set `KORDEX_HOST_POLICY` and `KORDEX_HOST_PLAN_DIGEST`
to the local policy for the matching OS family; the runner rejects a mismatch.

The same runner supports one signed cancellation injection after package
execution starts or when rebooting begins. Use a fresh disposable VM and
campaign permit for each run:

```sh
python3 scripts/self_managed_lab.py execute \
  --project-id kordex-fleet-platform-515416 \
  --target-confirmation "$KORDEX_SELF_MANAGED_DISPOSABLE_CONFIRM" \
  --qualification-case cancel-during-reboot --cancel-on-phase Rebooting \
  --timeout-seconds 14400 \
  --evidence ./qualification/cancel-during-reboot-debian.json \
  --k3s-binary /verified/k3s \
  --k3s-artifact-lock /verified/k3s.artifact-lock \
  --k3s-artifact-signature /verified/k3s.artifact-lock.sig \
  --k3s-artifact-trust /trusted/customer-artifact.trust \
  --k3s-system-images-bundle /verified/k3s-airgap-images-amd64.tar \
  --k3s-system-images-lock /verified/k3s-system-images.lock \
  --k3s-system-images-signature /verified/k3s-system-images.lock.sig \
  --k3s-system-images-trust /trusted/customer-artifact.trust \
  --m3-artifact-inputs /secure/m3/customer-artifact-inputs.json \
  --m3-artifact-report /secure/m3/artifact-preflight.json
```

For M3, execute every case once against the approved Debian 13 policy and once against the approved RHEL 9.8+ policy. Use distinct `<case>-debian.json` and `<case>-rhel.json` files, operation IDs, and independently restored VM state; do not reuse evidence or VM state across profiles. Ubuntu results use a separate supplemental filename and cannot fill either required platform record. The full matrix verifier requires both required platform records for every case.

The drill passes only if Kordex ends `Cancelled` with the original node
recovered and schedulable, or ends `RecoveryRequired` with that same node still
cordoned. The latter is a fenced intervention state, not successful recovery.
Do not manually uncordon it; use the recorded operation evidence and normal
recovery procedure.

The complete qualification set requires every case for both `debian` and `rhel`, as enumerated in
`tests/integration/host_upgrade_failure_matrix.json` in a checkout and
`qualification/host_upgrade_failure_matrix.json` in the bundle. The runner directly
produces the clean-upgrade, cancellation, and operator-restart cases. The
operator-restart case waits for the operation to reach `Executing`, restarts
only the `kordex-operator` Deployment in `KORDEX_NAMESPACE`, waits for a new
Ready pod UID, and then continues watching the same operation ID. The verifier
requires durable `Executing` history before the restart timestamp and distinct
old/new pod UIDs. Execute the manual cases one at a time on freshly restored
disposable VMs, with a new operation ID for each attempt.

Run the operator restart drill with the same exact disposable-target
confirmation used for other execution cases:

```sh
python3 tests/integration/self_managed_upgrade_smoke.py --execute \
  --qualification-case operator-restart-during-executing \
  --timeout-seconds 14400 \
  --evidence ./qualification/operator-restart-during-executing-debian.json
```

Use a disposable cluster where the runner's kubeconfig can restart the
`kordex-operator` Deployment in `KORDEX_NAMESPACE` (default
`kordex-system`). The runner does not change that Deployment's image or
configuration; it only triggers a rollout restart.

For manually injected cases, start the lab injector in a separate terminal
and tag runner evidence with the matching case ID, for example:

```sh
python3 tests/integration/self_managed_upgrade_smoke.py --execute \
  --qualification-case ssh-loss-during-apply \
  --timeout-seconds 14400 --evidence ./qualification/ssh-loss-during-apply-debian.json
```

Record each runner result as `<case-id>-<os-family>.json`, then copy the
relevant lab console or network-control log to a temporary file. Attach the
structured record to the runner output with the bundled recorder. It copies
and hashes that raw log, adds the exact fault type, start/end timestamps,
external reference, and case-specific observations. The verifier checks those
observations against the reviewed matrix and checks the expected phase against
the operation's durable phase event history: generic `RecoveryRequired`
records alone do not pass.

```sh
cp ./lab-logs/ssh-loss.log ./qualification/ssh-loss.log
python3 tests/integration/record_host_upgrade_fault.py \
  --evidence ./qualification/ssh-loss-during-apply-debian.json \
  --method 'temporary TCP/22 block from the lab firewall' \
  --started-at '2026-11-17T12:02:00Z' \
  --ended-at '2026-11-17T12:03:00Z' \
  --evidence-ref 'lab-run-17' \
  --log ./qualification/ssh-loss.log \
  --observations '{"phase":"Executing","blockedObserved":true,"restoredObserved":true}'
```

Use `./qualification/record_host_upgrade_fault.py` from the offline bundle.
The `--observations` object must match that case's `faultEvidence` definition;
the verifier rejects missing fields, wrong fault types, and phases absent from
the operation's durable event history.

The verifier checks that the copied file exists inside the evidence directory,
is not a symlink, and matches the recorded digest. Never put SSH private keys,
bearer tokens, or signing material in evidence files. For
`RecoveryRequired`, include the observed operation phase, original node UID,
cordoned node state, and live `kordex-maintenance-cluster-slot` holder evidence.

The verifier checks that every required case has evidence and that the
recorded outcome is an allowed safe result for that case:

```sh
python3 scripts/verify-host-upgrade-qualification.py ./qualification
```

The verifier accepts only the reviewed failure matrix whose SHA-256 is pinned
in the verifier code. It deliberately has no command-line matrix override, so
an evidence run cannot report complete against a reduced case list. Changing
the qualification matrix requires updating its pinned digest in the same
review.

From the bundle, run
`python3 ./qualification/verify-host-upgrade-qualification.py ./qualification`.

An evidence pass is an auditable checklist result, not proof that the
injection record is truthful or independent review. Have a second operator
review the external injection records and evidence before changing the host
upgrade feature gate.

Do not set this confirmation for a production or shared cluster. The runner
does not create infrastructure and does not inject failures. A successful
single-node run is only happy-path evidence; it does not qualify the executor
or permit enabling it beyond a disposable lab. Record the separate Upgrade 1
and Upgrade 2 failure cases above, including operator restart, runner timeout,
network loss during apply/reboot, partial package state, wrong machine ID,
node replacement, reboot that never returns, and cancellation. Keep the host
upgrade feature gate disabled until those cases have each reached a verified
safe terminal state or explicit operator intervention.

### Kubernetes compatibility registry increment — 2026-11-18

This read-only registry and distribution hint tightening provide partial
support for UPG-11 catalog discovery. The authenticated API and dashboard now
show known Kubernetes targets, required/optional RBAC profiles, CRDs, network
requirements, operation boundaries, automated test coverage, and limitations.
The `kordex-discover -kubernetes-matrix` output is also available for local
inspection. Every distribution/version/node-OS/architecture remains
unqualified; no row in this document's upgrade qualification matrix changed.

Verification: `make test`, `make vet build contract`, dashboard tests,
typecheck, lint and build, offline Kustomize configuration test, and default
versus optional host-RBAC render checks passed locally. Database-backed
integration and API-server envtest were not run because their local DSN/assets
were not configured. No VM, cloud project, cluster, package transaction, or
reboot qualification was run. These results do not complete UPG-11 or qualify
any executor.

Dashboard registry routing correction — 2026-11-19: the dashboard's
server-side organization-scoped proxy now explicitly permits the authenticated
read-only `GET /kubernetes-compatibility` request used by the compatibility
page. This fixes a proxy allowlist mismatch; it does not change registry data,
qualification status, or any upgrade matrix row. Regression evidence:
`dashboard/tests/proxy.test.mjs` verifies the request remains under the active
organization, and dashboard tests/typecheck/lint pass.

### Effective host-execution RBAC probe — 2026-11-18

When the host-upgrade flag is configured, the operator now checks its own
effective access to the named SSH Secret and known-hosts ConfigMap, execution
Jobs/Pods/NetworkPolicies, and receipt ConfigMaps/Lease before constructing the
host executor. An access review that is denied, indeterminate, fails to return,
or reports an evaluation error disables the local executor. Each subsequent
Kubernetes request remains subject to normal API-server authorization. Unit
tests cover allowed, denied, indeterminate, and failed review results. Helm
chart and Kustomize role renders were checked locally. This is preflight
capability evidence only; it does not qualify a package transaction or reboot,
and no upgrade matrix row changed.

### Cluster capability inventory — 2026-11-18

Traceability: partial UPG-14 inventory freshness and blocker context only; this
does not meet UPG-14 acceptance or qualify a Kubernetes integration.

The agent reports bounded, timestamped CNI name hints, CSI drivers, StorageClass
provisioners, read-only counts of served admission configuration objects, and
Pod Security labels from its own namespace. Permission or discovery failures
stay `Unknown` with reason codes. The API validates and persists these
observations, and the fleet view shows their state and freshness. They are
inventory hints only: they do not
enable an executor, establish storage health, or qualify a Kubernetes
distribution. CNI detection uses recognized DaemonSet names; admission counts
do not prove that configurations are bound, effective, or enforcing policy;
Pod Security labels do not describe enforcement in other namespaces. No
qualification matrix row changed.

Verification: `make test`, `make vet build contract`, dashboard tests,
typecheck, lint and build, OpenAPI validation, and Helm/Kustomize agent RBAC
render checks passed. PostgreSQL store and HTTP API integration tests passed
against a fresh ephemeral PostgreSQL 17 container, which was stopped and
removed afterward. No live cluster, cloud resource, package transaction, or
reboot was used.

Follow-up: admission inventory now lists only supported admission resource
collections through Kubernetes metadata-only requests and reports bounded
aggregate counts. The cluster-wide agent RBAC addition is read-only; denied
reads keep the complete observation `Unknown`
and discard partial counts. Local inventory/registry tests and the Helm plus
Kustomize RBAC render script passed. This remains a capability hint, not proof
of active admission enforcement; no qualification row changed.

Workload inventory pagination — 2026-12-03 (partial UPG-14): the agent now
follows continuation tokens for Pods, controllers, PDBs, PVs/PVCs, and the
Rook/Ceph and Longhorn lists. Pages in each resource list must retain one
resource version. The paginated Node list establishes the report's exact
Kubernetes resource-version snapshot; Pods, controllers, storage, and other
resource lists request that same snapshot. If it expires or the API cannot serve it, the report is
`Partial`, never silently refreshed at a different version. Collection has a
45-second deadline, bounded retries, one full restart on an expired initial
list snapshot, and a 10,000-item per-resource cap. API failures, inconsistent
pages, and output caps report `Partial` (or `Unknown` if no list succeeded)
with a reason; older reports without matching version metadata display
completeness as unknown. Agent tests cover multiple typed and dynamic pages,
failed continuation, expired snapshots, version changes, retries, and bounds; the
protocol and HTTP/OpenAPI tests, dashboard typecheck/lint/tests also passed.
This remains agent-observed advisory inventory; the local operator still
rechecks live state, and no lifecycle qualification or scale claim follows.

Complete large node-label inventory — 2026-12-13 (partial UPG-14): the agent
and control plane now accept complete node label sets up to 512 entries and
24 KiB per node, while preserving the 4 MiB signed-report cap. The collector
continues to reject over-bound sets instead of truncating labels used by node
selectors. Protocol-boundary and collector regressions cover a 414-label,
approximately 20 KiB node. This enables bounded inventory for the observed
remote cluster; it is not evidence of upgrade execution or lifecycle
qualification.

Tenant membership safety increment — 2026-11-19 (UPG-16, UPG-18): organization
membership role changes now serialize on the organization's limits row, and
the store rejects demotion of the last administrator. The authenticated API
maps that condition to HTTP 409 `last_administrator_required`. Local API
coverage verifies the conflict response; a PostgreSQL-backed concurrent test
verified that exactly one of two simultaneous last-admin demotions is accepted,
then verified that adding a replacement administrator permits the former
administrator's demotion. The full store package and `go vet ./internal/store`
passed against a temporary loopback PostgreSQL 17 instance; the instance was
stopped and removed. `make test` and `make vet build contract` also passed,
including all Go binary builds and the 50-operation OpenAPI contract check.
This does not establish production database behavior or complete organization
isolation. No host-upgrade qualification matrix row changed; all host-upgrade
defaults and qualification statuses remain as previously recorded.

Persisted-membership API isolation increment — 2026-11-19 (UPG-16, UPG-18): a
PostgreSQL-backed HTTP API integration now authenticates a test subject against
the stored membership table. It verifies same-tenant site access, 403 on a
different organization, 404 when a foreign cluster ID is supplied within the
caller's organization, and tenant-scoped audit results. The focused test and
the full `internal/store` suite passed against loopback-only disposable
PostgreSQL 17; the container was stopped and removed. This is automated local
evidence only and does not qualify deployed OIDC or production tenant isolation.
No host-upgrade row or default changed.

The fleet API now includes a read-only cluster compatibility summary derived
from persisted node hints. It reports node count, distinct OS display strings,
distinct architectures, distribution hints, and stable status/reason codes.
Unknown or incomplete distribution identity stays `Unknown`; conflicting
known hints report `MixedSignals`; known targets without registry evidence
report `Unqualified`. Kubernetes OS display strings do not attest normalized
host `os-release` identity. This summary does not authorize maintenance and
cannot report a cluster as qualified. The Kubernetes distribution and host
upgrade qualification rows above remain unchanged and NOT RUN.

Agent retry-loop verification — 2026-11-19 (partial UPG-14): the runner now has
explicit saturation-safe retry-backoff and jitter helpers. Tests exercise a
transient report outage followed by a successful retry with monotonically
increasing inventory versions, bounded exponential delays/jitter, and context
cancellation while a retry timer is pending. `go test ./... -count=1` and
`go vet ./...` passed in the `agent` module. This is local unit evidence only;
it does not qualify real network partition/recovery, installed-agent behavior,
inventory freshness under outage, or key rotation. No host-upgrade matrix row
or default changed.

GCP lab designation recheck — 2026-11-19: the qualification wrapper now
revalidates the configured project ID, numeric project number, ACTIVE lifecycle
state, and live `kordex-disposable=qualification` label after typed apply or
destroy confirmation and before the saved plan is applied. Every GCP wrapper
upgrade case performs the same live designation check, then requires a separate
interactive project phrase before target confirmation and runner invocation.
Tests verify rejection of identity, lifecycle, and label mismatches and that
runner invocation cannot follow a failed project check. This is wrapper unit
evidence only; it does not enumerate project resources or prove an empty project.
The human project inventory review remains mandatory. No cloud API, project,
Terraform plan/apply, upgrade, or matrix row was used or changed.

Control-plane deployment preflight increment — 2026-11-22 (partial UPG-12,
UPG-18): `scripts/control_plane_deploy.py` now provides a machine-readable,
fail-closed preflight for customer Kubernetes identity/capabilities, signed
release provenance, migration 016 checksum/history, PostgreSQL TLS and backup
restore evidence, OIDC, ingress TLS, rendered resources, permissions, and
capacity. The gated Helm path records a mode-0600 `IN_PROGRESS` deployment
journal before mutation, does not request automatic rollback, and requires
manual reconciliation after interruption. A read-only organization-admin
authorization probe supports checking that non-admin identities are denied
without testing a mutation endpoint. All 22 focused Python tests, OpenAPI
contract sanity checks, `go test -race ./internal/httpapi`, and
`go vet ./internal/httpapi` passed locally. Helm was unavailable, so local chart
lint/render was skipped. This does not establish a customer
deployment, migration application, production authentication, backup restore,
or customer audit result; UPG-12 and UPG-18 remain incomplete. No GCP, customer
Kubernetes, database, or host operation occurred, and no qualification row
changed.

GCP campaign-preview/local-safety regression — 2026-12-04 (partial UPG-01,
UPG-04, UPG-14, UPG-16): a fresh OIDC `DrainAndVerify` preview selected the
workload-bearing K3s worker and reported zero blockers, but the signed operation
was independently rejected by the live operator with
`LocalOrPersistentDataPresent` before any cordon or eviction. The operation was
cancelled through the hub; the node remained Ready and schedulable. A continuous
probe from the hub observed 92/92 HTTP 200 responses from each worker endpoint
and 92/92 aggregate application-up samples from 18:16:10Z to 18:17:45Z. This
was a real signed, independently approved drain attempt and local safety veto,
not a K3s version upgrade. The mismatch was reproduced and fixed in campaign
assessment: disruptive previews now require fresh, complete workload inventory,
match node name and UID, and carry known spoke safety blockers into the preview
and start snapshot. Regression coverage verifies that local-data evidence blocks
the preview and a fresh clear snapshot removes the blocker. PostgreSQL-backed
store and HTTP API suites passed; focused race tests and `go vet` passed. At the
time of this campaign, the source fix had not yet been deployed. Owner-only raw
campaign, operator result, and probe evidence are under
`~/.local/state/kordex/engineering/2026-12-04/execution/evidence/gcp-k3s-campaign/workload-availability/`.
The historical audit chain remains explicitly unverified from event 11, so these
records are preserved as operational evidence and do not certify audit-chain
integrity. No K3s Plan, SUC Job, or K3s version mutation occurred.

GCP current-source campaign-preview deployment — 2026-12-04 (partial UPG-01,
UPG-04, UPG-14, UPG-16): PR #15 merged as public main
`5b34a68ff83b9659a20d46406ca938169fabec53`. The candidate source commit
`7b88e861ec3cfce8f15732f08371eab165e276ee` has the same Git tree as merged
main. The control-plane image was built from that source and pushed to the
existing private lab registry with manifest digest
`sha256:d763421c39691110be15026f3998806a79ea6df5cebf9721d46f1e792131b493`.
The control-plane, OIDC API, and scheduler deployments rolled out ready on that
exact digest. Readiness and Keycloak discovery both returned HTTP 200. A fresh
authorization-code/PKCE login with the operator test principal called the live
campaign preview API using the validated dashboard ID token; the API returned
HTTP 200, `startAllowed=false`, and one blocker,
`LocalOrPersistentDataPresent` for the selected worker. The previous
campaign remains cancelled; this was a read-only preview request and created no
campaign or operation. The access token with audience `account` was rejected
with HTTP 401, as expected by this deployment's dashboard ID-token API
contract.

The managed cluster remains K3s `v1.36.6+k3s1` on one SQLite server and two
workers. All nodes remained Ready and schedulable after deployment. The K3s
executor and admission gates remain disabled; no native version transition,
SUC Plan, or SUC Job was run. The exact control-plane image provenance, deployed
image/source inventory, sanitized OIDC results, preview request/response, and
checksums are preserved owner-only at
`~/.local/state/kordex/engineering/2026-12-04/execution/evidence/gcp-k3s-campaign/control-plane-deploy-5b34a68/`.
The historical audit chain remains unverified from event 11 and has not been
modified. This deployment verifies the preview safety fix; it does not qualify
K3s mutation or formal M3 acceptance.

K3s admission Kustomize packaging — 2026-12-04 (partial UPG-06/UPG-24): the
optional `components/operator-k3s-admission` component now packages the
API-server webhook, fail-closed namespace-scoped resource rules, TLS Secret
mount, operation RBAC, and an ingress NetworkPolicy. Its component enables
admission but leaves the native executor explicitly disabled. A rendering
regression test verified the CA bundle patch, API-server ingress patch,
`failurePolicy: Fail`, operator settings, and executor-off default. No fresh
Kustomize cluster installation or SUC mutation was performed; certificate
issuance and API-server source allowlisting remain cluster-specific operator
configuration. The current GCP lab was stopped after read-only verification.

Fleet-wide indexed pod queries — 2026-12-05 (partial UPG-13/UPG-14/UPG-23):
Community now has an organization-scoped, server-paginated pod query backed by
an additive PostgreSQL projection and migration 018. Signed agent reports update
that projection transactionally with the existing JSON snapshot; complete
snapshots reconcile deletions while partial snapshots never delete prior rows.
The endpoint filters by cluster, site, fleet, namespace, node, owner, issue,
health, freshness, and bounded text search, with stable ordering and bounded
pages. It reports disconnected, stale, and incomplete observation metadata
separately, and the dashboard Workloads view now defaults to fleet-wide active
issues. A PostgreSQL-backed API integration test verified signed report
ingestion, projection persistence, authorized viewer access, cross-organization
isolation, and that a partial report does not erase a complete snapshot. The
dashboard typecheck, lint, 74 tests, and production build passed; OpenAPI
contract verification, Go API/store tests, `go vet`, and `git diff --check`
passed. These changes are on `develop` and have not yet been deployed or
verified in a browser against the persistent hub. Migration 018 has not yet
been applied to that hub. This is not fleet-scale qualification: event
ingestion, incident history, bounded logs, metrics, workload recovery, multiple
live clusters, and maintenance qualification remain incomplete. No UPG
requirement or lifecycle qualification row is complete.

Bounded workload issue episode history — 2026-12-05 (partial UPG-13/UPG-14/UPG-23):
an additive migration 020 stores tenant- and cluster-scoped issue episodes in
PostgreSQL, transactionally with accepted signed reports. Complete observations
can resolve an issue for the same pod UID or mark it `ResourceDeleted` when the
UID disappears; partial observations cannot resolve or delete it. A later
recurrence receives a separate episode and recurrence number. Historical issue
evidence is retained separately, with non-active history bounded to 90 days
and 50,000 episodes per cluster. The read API is tenant-authorized,
server-paginated, stably sorted, searchable, filterable by cluster/site/fleet,
namespace, node, issue, and state, and exposes issue evidence freshness
separately from current agent connectivity. A signed-report PostgreSQL
integration test verified active detection, partial-snapshot preservation,
same-UID recovery, recurrence, deletion distinction, stale issue evidence
despite a fresh agent heartbeat, and cross-organization denial. API contract
tests, OpenAPI validation, Go store/API tests, `go vet`, dashboard typecheck,
lint and tests, and `git diff --check` pass. The dashboard now has an issue
history view and a read-only proxy route. The feature has not yet been deployed
to the persistent hub or verified in an authenticated browser. It does not
reconstruct failures from before collection was enabled and is not a durable
security audit log or fleet-scale qualification. Workload events, secure
bounded logs, metrics, and complete workload recovery evidence remain separate
work. No UPG requirement or lifecycle qualification row is complete.

Operational usability correction — 2026-12-05 (partial UPG-13/UPG-14/UPG-23):
the dashboard source now has a four-screen maintenance draft workflow
(operation; targets and schedule; safety review; submit). Existing policy
discovery, target resolution, fresh preview, required approvals, signed plan
binding, and submit-time revalidation remain in the server path; the final
button creates a draft and does not start maintenance. Common Workloads filters
remain visible while less-used scope, owner, observation-state, and freshness
filters are grouped under More filters. Pod names now open an authenticated,
organization-authorized detail page using the bounded pod, event, and incident
APIs. Node detail links to actual filtered pod observations and Kubernetes
events, separates capacity/allocatable from unavailable utilization metrics,
and explains inventory-level maintenance eligibility. Cluster detail shows
workload coverage and recent events; Overview adds a workload-issue summary and
incomplete-coverage attention entry using real fleet API data. A shared help
tip supports hover, focus, click/touch, and Escape dismissal and is used on key
workload, node, safety, and maintenance terms. Pod detail now explains common
observed issue codes, separates available container/Event evidence from
possible causes, and gives investigation steps without asserting a root cause.
Exact Pod UID filters were added to the authorized paginated pod and incident
APIs so a detail page cannot confuse recreated resources that reuse a name.
Dashboard typecheck, lint, 74 tests, and production build passed on the final
working tree; Go API/store tests, vet, OpenAPI validation, and a disposable
PostgreSQL-backed signed-report test of exact Pod UID query behavior passed.
Authenticated baseline routes were captured under the owner-only
`~/.local/state/kordex/engineering/2026-12-05/usability/before-f966268/`
directory. The current working-tree changes are not yet merged or deployed;
post-deployment browser acceptance and comparison screenshots remain pending.
Live Event observations remain blocked by the older connected agent; this UI
reports unavailable data honestly. Optional pod logs and live resource metrics
are not implemented in this increment. No UPG requirement or lifecycle
qualification row is complete.

Campaign inventory refresh semantics — 2026-12-05 (partial UPG-13/UPG-23): the
campaign form's node and policy reload actions re-fetch the latest report
already stored by the hub; they do not trigger Kubernetes collection on a
remote agent. The UI now labels these actions as stored-report reloads, shows
agent heartbeat and inventory-report timestamps separately, and directs users
to restore agent connectivity and await a new report when evidence is stale.
Failed node-report reads preserve previously loaded rows only as stale and
ineligible instead of presenting an empty list as current. This work does not
implement an agent-directed refresh command. Dashboard typecheck, lint, 74
tests, production build, and `git diff --check` passed on the updated source.
Authenticated runtime verification awaits PR integration and deployment.

## Registration identity recovery implementation — 2026-12-08 (partial UPG-04/UPG-05/UPG-14/UPG-18)

Community PR #47 was merged through the protected workflow at `16e96b01e958e149bc6458f0c729c4ca31785e2b`. The working-tree recovery increment adds an auditable two-person registration transfer: authenticated new-registration evidence, optional proof from the prior registration key, explicit independent-evidence mode, organization operator initiation, distinct approver authorization, short-lived management signature, exact cluster UID and Lease resourceVersion binding, monotonic fencing generation, hub-side operation/reservation/campaign reconciliation, and local operator rechecks of durable operation acknowledgements, finalizers, reservation state, and Lease expiry when the old identity is unavailable. The local operator performs a resourceVersion-guarded transfer; the agent bridge leaves a foreign Lease untouched. Maintenance permits now carry fencing generation and the operator checks it at disruptive authorization boundaries. Duplicate evidence, identity/generation mismatch, active operations, lost acknowledgements, retained reservations, and interrupted transfer are covered by regression tests.

Focused source checks passed for protocol and agent packages, control-plane HTTP API, operator controller/execution packages, OpenAPI validation (74 operations), Helm agent/operator rendering, Kustomize base and self-managed overlay rendering, and `git diff --check`. Race-enabled protocol/agent operation and operator controller tests also passed. A disposable PostgreSQL 17 integration run passed migration 023, evidence deduplication, concurrent recovery initiation, same-person approval rejection, distinct-person approval, signed authorization, applied-generation persistence, and duplicate cluster registration. These are source and disposable-database results, not candidate or cluster qualification.

Live identity transfer, post-transfer signed ValidateOnly, approved DrainAndVerify, and active-operation interruption on RC8 have not run. Replacement candidate build was intentionally deferred. The existing agent service account retains Lease `update` for ordinary same-registration renewal, and RBAC cannot restrict that permission to selected fields. The supported bridge path refuses a foreign holder, but a compromised agent can call the Kubernetes API directly; an independent admission guard for holder changes is not implemented. This is a release-blocking security limitation for live recovery qualification. No GCP resource was started, no prior evidence was changed, and no Community qualification gate is marked complete by this source increment.

Registration Lease API admission boundary — 2026-12-08 (partial UPG-04/UPG-05/UPG-14/UPG-18):
the registration-recovery increment now adds a fail-closed Kubernetes
ValidatingWebhookConfiguration for only the `kordex-hub-connection` Lease in
the configured operator namespace. Authenticated Kubernetes ServiceAccount
identity controls the decision: the agent can change only same-holder renewal
fields, while the operator can initialize an unowned Lease or transfer a foreign
holder only after signed recovery authorization and live local checks pass.
Create is restricted to an unowned Lease, delete is denied, and API-server
`matchConditions` require Kubernetes 1.30 or newer. Missing configuration,
certificate mismatch, endpoint outage, or webhook failure blocks maintenance;
the local operator rechecks protection at the disruptive authorization
boundary. Helm and Kustomize package the webhook service, TLS mount, RBAC, and
fail-closed policy. The admission configuration is retained through Helm
uninstall so removing the operator cannot silently remove the write guard.

Permanent managed-cluster identity and replacement registration correction —
2026-12-08 (implementation in progress; partial UPG-04/UPG-05/UPG-14/UPG-18):
the current source separates the permanent `clusters.id` from the active agent
registration ID, authentication key ID, Kubernetes cluster UID, and fencing
generation. Migration 024 preserves existing cluster IDs and UID uniqueness,
backfills the active registration ID, and stores proposed replacement keys only
as pending recovery evidence. The API authenticates the candidate key only on
the three recovery routes; ordinary agent identity and maintenance APIs remain
bound to the active registration. Evidence and authorization bind the permanent
cluster, prior and replacement registrations, replacement key, cluster UID,
Lease resourceVersion, operation snapshot, and fencing generation. The agent
now invokes this restricted recovery path when its normal identity is rejected,
and reports permanent and registration identities separately after completion.
Focused protocol and agent tests, race checks, PostgreSQL migration/recovery
integration, and authenticated Kubernetes API-server admission/recovery tests
have passed on this working tree. The exact RC10 `a9fa`/`b597` recovery,
backup/restore continuity, and restart/reinstall qualification have not been
executed. No successor candidate exists, and this increment does not complete
any release qualification row.

Disposable Kubernetes 1.37 API-server tests authenticated agent and operator
ServiceAccount tokens through TokenRequest/TokenReview and exercised actual
admission for renewal, holder and security-metadata edits, patch, delete and
recreate, operator impersonation, expiry-only transfer, webhook outage/restart,
and concurrent signed recovery. Only one competing authorized update succeeded;
unrelated Leases were unaffected. Operator, controller and agent focused Go
tests passed; 18 Helm/Kustomize/network-policy packaging tests, Kured Helm
checks, Helm lint and `git diff --check` passed. These results verify source
behavior and rendered packaging, not a production cluster, installed operator
upgrade/rollback, offline customer install, or live RC8 recovery. Kubernetes
versions below 1.30 do not support this capability and are rejected by the
operator chart; Kustomize installations must provide the required admission
API and TLS CA before applying the component. PR #48 remains subject to its
protected checks and review. RC8 is unchanged, no replacement candidate or GCP
deployment was created, and Community release readiness remains open.

Status correction — PR #48 subsequently merged through the protected workflow;
its independent admission-enforcement tests remain source-level evidence and do
not supersede the live Helm-upgrade failure recorded below.

Helm connection Lease ownership correction — 2026-12-08 (partial
UPG-04/UPG-05/UPG-14/UPG-18): the RC9 GCP operator-chart upgrade was rejected
by Helm before changing the release because the operator chart rendered
`kordex-hub-connection` while the live Lease was owned by the separate
`kordex-agent` release. The Lease holder, resourceVersion, and recovery
annotations remained unchanged. The operator chart no longer renders this
agent-owned Lease; the agent chart marks its Lease to be retained across Helm
cleanup. A focused render regression checks that ownership split, and both
Helm charts lint successfully. The documented old-release upgrade procedure
adds Helm retention metadata before the registration admission webhook is
installed; this does not change Lease identity or spec. Only local rendered
chart evidence exists for the correction. Protected CI, successor-candidate
artifact verification, a live Helm upgrade/rollback, Lease preservation, and
RC9 recovery qualification remain pending. RC9 remains unchanged and no
Community acceptance case is complete because of this source change alone.

Restricted host authorization transport increment — 2026-12-14 (partial
UPG-01/UPG-04/UPG-05/UPG-09/UPG-12/UPG-18): the Operator now supplies its
existing Hub verification-key set to the opt-in Ansible executor. Before
creating or observing an EE Job, the executor verifies that the original Hub
signature is fresh and campaign-bound, and that its cluster, operation, node,
action, and plan digest match the requested execution. The immutable EE request
contains that unchanged signed command and cluster identity; both the request
ConfigMap and Job are bound to the command digest. This is a transport and
binding integration increment, not host-executor qualification: the restricted
helper is not yet invoked by the Ansible playbook, secure package staging and
helper installation are not yet integrated, the existing general playbooks
still use Ansible privilege escalation, and no end-to-end KORDEX campaign was
executed. Host execution must remain disabled until those gaps, independent
review, and isolated VM recovery qualification are complete. Focused Operator
execution, controller, and helper tests are recorded in the December 14
execution evidence; no production or GCP image was rebuilt or deployed.

Restricted helper cancellation increment — 2026-12-14 (partial UPG-04/UPG-09):
the Debian helper now applies the signed policy execution timeout to package
queries and mutation, handles termination by signaling the package-manager
process group, persists the highest accepted fencing generation in its
root-owned journal across process restart, records stale-fencing decisions,
records interrupted installs, and consumes operation IDs so rejected or
interrupted requests cannot be replayed. Focused tests verify fencing survives
an Engine restart and cancellation during the package-install boundary is
durably audited with replay rejection. A source-built helper was exercised through the exact no-argument
sudo rule in an isolated Debian 13 container with networking disabled: the
verified package moved from `1.16.2-2` to `1.16.6-0+deb13u1`; direct shell,
direct `dpkg`, helper arguments, and replay were rejected. This used a
test-signed helper request, not a Hub campaign: independent approval, Operator
safety checks, Ansible invocation, integrated receipt, and VM recovery were
not exercised. The helper is not yet invoked by the Ansible playbook, and the
broad-become playbooks are unchanged. Host execution remains disabled pending
the restricted playbook, secure artifact staging and installation path,
independent review, and VM recovery qualification. Evidence:
`/home/cyanide/.local/state/kordex/execution/gcp-runtime-window-20261214/evidence/host-executor-exact-source-runtime-20261214.json`.

Multi-architecture image build-input rollover remediation — 2026-12-17
(partial UPG-19/UPG-25; source-tested, image build and review pending): integrated develop CI run
50026101958 failed image jobs after Alpine 3.24 package artifacts pinned by
the runtime locks returned HTTP 404 from the upstream mirror. The ARM64
BusyBox 1.37 lock also failed the configured HIGH/CRITICAL scan. The source
candidate moves the Node, PostgreSQL and Python build bases to digest-pinned
Alpine 3.25 manifests and refreshes amd64/arm64 package locks from the Alpine
3.25 repository. Runtime checks now compare every installed package with its
architecture-specific lock, including packages whose release revision differs
between architectures. The package-fetcher test, release-workflow and base-lock
tests pass (25 tests total); all 36 locked APK archive checksums match the
downloaded bytes, and the three upstream image tags resolve to the recorded
manifest digests on both amd64 and arm64. This does not establish APK signature
acceptance in a built image, vulnerability-scan clearance, reproducible image
builds, or release provenance. The protected CI base-image variables still
require the approved digest update before hosted evaluation; no image was
built, published, or deployed from this remediation. Independent delta review
and exact-source CI remain required.
