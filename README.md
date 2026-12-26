# Kordex

**Infrastructure maintenance. Orchestrated safely.**

**KORDEX** means **Kubernetes Orchestrated Reliable Delegation with Enforced eXecution**.
Kordex is a vendor-neutral infrastructure lifecycle and fleet orchestration
platform for SREs, Kubernetes administrators, and platform teams. It coordinates
infrastructure maintenance with signed authorization, independent local safety
enforcement, and auditable execution across Kubernetes environments.

## Community release candidate

Community is the independently useful, self-hosted edition. It provides cluster
and workload visibility, metrics, Events, bounded pod logs, and approval-driven
maintenance for supported worker operations. Protected workloads and unsafe
targets are blocked by local safety checks. The current release candidate is
being prepared; downloadable release artifacts will be linked from
[GitHub Releases](https://github.com/kevin-phan-25/kordex/releases) after they
have passed release verification. This is not formal production qualification.

Start with the [Community Quickstart](docs/community-quickstart.md), then use
the [self-hosted installation guide](docs/kustomize-hub.md) and the
[early-adopter testing guide](docs/community-early-adopter.md). Report bugs,
installation failures, and compatibility results using the repository's issue
templates. Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing code and
[SECURITY.md](SECURITY.md) before reporting a security concern. Kordex does not
require telemetry.

Enterprise remains early access and under development; its capabilities are
not included in Community and are not generally available.

This repository contains the Kordex Fleet Platform core. Its authenticated
operations console is maintained in [`dashboard/`](dashboard/README.md). The
standalone [public Kordex website repository](https://github.com/kevin-phan-25/kordex-dashboard)
is a separate project; its marketing pages and product tour do not operate or
connect to live infrastructure.

The [Kordex Fleet Platform roadmap](docs/KORDEX-FLEET-PLATFORM-ROADMAP.md)
organizes the next product increments. See its [architecture](docs/KORDEX-ENTERPRISE-ARCHITECTURE.md),
[security boundary](docs/KORDEX-SECURITY-MODEL.md), [qualification guide](docs/KORDEX-UPGRADE-QUALIFICATION.md),
[readiness evidence](docs/KORDEX-PRODUCTION-READINESS.md), and
[customer-value measurement plan](docs/KORDEX-CUSTOMER-VALUE-VALIDATION.md).

## What is supported today

Kordex implements inventory, signed approval-driven campaigns, and constrained
stateless-worker drain/recovery. Host package/reboot execution (Debian/Ubuntu and
RPM-family Ansible EE) and GKE node-pool upgrades are present in parts of the
implementation, but remain disabled by default and **not production-qualified**.
Implementation, API presence, runtime qualification, and release authorization
are separate states; only the exact capability and qualification records
describe what is available for a given release.

One real-host package-and-reboot demonstration on a disposable Debian 13 worker
completed successfully. It is a single lab demonstration, not production
qualification, workload-drain proof, or zero-downtime evidence. Host tooling
also has contract/simulator and Kubernetes API-server (envtest) evidence; GKE
upgrade behavior has contract/simulator evidence. See the
[qualification note](docs/KORDEX-UPGRADE-QUALIFICATION.md#real-host-package-demo-lab)
for the bounded result and evidence location.

The [production upgrade requirements](docs/production-upgrade-requirements.md)
are the authoritative capability and qualification status. The next milestone is
the frozen M3 self-managed qualification: all 11 scenarios on Debian 13 at the
approved point release and genuine RHEL 9.8 or later, with real-host recovery
and independently accepted evidence. Ubuntu is supplemental only. Provider
upgrade qualification follows M3 and does not replace either required OS.

For the Website's machine-readable capability summary, see the
[public product-status snapshot](docs/public/product-status.json) and its
[contract](docs/public/product-status-contract.md). The snapshot does not grant
authorization or convert implementation evidence into qualification.

See the current [production-readiness report](docs/PRODUCTION-READINESS-REPORT.md)
for implementation, automated test, infrastructure qualification, and remaining
blocker status. The [implementation baseline](docs/IMPLEMENTATION-BASELINE.md)
records the repository audit and staged implementation sequence.

See [campaign orchestration](docs/campaigns.md), [Phase 5 verification](docs/dashboard-verification.md), [Phase 4 verification record](docs/campaign-verification.md), the [maintenance workflow and deployment boundary](docs/maintenance-operator.md), and [operator](operator/README.md). Maintenance is disabled unless a hub signing key is configured and agent delivery is explicitly enabled.

Kubernetes distribution and lifecycle status is tracked in the
[compatibility registry](docs/kubernetes-compatibility.md). Registry presence
does not qualify a distribution or enable an operation.

See the [Phase 6 hardening guide](docs/phase6-hardening.md) and [verification record](docs/phase6-verification.md) for audit export, database roles, rate limits, metrics, backup/restore procedures and remaining operational gates.

See [Phase 7 integrations](docs/phase7-integrations.md), its [verification record](docs/phase7-verification.md), the [Phase 8 observability work](docs/phase8-operational-observability.md), and the [GCP Terraform foundation](infrastructure/terraform/gcp/README.md).

For real local PostgreSQL-backed development trust-service verification with Podman, see [Local trust development](docs/local-trust-development.md) and run `make dev-up`, `make dev-check`. This is a development integration profile, not production trust bootstrap or M3 evidence.

For the optional GKE lab, follow the [Google Cloud test deployment guide](docs/gcp-test-deployment.md). It creates a disposable GKE cluster and connects it to the local control plane; it is not a cloud-hosted Kordex deployment.

For the limited, PDB-preserving GKE maintenance qualification flow, see [GKE maintenance validation](docs/gke-maintenance-validation.md). It covers `ValidateOnly` on a disposable cluster; it is not an OS-update or reboot workflow.

Branding is configurable through KORDEX_PRODUCT_NAME. Internal protocol identifiers remain stable across renaming. Fleet size targets are design goals, not proven production capacity.

## Dashboard

The responsive Next.js dashboard is in [dashboard/](dashboard/README.md). It uses OIDC authorization-code flow with PKCE, encrypted HTTP-only sessions, and a same-origin server API proxy. It receives no Kubernetes credentials. By default, configure an OIDC issuer, a client ID that matches the management API audience, and a 32-byte random session secret. An opt-in RFC 9068 access-token mode supports a distinct API audience and required scopes. The OIDC callback is `${KORDEX_DASHBOARD_URL}/api/auth/callback`; production origins must use HTTPS. See [dashboard deployment and limitations](dashboard/README.md).

The campaign planner binds targets to fresh agent-reported policies and exact
action digests. See [campaign orchestration](docs/campaigns.md) for workflow
instructions and the authoritative qualification status linked above.

## Local management plane development profile

The following Compose and Go commands are for local source development. They
build from a checkout and use a development bootstrap token; they are not the
supported Community release installation path. For an install from versioned
release artifacts, use the [self-hosted installation guide](docs/kustomize-hub.md)
and the matching release bundle.

Requirements: Go 1.26+, GNU Make, Python 3, Docker/Compose or equivalent OCI tooling. CI pins Go 1.26.12. Agent tests use Kubernetes fake clients; a real-cluster test is separate.

```sh
cp deployments/local/.env.example deployments/local/.env
openssl rand -hex 32
openssl rand -hex 32
# Insert the two distinct generated values as POSTGRES_PASSWORD and KORDEX_ADMIN_TOKEN.
docker compose --env-file deployments/local/.env -f deployments/local/compose.yaml up --build -d
curl http://127.0.0.1:8080/readyz
```

.env is ignored. Compose runs migrations before the API and binds database/API host ports to loopback. Local development uses a global bootstrap token and relaxed database TLS; never publish this configuration.

For host Go execution, configure DATABASE_URL and KORDEX_ADMIN_TOKEN, set KORDEX_LOCAL_DEVELOPMENT=true only for an isolated lab, then:

```sh
go run ./control-plane/cmd/kordex -migrate
go run ./control-plane/cmd/kordex
```

Default binding: 127.0.0.1:8080. PORT is honored when KORDEX_LISTEN_ADDRESS is unset. Non-loopback production binding requires KORDEX_OIDC_ISSUER and KORDEX_OIDC_AUDIENCE, disables the bootstrap token, and requires database sslmode=verify-full. The self-hosted Helm charts and Kustomize hub include opt-in HTTPS Ingress routes; configure a trusted controller, certificates, DNS, and redirect policy. The API itself serves HTTP behind the TLS terminator. Cloud Run deployment, secure Cloud SQL connectivity, Terraform and service IAM are not packaged yet.

## Connect a Kubernetes cluster

After installing the hub, sign in to the authenticated dashboard and choose
**Connect cluster**. Select the authorized organization, site, and fleet, then
register the cluster and choose Helm or Kustomize. Download the matching
versioned chart or Kustomize bundle from the Community release, verify its
checksum and signature, and use the agent repository and immutable digest from
the verified release manifest. The wizard creates a single-use enrollment
token and prompts for it in the generated terminal command; do not place the
token in shell history, Helm values, or Git.

The guided Kustomize command requires Python 3 and runs the packaged
`seed_agent_identity_secret.py` helper before the agent starts. It initializes
only the public empty-state marker in the agent identity Secret and will not
replace an existing identity.

The guided onboarding bundle installs only the read-only agent and leaves
maintenance disabled. For supported worker maintenance, install the full
agent/operator bundle from the same release and follow the
[maintenance operator safety guide](docs/maintenance-operator.md) to provision
the public trust bundle, CRDs, and a narrowly scoped policy. That full bundle
also leaves command delivery disabled by default; enable it only after the
local trust and safety prerequisites are reviewed. The private maintenance
signing key stays on the management side. Do not enable host or Kubernetes
upgrades through this worker-drain installation path; those adapters remain
separately gated and unqualified.

The API registration and enrollment-token endpoints are available for
integrations. Enrollment tokens are returned once and expire in ten minutes;
the agent authenticates requests with Ed25519 signatures over HTTPS rather
than a reusable shared secret. See the [protocol](docs/agent-protocol.md) and
[OpenAPI](api/openapi/v1.json).

## Build and verify

Community development uses the reusable `develop` branch; `main` is the public
integration baseline. Follow the branch and preservation rules in
[`AGENTS.md`](AGENTS.md). Keep private Enterprise work on its separate local
source boundary and never push it to this public repository.

```sh
make build
make vet
make test
make contract
# Disposable PostgreSQL only:
KORDEX_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:55432/kordex?sslmode=disable' make integration
```

`make build` also produces kordex-scheduler, kordex-operator, kordex-keygen, kordex-audit-verify, kordex-audit-sign, and kordex-security-audit-export. `kordex-audit-sign` creates a signed tenant-export checkpoint; verification requires the matching independently distributed trust bundle. `make generate` regenerates CRDs/deep copies; `make envtest` requires KUBEBUILDER_ASSETS.

The database suite skips without a DSN outside CI. For race tests:

```sh
go test -race -count=1 ./api/... ./control-plane/... ./agent/... ./operator/...
```

`tests/integration/smoke.py` verifies an actual API process restart. `tests/integration/registration_smoke.py` runs the real agent against an existing disposable Kubernetes cluster and database. It requires KORDEX_BINARY, KORDEX_AGENT_BINARY, KORDEX_TEST_DATABASE_URL and KUBECONFIG. No maintenance is performed. The real three-node PDB/drain/restart test is `tests/integration/maintenance_smoke.py` and requires a fresh disposable database. See [registration verification](docs/registration-verification.md) for the previous release; [foundation verification](docs/verification.md) is a historical Phase 1 record.

## Repository

| Path | Responsibility |
| --- | --- |
| control-plane/ | REST, OIDC authorization, PostgreSQL, audit, registration/inventory |
| agent/ | Outbound identity, heartbeats, node inventory, durable key/version state |
| api/ | Shared signed-request protocol and versioned OpenAPI |
| operator/ | Live safety checks, durable reconciliation, eviction and recovery |
| dashboard/ | Next.js operations dashboard and same-origin OIDC session proxy |
| integrations/ | Ansible EE lifecycle artifacts, provider interfaces, and storage/quorum adapters |
| deployments/ | Local Compose, Helm charts, Kustomize hub and spoke deployments, self-managed overlays, plus signed offline bundles |
| infrastructure/ | Optional Terraform definitions and disposable lab scaffolding |
| docs/ | Architecture, security, recovery, roadmap, ADRs and verification |
| tests/ | Process and real-cluster smoke tests |
| scripts/ | Contract checks, audit export and PostgreSQL backup/restore helpers |

Read the [vision](docs/product-vision.md), [architecture](docs/architecture.md), [security model](docs/security.md), [threat model](docs/threat-model.md), [failure model](docs/failure-recovery.md), and [roadmap](docs/mvp-plan.md). Phase 6 adds implementation aids for database role separation, audit export, rate limits, metrics and backup/restore; operators still need to configure external immutable retention, global gateway controls, run a restore drill and complete deployment security review.

## Deployment packaging

Kustomize deployment bases and GKE overlays are documented in
[`deployments/kustomize/README.md`](deployments/kustomize/README.md). Helm
charts remain available as an alternative. For self-managed, private-network,
and air-gapped installation, the guide includes both the cluster-side agent /
operator and self-hosted hub deployment paths; use the [offline deployment
guide](docs/air-gapped-deployment.md) and its signed OCI image bundle workflow.
Cloud provider APIs are optional adapters; they are not required by the core
control plane, agent, or operator.
See [ADR 0008](docs/adr/0008-provider-neutral-airgap.md) for the design choice.
