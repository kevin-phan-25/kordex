# Community Preview readiness checkpoint

Status date: 2026-12-22. This checkpoint records Community evidence and open
release gates. **KORDEX Community artifacts are not authorized for public
download.** Technical readiness does not grant redistribution rights.

## Integrated source and exact-source evidence

PR [#94](https://github.com/kevin-phan-25/kordex/pull/94) merged through the
protected workflow as `1d3f91bc2dbaf6db689259e40be42a488f629a84`. Its accepted
CI and runtime tests used PR head
`9d50b6490b75195eda08a16c27c55659cd7825fd`:

| Evidence | Result | Reproduction and retained evidence |
| --- | --- | --- |
| Exact-source Quickstart and routed three-cluster journey | PASS | [Push run 51142566880](https://github.com/kevin-phan-25/kordex/actions/runs/51142566880) and [PR run 51142578818](https://github.com/kevin-phan-25/kordex/actions/runs/51142578818); workflow job `Exact-source Quickstart customer journey`; retained artifact `kordex-quickstart-journey-9d50b6490b75195eda08a16c27c55659cd7825fd`. The customer journey JSON SHA-256 is `2f2c1e390091a94e10485b451bf9dcbeabc555e2318c9eef888acb70f5adab8f`. |
| Maintenance safety and audit | PASS | The same push run's `kind-registration` job, 157941882027, ran `python3 tests/integration/maintenance_smoke.py`; audit evidence artifact `kordex-maintenance-audit-9d50b6490b75195eda08a16c27c55659cd7825fd`, SHA-256 `9e16bd05bd68c5504ff414ad64b53ce1e414cbc432c47d9005a8de068ed3acc7`. |
| Protected integration checks | PASS | Push and PR workflows each completed with 24 successful jobs, 3 skipped, 0 failed. Release publication and M3 evidence-assembly jobs were skipped; no release was published. |

The Quickstart run measured a cold Hub install at **64.24 seconds**, repeat
install at **7.60 seconds**, and three cluster connections at **7.52, 7.53,
and 7.54 seconds**. It performed actual browser OIDC login/logout and recovery
OTP step-up, rejected the unrelated CA and wrong Kubernetes context, observed
three distinct cluster UIDs with overlapping Pod and Service ranges, and
verified inventory from each cluster. Its test image builds recorded source
commit and manifest/config digests. This was an ephemeral exact-source build;
the journey explicitly reports no release signature or artifact-manifest
binding.

The same isolated journey verified the private routed Agent relay's DNS, TCP,
TLS hostname, client certificate, cluster mapping, and signed identity
acceptance; denied direct management API access; rejected a revoked mapping;
accepted a restored mapping; interrupted and restored the route; restarted the
relay; and observed fresh inventory advancing after recovery. The fixture uses
disposable Docker bridges and a filtered test router. It is not an external
customer-network, public-Internet relay, or production firewall qualification.

The run restarted the Hub API, PostgreSQL, and Agent and verified registrations
persisted and reconnected. Its `kind-registration` job exercised a PDB refusal
without cordoning, a subsequent authorized worker drain/recovery, Operator Pod
restart, and audit/replay behavior. The audit artifact matched **17 expected
ordered execution events**, returned **18 operation records including the
request**, found no duplicate event IDs or sequences, and verified all **33
organization audit records** with the canonical verifier. A repeated identical
request created no new operation or audit record; the organization export
digest was unchanged.

Agent renewal is implemented and covered by automated lifecycle tests. PR #92's
successful CI is [run 50997704598](https://github.com/kevin-phan-25/kordex/actions/runs/50997704598)
for source `1e5317ce06b7f5f9631edd0c8a6075e044f4e471`, including Go, PostgreSQL,
and Kind checks. These tests use controllable time and restart/retry fixtures;
they do **not** establish real elapsed 24-hour, 72-hour, or seven-day outage
soaks, nor do they restore the retained Mylab, AlmaLinux, or GCP fleet.

The exact-source CI run generated CycloneDX SBOM artifacts and source/config
bindings for its component builds. Trivy checks passed for the tested images.
The non-publishing Quickstart run is not a signed release bundle. A multi-
architecture runtime evaluation is presently available for PostgreSQL and
Ansible EE on AMD64 and ARM64; the KORDEX application-image release job was
skipped, so do not represent this as multi-architecture qualification of every
Community image. The current vulnerability-database identity and digest are
not recorded in the Quickstart artifact and must be included in the release
candidate evidence.

### Exact-source image inventory and attribution status

The five Community application SBOMs below were downloaded from the retained
PR #94 push run. Each SBOM and manifest identifies source
`9d50b6490b75195eda08a16c27c55659cd7825fd`; the listed config digest is not an
OCI release-manifest digest or a signature. License-field counts describe only
SBOM metadata presence. They do not establish a license, copyright notice, or
redistribution right. Counts are per image and include repeated packages
across images.

| Image | SBOM components | Components with license metadata | Image config digest | SBOM SHA-256 |
| --- | ---: | ---: | --- | --- |
| Agent | 75 | 6 | `sha256:3a605414cb364ec4b56524cf584c41d92f2a6851409a818a2b531e13f795e129` | `21be396233a78a1e880e5e4c979017138666dc85fd75d7b333200f07b3530d4f` |
| Agent relay | 10 | 6 | `sha256:386a40a7a39b2235638aad229e2939eaab44188927b04c7e369f4b20621b2b70` | `d63817aec77ec97278ff985d9a5e47c4940bebb521b204cacf96d4cc58de2670` |
| Control plane | 173 | 5 | `sha256:92cbc11fdc90afdea81969c0e440a3bf416f370b6b0772c8bafd3f97a536bb14` | `1b027e62425f77779f3a12e4f6cc47920df568334844cb9f56ccdc5083c613f2` |
| Dashboard | 47 | 45 | `sha256:34862d1838dc0c545a160aba5549909b8561b406ed4978c5fc8ad8f6be5b85a3` | `9e73565436a707713a215da30675bddbb88c4f9ad2357adf26d5d23b1e3fd8a5` |
| Operator | 94 | 5 | `sha256:382beaedbf9e8fd2cee1122cee7dc137d3ef0ad5c97907af8a9e79494f8d1b59` | `6d791d264445cc91236eafa10e0d4089040a4225011ff8a43e4ff082b91d7736` |

Across these SBOMs, 67 of 399 component records contain a license metadata
field. The remaining records require source-level attribution review; absence
of metadata is not evidence of a violation or permission. The Quickstart also
locks PostgreSQL, Keycloak, and the edge image, but this run did not retain
their corresponding exact-image SBOMs. Third-party notices and the complete
dependency/source/license-evidence inventory are therefore **OPEN**. The
Trivy logs show the vulnerability database was downloaded from
`mirror.gcr.io/aquasec/trivy-db:2` during the run on 2026-12-22, but do not
retain its immutable database digest; a release candidate must bind the
database identity and digest to each scan.

## Community Preview gates

| Gate | Status | Evidence or next action |
| --- | --- | --- |
| Integrated Community source and required CI | **PASS** | `develop` at merge commit `1d3f91bc2dbaf6db689259e40be42a488f629a84`; PR #94 workflows above. |
| Exact-source install, browser authentication, three-cluster enrollment, status, Doctor, repeat install, and uninstall | **PASS — disposable scope** | Measurements and artifact hash above. Customer or production installation is not implied. |
| Private routed mTLS, failure, revocation, reconnect, and fresh inventory | **PASS — isolated fixture scope** | Measurements and limitations above. Internet-facing relay remains disabled. |
| PDB-aware maintenance, Operator restart, ordered audit, and idempotent retry | **PASS — disposable Kind scope** | Evidence artifact/hash above. Other workload/storage distributions and host lifecycle are not inferred. |
| Agent renewal and extended outage behavior | **PARTIAL** | Automated tests pass; real elapsed multi-day soak and retained-cluster identity migration/recovery are not verified. |
| Current-source signed downloadable bundle, immutable image inventory, checksums, signatures, provenance, and platform qualification | **OPEN** | CI SBOMs and scans are not a release bundle. Build and verify a private non-publishing candidate from an approved exact source; qualify each claimed platform. Release publication remains off. |
| Dependency attribution and third-party notices | **OPEN** | Five app-image SBOMs and their exact-source digests are inventoried above. Resolve missing metadata against authoritative sources; obtain exact Quickstart supporting-image SBOMs; prepare and review notices. These SBOMs do not establish redistribution rights. |
| Public license and redistribution terms | **BLOCKED — owner decision** | The public repository has no `LICENSE` or `NOTICE` file. Select and approve Community terms and review redistribution obligations before any public download or publication. This decision is separate from technical work. |
| Independent customer installation rehearsal and production operations | **OPEN** | The CI journey is automated, not an independent customer-team rehearsal. HA, operational SLOs, external immutable audit retention, and production recovery remain unqualified. |
| M3 host lifecycle qualification | **SEPARATE — NOT COMPLETE** | The canonical dependency ledger has 25 entries, 23 open, and real-host matrix 0/22. The source records are `docs/m3-qualification-readiness.md` and `docs/m3-qualification-dependencies.json` (matrix SHA-256 `ba25ba7224b193e4de3d048fae1d4f027c3cca5626bb1734bf3a426d7807c9ad`). Keep host, kernel, Kubernetes-version, and provider upgrades disabled. |
| Enterprise source and artifact isolation | **PASS — repository boundary** | `commercial/enterprise` remains a separate private development track. Do not include its source, history, images, checkpoints, or credentials in Community artifacts. |

## Reproduction procedures

Run these only in the named disposable CI or test environment and against the
source SHA under review:

1. **Install and browser journey:** `.github/workflows/ci.yaml`, job `quickstart-customer-journey`; it creates one Hub and three independent Kind clusters, builds exact-source images without publishing, and runs `python3 tests/integration/quickstart_customer_journey.py`.
2. **PDB maintenance and audit:** `.github/workflows/ci.yaml`, job `kind-registration`; it runs `python3 tests/integration/maintenance_smoke.py` against disposable Kind and PostgreSQL, then retains sanitized audit evidence.
3. **Agent renewal:** run the Agent Go lifecycle tests and required PostgreSQL/Kind integration jobs from the exact source revision. Treat accelerated-time results as deterministic regression coverage, not elapsed multi-day uptime.
4. **Image scan and SBOM:** `.github/workflows/ci.yaml` component build and runtime evaluation jobs. Record the Trivy database identity, exact image digest, platform, SBOM digest, and source SHA with any new candidate; the current journey artifact does not contain the vulnerability database identity.
5. **Release candidate:** use the gated local or hosted release procedure only for an exact source and the matching signed release manifest. Do not publish or enable public package visibility until owner licensing approval and every applicable release gate is closed.

## Decisions and boundaries

- The owner has not authorized Community licensing or third-party
  redistribution terms in this checkpoint. Technical readiness does not imply
  that authorization.
- No Community Preview is publicly downloadable as of this checkpoint.
- M3 is not a prerequisite for an observe-only Preview, but its separate
  23-open-dependency, 0/22-row state remains unchanged. It is mandatory for the
  relevant host lifecycle claims.
- No retained cluster identities were changed for this qualification. The
  three-cluster evidence is disposable CI evidence, not acceptance of the
  retained 6+1+3 node fleet.
