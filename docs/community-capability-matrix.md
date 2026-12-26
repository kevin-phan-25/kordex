# Community Preview capability matrix

This matrix describes the proposed Community Preview scope. It is not a general
availability, production-support, or universal-compatibility statement. A
capability marked **Runtime-qualified** passed only the named disposable
scenario. Verify the exact release artifacts and their support matrix before
using a capability.

The [public product-status snapshot](public/product-status.json) provides
separate implementation, API, CLI, Dashboard, gate, qualification, and release
authorization fields. Its current snapshot is pending owner review. This matrix
and the underlying evidence remain scoped to the exact revisions and scenarios
listed below; a later source merge does not carry qualification forward.

The authoritative evidence record is [Community Preview readiness](community-preview-readiness.md).

| Capability | Status | Evidence and supported boundary |
| --- | --- | --- |
| Packaged Quickstart install, OIDC login/logout, recovery OTP step-up, status, Doctor, repeat install, and uninstall | **Runtime-qualified (disposable CI)** | Three-cluster Kind journey on source `9d50b6490b75195eda08a16c27c55659cd7825fd`; actual cold install 64.24 seconds, cluster connects 7.52–7.54 seconds. No public release bundle is implied. |
| Inventory from independent clusters with overlapping Pod and Service CIDRs | **Runtime-qualified (disposable CI)** | One Hub, three distinct Kind clusters, fresh inventory, unique Kubernetes UIDs, overlapping ranges. This does not qualify customer routed networks generally or retained Mylab/Alma/GCP registrations. |
| Private routed Agent relay, per-cluster mTLS mapping, direct API denial, revocation, route interruption/reconnect, relay restart, and fresh inventory recovery | **Runtime-qualified (isolated routed fixture)** | The filtered Docker router and disposable relay verify DNS, TCP, TLS identity, client certificate mapping, identity acceptance, and recovery. This is not public-Internet relay or customer firewall qualification. |
| Hub API, PostgreSQL, and Agent restart recovery | **Runtime-qualified (disposable CI)** | Exact-source journey restarted each component and verified registration persistence and reconnect. It does not establish HA, failover objectives, or multi-day outage behavior. |
| Agent communication-identity renewal | **Implemented and CI-tested; extended outage qualification incomplete** | Renewal, rotation, expiry, retry, and restart behaviors have automated Go and PostgreSQL/Kind coverage. No real elapsed 24-hour, 72-hour, or seven-day shutdown soak is established by that evidence. |
| PDB-aware worker drain, local Operator safety, workload recovery, and uncordon | **Runtime-qualified (disposable Kind)** | The drill demonstrates a PDB refusal without cordoning, followed by an authorized worker drain and recovery. It does not qualify host package, kernel, reboot, or provider upgrades. |
| Ordered maintenance audit, full organization hash-chain verification, and idempotent retry | **Runtime-qualified (disposable Kind)** | 17 ordered execution events matched 17 phase records; 18 operation records including the request; all 33 organization records verified; retry left operation and audit exports unchanged. This does not prove independent immutable retention or production key custody. |
| Existing-Keycloak configuration upgrade for the tested recovery flow | **Runtime-qualified (disposable CI)** | The exact-source browser journey reconciled the existing test realm without resetting its user or OTP state. This is not a general KORDEX Hub version upgrade qualification. |
| PostgreSQL backup and isolated restore tooling | **Implemented; exact-candidate restore qualification incomplete** | Scripts validate archive checksums and migration history and refuse unsafe targets. Prior local PostgreSQL restore evidence is recorded separately; rerun against any release candidate's exact schema before relying on it. No PITR, production RPO/RTO, or HA claim. |
| Offline / air-gapped installation | **Implemented but unqualified** | Packaging and verification contracts have local tests. A full install with external egress denied has not passed the Community Preview customer journey. |
| Internet-facing Agent relay | **Disabled for Community Preview** | The routed fixture is private and disposable. Public exposure, abuse controls, tenant isolation under adversarial load, and external security review are not qualified. |
| Linux package, kernel, reboot, Kubernetes-version, and provider-specific upgrades | **Disabled** | Keep host and cluster upgrade capabilities unavailable until their own runtime qualification passes. M3 remains separate; its real-host matrix is 0/22. |
| HA, disaster recovery, quantified SLOs, and large-fleet scale claims | **Implemented in parts; not production-qualified** | Do not claim production availability, RTO/RPO, or supported fleet maxima without exact deployment evidence. |
| Enterprise governance, identity gateway, NMD exchange, and commercial-only integrations | **Unsupported in Community** | These remain in the private Enterprise track. Community authentication and fundamental safety controls remain available without those features. |

## Status definitions

- **Runtime-qualified**: the described test used a real runtime (browser,
  PostgreSQL, Kubernetes API, Operator, Agent, or relay) and passed for the
  stated scenario and source revision.
- **Implemented but unqualified**: source and/or focused automated tests exist,
  but the required packaged or runtime acceptance has not passed.
- **Unsupported**: Community does not provide the capability in the declared
  scope.
- **Disabled**: code or packaging may exist, but the capability must remain
  unavailable until its safety and runtime gates pass.

Do not infer another platform, network profile, architecture, or operation from
a neighboring row. See [Known limitations](community-known-limitations.md)
before evaluating KORDEX.
