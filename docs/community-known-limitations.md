# Community Preview known limitations

This list describes the current Community Preview candidate scope as of
2026-12-22. It must be checked against the exact release source and artifacts
before any evaluation. See the [capability matrix](community-capability-matrix.md)
and [readiness checkpoint](community-preview-readiness.md).

- No Community artifact is currently authorized for public download. The public
  repository has no `LICENSE` or `NOTICE`; the owner's licensing and
  redistribution decisions remain outstanding.
- CI proves a disposable one-Hub/three-Kind-cluster journey, including
  overlapping Pod and Service CIDRs and an isolated routed mTLS relay. It does
  not prove the retained Mylab, AlmaLinux, or GCP fleet, nor a customer's real
  routed network or public-Internet relay.
- The tested Quickstart local images are exact-source CI builds, not a signed
  release bundle. The journey artifact records no release signature or
  signed-artifact binding. A hosted SBOM and a clean scan do not replace signed
  release provenance or redistribution rights.
- Multi-architecture runtime evaluation currently covers PostgreSQL and
  Ansible EE on AMD64 and ARM64. Do not claim every Community image has been
  runtime-qualified on both architectures from those checks alone.
- Agent renewal has accelerated-time and restart/retry CI coverage. A real
  elapsed 24-hour, 72-hour, or seven-day shutdown soak is not established.
- PDB-aware maintenance and audit integrity passed a disposable Kind drill.
  Production workload combinations, storage systems, applications, failure
  domains, and fleet-wide concurrency are not generally qualified.
- Community Hub, Agent, Operator, and database in-place upgrades and rollback
  are not generally qualified. A Keycloak recovery-flow upgrade regression is
  narrower evidence. Do not infer schema rollback from Helm rollback.
- PostgreSQL backup/restore tooling does not provide PITR, HA, or a measured
  service RPO/RTO. Full Hub restore including signing identity, OIDC, ingress,
  secrets, and cluster trust has not been accepted as a single procedure.
- Host package updates, kernel updates, reboots, Kubernetes-version upgrades,
  and provider-native upgrades are disabled pending their own runtime evidence.
  M3 remains **0/22 real-host rows** with **23 open dependencies**.
- SELinux/FIPS/OpenShift restricted profiles, formal certifications, external
  immutable audit retention, independent penetration testing, production
  support commitments, and large-fleet production scale remain unqualified.
- Dashboard login, logout, OTP step-up, enrollment, status, Doctor, and
  recovery-related browser paths have exact-source CI coverage. Independent
  accessibility review and customer-team usability testing remain open.

Use a disposable or non-production environment. Keep observe-only mode as the
default, and do not enable actions that the exact release capability matrix
marks disabled or unqualified.
