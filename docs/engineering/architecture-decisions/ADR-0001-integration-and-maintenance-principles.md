# ADR-0001: Simple integrations preserve Kordex maintenance authority

- Status: Accepted product direction; staged implementation.
- Date: 2026-12-09.
- Scope: KORDEX product architecture.
- Related contracts: [`production-upgrade-requirements.md`](../../production-upgrade-requirements.md)
  and [`product-principles.md`](../product-principles.md).

## Context

Kordex must coordinate safe maintenance across heterogeneous, often air-gapped
fleets while remaining simple for customers. Mature open-source systems already
provide identity, monitoring, policy, fleet context, storage, GitOps, and host
execution capabilities. Duplicating them increases operational burden and risks
creating competing authorities. At the same time, maintenance depends on fresh,
trusted evidence and must remain safe when integrations fail.

## Decision

Keep Kordex as the authority for inventory, maintenance plans and risk, policy,
independent approval, signed authorization, reservations/fencing/recovery,
execution coordination, local operator enforcement/veto, audit, and evidence.
Integrate existing systems through small typed/versioned adapters in current
services where possible. Discover read-only by default, request least privilege,
and enable execution only through explicit supported authorization. Do not clone
Kubernetes, fleet schedulers, monitoring, identity providers, GitOps, or
provisioners; do not add a service or dependency without demonstrated benefit.

Each adapter documents version, permission, data freshness, health, failure,
security, resource cost, test, upgrade, and offline contracts. Missing optional
information degrades its feature only; missing/stale required safety evidence
blocks the affected operation. Third-party policy or health never overrides
Kordex approval or local veto. Recommendations are explainable and are not
authorization. AI is non-authoritative and never needed for core operation.

Keep one installation/configuration architecture with quickstart, production,
and air-gapped profiles; preserve Helm and Kustomize, external customer
infrastructure, offline verification, and safe defaults. Keep essential
identity, recovery, and safety available in the Community product.

## Consequences

- The customer-facing workflow stays progressive and simple while internal
  planning remains evidence-based, deterministic, and fail-closed.
- Integrations are optional and qualified incrementally; detection is not proof
  of safety, and unsupported capabilities remain clearly labeled.
- Scale claims require measurement; observation is bounded and freshness-aware.
- Implementation, automated testing, runtime demonstration, and production
  qualification remain distinct evidence levels. Current release remediation
  takes precedence over roadmap work, and no future integration changes an
  immutable candidate.
- Licensing, publication, external infrastructure, and budget boundaries remain
  subject to their existing owner approvals.

## Revisit criteria

Revisit only on demonstrated customer need, a measured reliability/security
problem, an upstream compatibility change, or qualification evidence showing
that the chosen integration boundary cannot meet a stated acceptance contract.
