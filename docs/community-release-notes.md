# Kordex Community v0.7.0-rc.3

**Upgrade infrastructure. Not your risk.**

KORDEX means **Kubernetes Orchestrated Reliable Delegation with Enforced eXecution**.
Kordex is a vendor-neutral infrastructure lifecycle and fleet orchestration
platform. Its operating model combines centralized coordination, signed
maintenance authorization, independent local safety, and controlled execution.

## Candidate scope

This release candidate packages the Community self-hosted management hub,
dashboard, agent, relay, and operator for Linux AMD64. Community provides
cluster and workload visibility, metrics, Kubernetes Events, bounded pod logs,
maintenance planning, and the supported ValidateOnly and worker drain/recovery
paths described in the installation and capability documentation.

The verified candidate manifest binds each component digest to its source and
security evidence. Artifacts remain unpublished until security and runtime
acceptance is complete and the owner approves publication.

## RC3 candidate changes

RC3 adds a source-free Linux/amd64 key-generation utility to the private
installer bundle and a digest-pinned, one-shot bootstrap Job for creating the
first organization and its initial OIDC administrator. Bootstrap requires an
explicit empty-database confirmation, commits organization and membership
records atomically, records both in the audit chain, and refuses to run after
an organization exists. It has no HTTP listener and does not enable the
development bootstrap bearer.

These changes address the RC2 first-login blocker found during private
installation. They still require exact-RC3 clean-install and onboarding
acceptance. No release qualification is inferred from implementation or a
database integration test alone.

## Qualification limits

This release candidate is not formal M3 production qualification. It does not
claim universal Linux or Kubernetes lifecycle support, guaranteed zero downtime,
or production readiness for every distribution or provider. Host package,
reboot, and provider upgrade paths remain opt-in and unqualified. Use a
disposable or non-production environment for evaluation.

Kubernetes Events are a best-effort observation. The preceding private
candidate delivered a generated 251-event batch through pagination with fresh
observations; the configured collector limit means larger batches can be
partial. Recheck this behavior against the exact RC3 artifact set before
release. Hard `DoNotSchedule` topology-spread workloads are conservatively
blocked before worker maintenance; confirm the guard against the exact RC3
artifact set as well.
