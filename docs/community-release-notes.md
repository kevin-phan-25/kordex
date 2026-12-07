# Kordex Community v0.7.0-rc.2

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

The release candidate is built from source revision
`819fd573a8438f6cd90322961f16781f2b12e2e7`. Artifacts remain unpublished until
security and runtime acceptance is complete and the owner approves publication.

## Qualification limits

This release candidate is not formal M3 production qualification. It does not
claim universal Linux or Kubernetes lifecycle support, guaranteed zero downtime,
or production readiness for every distribution or provider. Host package,
reboot, and provider upgrade paths remain opt-in and unqualified. Use a
disposable or non-production environment for evaluation.
