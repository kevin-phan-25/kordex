# Kordex Community v0.7.0-rc.4

**Upgrade infrastructure. Not your risk.**

KORDEX means **Kubernetes Orchestrated Reliable Delegation with Enforced eXecution**.
Kordex is a vendor-neutral infrastructure lifecycle and fleet orchestration
platform. Its operating model combines centralized coordination, signed
maintenance authorization, independent local safety, and controlled execution.

## Candidate scope

This private release candidate packages the Community self-hosted management
hub, dashboard, agent, relay, and operator for Linux AMD64. Community provides
cluster and workload visibility, metrics, Kubernetes Events, bounded pod logs,
maintenance planning, and the supported ValidateOnly and worker drain/recovery
paths described in the installation and capability documentation.

The candidate manifest binds each component digest to its source and security
evidence. Artifacts remain private until technical acceptance and the required
owner approvals are complete.

## RC4 candidate changes

RC4 corrects source-free agent enrollment. The packaged Kustomize bundle now
contains `seed_agent_identity_secret.py`; both the guided cluster-connect
wizard and manual installation instructions create the agent's identity Secret
and seed its public empty-state compare-and-swap marker before starting the
agent. The helper uses an explicit Kubernetes context and refuses to overwrite
existing identity state. Observation-only enrollment continues to disable
maintenance authority.

RC3 clean-install testing found that the wizard did not run this helper, leaving
the agent unready. RC3 remains an immutable private candidate and is not
represented as passing onboarding. RC4 still requires exact-artifact runtime
verification of enrollment and the affected compatibility paths.

## Qualification limits

This release candidate is not formal M3 production qualification. It does not
claim universal Linux or Kubernetes lifecycle support, guaranteed zero downtime,
or production readiness for every distribution or provider. Host package,
reboot, and provider upgrade paths remain opt-in and unqualified. Use a
disposable or non-production environment for evaluation.

Kubernetes Events are best-effort observations and can be partial when the
collector limit is reached. Hard `DoNotSchedule` topology-spread workloads are
conservatively blocked before worker maintenance. Verify these behaviors for
the exact candidate artifacts before relying on them in an evaluation.
