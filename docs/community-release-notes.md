# Kordex Community v0.7.0-rc.8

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

## RC8 candidate changes

RC8 packages the corrected PostgreSQL runtime-grant procedure. The release
bundle includes `tools/postgres-runtime-grants.sql`; it preserves required
runtime access while denying runtime deletion of audit history and audit chain
heads, and denies writes to security audit and migration history. The hub guide
now directs installers to this verified script and requires rerunning it after
each migration. RC7's broad example grant allowed audit-event deletion and is
superseded by this candidate. These changes require exact-candidate restore and
runtime-role qualification.

## RC7 candidate changes

RC7 connects bounded pod-log retrieval to the guided cluster onboarding flow as
an explicit opt-in. The generated install command grants only `get` access to
`pods` and `pods/log`; maintenance remains disabled and logs are not collected
automatically. Workload details show CPU and memory usage only when the sample
matches a fresh Metrics API observation, and label older samples as stale.
Signing-key provisioning now avoids leaving an unpaired private seed when the
public trust bundle cannot be created. These source changes still require exact
candidate and runtime qualification.

## RC6 candidate changes

RC6 adds a bounded dashboard logout fallback to the login page if the browser
does not complete the top-level logout redirect. Protected page content is removed
as logout starts. The exact RC6 artifact still requires private candidate
verification before this behavior is accepted for release.

## RC5 candidate changes

RC5 corrects an installer-command defect found during RC4 onboarding. The
cluster-connect wizard no longer overwrites a customer-supplied path to the
verified Kustomize bundle with its placeholder path. The existing source-free
agent identity seed helper and read-only enrollment remain included; the agent
starts with maintenance disabled. RC4 remains an immutable private candidate
and its generated command did not pass onboarding. RC5 still requires
exact-artifact runtime verification of enrollment and affected compatibility
paths.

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
