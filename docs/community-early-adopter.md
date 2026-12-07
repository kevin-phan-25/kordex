# Community early-adopter testing

**KORDEX** means **Kubernetes Orchestrated Reliable Delegation with Enforced eXecution**.
Kordex is a vendor-neutral infrastructure lifecycle and fleet orchestration
platform built around centralized coordination, signed authorization,
independent local safety, and controlled execution.

Kordex Community RC2 artifacts are still being prepared and are not available
for public download. This guide is preparation for the tester program, not an
installation acceptance or authorization to install an unpublished build.
When artifacts are published, test them only in a disposable or non-production
environment; this release candidate is not formal production qualification.
Review permissions and safety behavior before granting maintenance authority.

## Suggested test path

1. Install the management hub and complete authenticated login.
2. Enroll a disposable Kubernetes cluster using the short-lived enrollment
   workflow.
3. Confirm cluster and node inventory freshness, then inspect workloads,
   metrics, Events, and bounded pod logs.
4. Review an ineligible maintenance target and confirm Kordex explains the
   blocker.
5. In a disposable cluster only, run ValidateOnly and an approved supported
   maintenance operation; verify workload recovery, node readiness, and audit
   evidence.
6. Report installation friction, inaccurate documentation, and safety concerns
   through the repository issue templates.

## Feedback template

- Kordex release or source revision:
- Kubernetes distribution and version:
- Linux distribution and version:
- Architecture:
- Installation method:
- Approximate cluster and node count:
- Time to first connected cluster:
- Installation outcome:
- Dashboard and troubleshooting experience:
- Maintenance planning and safety experience:
- Bugs or documentation issues:
- Missing capabilities:
- Enterprise capabilities you would evaluate (optional):

Do not submit kubeconfigs, tokens, passwords, private keys, customer data, or
unredacted diagnostic archives. Share only sanitized logs needed to reproduce
the issue. Feedback is optional; Kordex does not require telemetry.
