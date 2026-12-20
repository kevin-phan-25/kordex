# KORDEX product principles

This is the concise product direction for Community implementation. The
production acceptance contract is in
[`production-upgrade-requirements.md`](../../production-upgrade-requirements.md);
this file does not replace its test cases or qualification evidence.

## Keep the customer path simple

The customer path is install, connect a cluster, inspect current infrastructure,
assess maintenance, approve, execute, verify, recover, upgrade, and uninstall.
Use progressive defaults and guided workflows. Do not make customers configure
internal database rows, signing material, relay mappings, or raw API requests for
ordinary tasks.

Quickstart, production, and air-gapped deployments are profiles of one product.
Reuse the existing Kubernetes, Helm, Kustomize, PostgreSQL, OIDC, OCI, and
certificate interfaces. A profile may simplify setup, but must retain the same
authorization and local safety rules.

## KORDEX coordinates; local systems enforce

KORDEX coordinates inventory, risk assessment, policy, approvals, signed
authorization, reservations, fencing, recovery, audit, and evidence. Existing
systems may supply observations or perform a specifically authorized action;
they do not bypass KORDEX authorization or the local Operator's final veto.

Prefer small typed integrations in existing services. Discover read-only with
least privilege by default. Add a dependency or service only when a demonstrated
customer requirement cannot be met more simply with existing components.

## Be explicit about evidence and limits

Freshness and source matter. Missing, stale, partial, or unavailable observations
remain unknown; they are never represented as measured zero or healthy state.
Detection is not proof that a workload can be safely disrupted. Unsupported
operations fail closed with the affected resource, reason, required evidence,
and next safe action.

Label implementation, automated tests, runtime demonstrations, and production
qualification separately. Bind qualification evidence to the exact source,
artifact, environment, procedure, and result. Measure scale and customer value;
do not claim either from design targets or simulations alone.

## Preserve vendor and deployment choice

KORDEX core must not require a specific cloud, Kubernetes provider, identity
service, hosted licensing service, or public internet connection. Keep provider
features behind explicit adapters. Verify offline installation and local safety
where those are within the declared supported scope.

Community must retain essential authentication, authorization, recovery,
visibility, and maintenance safety. Unknown or unsupported capabilities are
identified accurately in the product and its documentation.

## Work selection

Prioritize changes that reduce customer effort, improve safety or reliability,
or close a named acceptance requirement. Keep speculative integrations and
unmeasured scale work out of release-critical changes.
