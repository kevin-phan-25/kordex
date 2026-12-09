# Community installation removal

This procedure removes Kordex workloads without discarding unresolved
maintenance or registration-recovery evidence. Follow the candidate's
deployment-specific instructions; Helm and Kustomize do not own the same
resource set.

## Before removal

1. Stop creating or dispatching maintenance campaigns.
2. Wait for every operation to reach an acknowledged terminal state. Confirm
   reservations are released, recovery evidence is synchronized, and no node
   has a Kordex-owned cordon. A `Failed`, `Blocked`, or `RecoveryRequired`
   operation is not proof of safe completion. If state is uncertain, stop and
   follow the recovery procedure; do not force-remove finalizers, patch a Lease,
   or delete operation records.
3. Export the audit and recovery records required by the site's retention
   policy. Retain the database and signing-key recovery material until the
   customer has verified the export and approved their retention action.

## Managed-cluster components

For Helm, follow the operator removal order in the candidate's `INSTALLATION.md`
and the in-bundle operator instructions: stop the agent, confirm quiescence,
and complete all local recovery, or verify that none is required, **before**
removing the operator. Only then remove the remaining agent components. The operator chart preserves
the fail-closed registration-recovery webhook configuration and
`kordex-hub-connection` Lease. Do not remove either while an agent or recovery
workflow still depends on them. The Helm chart's explicit retained
`kordex-registration-recovery` CRD cleanup is a separate, final administrator
action after recovery evidence has been retained.

For Kustomize, stop the agent Deployment first and use the reviewed manifests
to remove only the Kordex-owned workloads and bindings. Do not delete the
entire rendered bundle as a shortcut. In particular, do not delete the
registration-recovery or NodeMaintenance CRDs, the connection Lease, or the
fail-closed webhook configuration until their recovery and retention
requirements have been reviewed. Do not remove customer namespaces, Secrets,
NetworkPolicies, or shared certificate resources unless the customer created
them solely for Kordex and explicitly selected them for removal.

## Self-hosted hub

Stop campaign dispatch, verify the managed-cluster components are quiescent,
and remove only the hub Deployments, Services, Jobs, and Kordex-owned bindings
using the installation's chosen Helm or Kustomize procedure. Retain or dispose
of PostgreSQL data, audit evidence, private signing keys, OIDC clients, TLS
Secrets, and customer-managed ingress through the site's retention and secret
rotation process. Do not remove external databases, identity providers,
certificate issuers, or registries as part of Kordex removal.

After removal, verify no Kordex workload remains, no node is unintentionally
cordoned, no maintenance reservation is active, admission behavior remains
fail-closed for any retained agent, and no unrelated customer resource was
changed. Record retained CRDs, Leases, webhook configuration, and data with the
operator responsible for their later retirement.
