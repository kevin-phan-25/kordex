# Retire a Compromised Cluster Registration

Use this workflow when a cluster's Agent identity or recovery receipt signer is
compromised and the original registration cannot safely be reused. It retires
one Hub registration without deleting its cluster UID, recovery key, recovery
evidence, or audit history. A new registration is a separate cluster record
with new Agent and recovery keys; it does not inherit the retired record's
recovery authority or evidence.

Retirement is permanent. The existing Agent must first be revoked through the
normal cluster revocation endpoint. Stop the old Agent and Operator before
issuing replacement credentials. Do not edit database rows or reuse the old
Agent key, recovery signer, enrollment token, or Lease history.

## Two-person retirement

An organization administrator submits
`POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements`
with:

```json
{
  "expectedClusterUid": "<exact UID reported by the managed Kubernetes API>",
  "recoveryOperatorKeyId": "<64-character fingerprint of the pinned recovery public key>",
  "reason": "<incident reference and concise reason>"
}
```

The service checks the exact UID and key fingerprint, requires an existing
revoked Agent identity, and refuses retirement while an Agent identity, live
enrollment token, pending recovery, active operation, or nonterminal campaign
still uses the registration. The request is recorded as `PendingApproval`.

A different organization identity with the `approver` role (or a distinct
organization administrator) reviews the record at
`GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}`
and then either approves it with `POST .../{retirementID}/approve` and `{}` or
rejects it with `POST .../{retirementID}/reject` and a JSON `reason`. The service
rechecks all safety conditions at decision time. The initiator cannot approve
their own request. Approval permanently disables enrollment, Agent API access,
recovery authorization, and maintenance targeting for the retired registration.
The old row and its immutable authority material remain available for audit.

## Replacement registration

After approved retirement, create a new cluster registration through the normal
authenticated enrollment flow. Provision a new local recovery signer and pin
its public key for the new registration. Generate a new Agent identity and
single-use enrollment token. Confirm the new registration uses the live
Kubernetes cluster UID and has a different Hub cluster ID, Agent key ID, and
recovery signer fingerprint from the retired registration.

Verify that the old Agent credential is still rejected and that no old recovery
evidence or authority is returned for the new cluster ID. Retain both records
and the retirement audit event. Never reuse or disclose private key material in
logs, tickets, or command output.
