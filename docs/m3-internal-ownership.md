# M3 internal ownership and remaining decisions

The initial M3 qualification environment is a Kordex-owned disposable lab,
not a third-party customer deployment. Kordex owns the inputs and operations
listed in the current manifest. The machine-readable ledger
[`m3-internal-ownership-reclassification-v1.json`](m3-internal-ownership-reclassification-v1.json)
preserves every prior owner/classification label, its replacement, unchanged
status, third-party source where applicable, and the rationale.

The manifest's `customerId`, `customer-inputs.json`, and historical
`customer-artifact-inputs.*` names remain for schema and CLI compatibility.
They do not assign ownership to a customer. The initial lab must keep separate
company identities for the security custodian, artifact signer, collector,
independent reviewer, plan reviewer, and apply approver wherever the trust
policy requires separation. No identity is designated by this document.

## Responsibility classes

- `company-artifact`: Kordex must acquire, build, approve, or archive the
  actual lab artifact and its verification evidence.
- `company-capability`: the internal reference service or adapter must be
  selected/implemented and pass its real backend conformance suite.
- `company-decision`: an authorized Kordex owner must choose a policy or
  designate a role; documentation alone does not satisfy it.
- `company-operation`: a Kordex operator must perform the bound operational
  action and retain evidence.
- `company-approval`: an authorized Kordex approver must sign the exact scope.
- `independent-review`: a separate authorized human must review and sign; the
  implementation or artifact owner cannot self-approve.
- `real-host-execution` and `evidence-acceptance`: actual qualification and
  independent acceptance stages remain distinct.

The reclassification changes accountability only. It does not change any
input, dependency, or scenario status. All 47 inputs remain `NOT PROVIDED`;
the two locally verified dependencies remain locally verified; the 23 open
dependencies remain open; all 22 qualification rows remain `NOT RUN`.

## Company decisions required

1. Designate the security custodian, KIQT root authority, artifact/release
   signer, collector, and distinct independent reviewers through the approved
   company process. Do not send private keys in an intake package.
2. Choose the internal trust-state backend and replay-registry implementation,
   authentication boundary, persistence guarantees, and operating owner. The
   repository currently contains client contracts and conformance harnesses,
   but no internal reference service/adapter package for either backend.
3. Assign image, Debian mirror, RHEL subscription/repository, K3s release, and
   six-image build owners. Confirm the exact approved Debian 13.8 image and
   genuine RHEL 9.8+ image/package policy from signed source evidence.
4. Confirm current budget headroom, trial expiry, RHEL licensing treatment,
   and upper bounds for disks, snapshots, traffic, logs, retries, and retention
   under the $300 ceiling.
5. Approve the private network, registry/mirror, PKI, evidence custody, fault
   limits, maintenance window, and separate plan/apply authorizations.

The GCP project owner identity `kphan25@gmail.com` was previously established
with `roles/owner`; this does not substitute for current project, budget,
network, plan, or apply evidence. No new GCP review or mutation is performed
by this ownership correction.

## Genuine third-party sources

Third parties supply source facts or commercial service evidence; Kordex still
owns the qualification decision and signed approval:

- Debian Project release, package, and repository metadata.
- Google Cloud image catalog, IAM/quota/service facts, billing and credit
  records, and any selected managed registry service.
- Red Hat subscription, RHEL image/repository entitlement, and EUS/PAYG
  licensing facts (including Google Cloud RHUI where selected).
- SUSE/Rancher K3s release artifacts and their upstream provenance.
- Upstream base-image sources named by the actual six-component build
  provenance; no base image is approved by this list.

## Trust adapter and replay implementation finding

The production loader, root-authorized bootstrap validator, adapter pinning,
and conformance runners are present. The adapter executes in-process with the
runner's privileges; it is part of the trusted computing base and is not
process-isolated. No code defect has been established in the loader that would
prevent a correctly root-pinned package from running. No real package,
root-signed bootstrap, backend, conformance output, or independent acceptance
record has been delivered.

The immediate blocker is an unimplemented internal reference adapter/backend
and replay-registry service, plus the company decision selecting their
architecture and runtime. Existing fixtures and unit tests verify contracts
only; they are not service conformance evidence. After implementation and
protected installation, Kordex must run the actual pinned adapter against an
isolated backend namespace, preserve signed receipts/audit output, and obtain
independent review. The first executable owner action is the company decision
and role designation in items 1–2 above; there is no safe code-only substitute
for those choices.
