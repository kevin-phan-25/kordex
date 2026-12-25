# Public capability snapshot contract

[`product-status.json`](product-status.json) is the public machine-readable
snapshot for the Website and Operations Dashboard. It is descriptive data, not
an authorization source. The server, CLI, and local Operator remain authoritative
for permissions and execution gates.

The source-of-truth layers are:

1. `docs/production-upgrade-requirements.md` for upgrade capability and
   qualification decisions, including the M3 controller and host matrix it
   names.
2. `docs/community-capability-matrix.md` and the exact runtime evidence it cites
   for Community scope and scenario boundaries.
3. `product-status.json` as the public projection consumed by external clients.

The JSON records each state separately: source implementation, API surface,
CLI surface, Dashboard surface, feature gate, qualification, and release
authorization. `HISTORICAL_SCOPED_EVIDENCE` means the cited test passed only for
its recorded source and scenario. It does not transfer to the snapshot's source
revision. A blocked or disabled operation must not be rendered as actionable.

To update the snapshot, inspect the current source and exact evidence, change the
evidence revision and assessment date, update only the states supported by that
evidence, and run:

```sh
python3 scripts/validate_public_product_status.py
python3 -m unittest scripts.test_public_product_status -v
```

The validator checks required dimensions, evidence paths and revisions, the
current host-matrix digest, disabled-gate consistency, and release-authorization
consistency. It does not infer qualification from tests or merges, approve
redistribution, or validate legal conclusions. `snapshotApproval` remains
`PENDING_OWNER_REVIEW` until the owner approves that public snapshot. An
`APPROVED` value requires a decision reference, scope, date, and SHA-256 digest
of the owner's decision record. Each evidence revision must be an ancestor of
the declared snapshot revision, and each cited path must exist in that exact
Git tree. The CI job fetches full history only for these checks. Public release
authorization is a separate explicit decision and remains `NOT_AUTHORIZED` in
the current record.
