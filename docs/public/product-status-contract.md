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
python3 -m unittest scripts.test_product_status_contract -v
```

The validator checks required dimensions, evidence paths, source revisions and
content digests, the current host-matrix digest, disabled-gate consistency, and
known qualification states. It rejects duplicate JSON keys so parsers cannot
disagree about a capability value. Each evidence revision must be an ancestor
of the declared snapshot revision, and each cited regular-file blob and SHA-256
must match that exact Git tree. The CI job fetches full history only for these
checks. A digest proves which bytes are cited; it does not prove that the
evidence is sufficient or that a human approved it.

This schema currently supports only `PENDING_OWNER_REVIEW` and
`NOT_AUTHORIZED`. The repository has no machine-verifiable owner-decision
input, so the validator deliberately rejects hand-authored `APPROVED` or
`AUTHORIZED` claims, even when accompanied by a reference and digest. An owner
decision must be established through its approved review/release process; any
future machine-readable approval state needs a separately reviewed,
verifiable trust contract. The snapshot remains descriptive data, never an
authorization mechanism. Validation does not infer qualification from tests
or merges, approve redistribution, or validate legal conclusions.
