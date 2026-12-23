# Community distribution evidence

The release packager validates compliance artifacts against the exact release
tag, Community source revision, distribution profile, component inventory, and
image digests. The validator is an engineering consistency check. It does not
determine license interpretation, grant redistribution rights, or replace legal
review and the protected publication approval.

## Required artifacts

The source checkout supplied to the release workflow must contain non-empty
`LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md` files, plus:

- `compliance/SPDX-INVENTORY.json` using SPDX 2.3 and bound to the release tag
  and full product source revision.
- `compliance/CORRESPONDING-SOURCE-MANIFEST.json` with exact component name,
  version, package URL, platform, profile, SPDX expression, delivered source
  archive path, and SHA-256 for each source-required component.
- `compliance/COMPLIANCE-EVIDENCE.json` binding the files above, the profile,
  release tag, source revision, application image identities, and profile-specific
  redistributed images.

Each corresponding-source path must be a bounded, readable tar or zip archive
with regular files and safe member paths. The package carries the validated
archives and records their checksums. This confirms that declared source
archives are present in the assembled package; it does not independently prove
upstream authorship or that a source offer satisfies a legal obligation.

The evidence records `OWNER_APPROVED`, an owner authorization reference, and an
SPDX expression for the exact root `LICENSE`. The expression must agree with first-party SPDX
component records. Third-party notice bindings must cover every in-scope
component version and platform recorded in the inventory. The artifact hashes
must match the files delivered in the package.

## Distribution profiles

- **A — Connected Quickstart:** KORDEX application images are distributed;
  Quickstart PostgreSQL, Keycloak, and edge images remain customer-pulled by
  digest. Application-image source obligations are validated for this profile.
- **B — Offline bundle:** KORDEX application and supporting images are
  distributed. The release must include verified OCI archives for every image
  and platform in `scripts/quickstart-images.lock.json`, with the locked index,
  platform-manifest, config, and SBOM identities. Partial supporting-image
  archives do not qualify as this profile.
- **C — Customer-managed dependencies:** KORDEX application images are
  distributed while customers operate PostgreSQL, OIDC, and TLS. The bundle
  must not describe customer-managed services as KORDEX-redistributed images.

All profiles use the same Hub, Agent, Operator, Dashboard, relay, and security
contracts. The profile changes dependency ownership and delivered artifacts,
not the platform implementation.

## Interpretation boundary

`APPROVED_FOR_DISTRIBUTION`, the owner authorization reference, license
expressions, notice bindings, and source rows are declarations supplied with a
candidate. Validation checks their format, exact content hashes, source/tag
binding, package scope, and image identity. It cannot establish that a human
actually approved a license, that redistribution is legally authorized, or that
the declared notices are legally sufficient. Those decisions remain external
release gates. No Community license is selected by this tooling.
