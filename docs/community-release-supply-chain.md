# Community release supply-chain verification

Kordex's existing release path is in `.github/workflows/ci.yaml`. The
`release-images` job is a manually dispatched, explicitly gated workflow. It
builds and pushes release images, records Buildx provenance, generates and
validates CycloneDX SBOMs, creates GitHub provenance and SBOM attestations, then
keylessly signs each exact image digest with Cosign using GitHub Actions OIDC.
It refuses to overwrite an existing release image tag and promotes the verified
digest only after the scan and attestations succeed. It requires an exact
`vMAJOR.MINOR.PATCH` tag and `publish_images: true`.

## Verify a published image

Use the digest from the release evidence, not a mutable tag:

```sh
IMAGE=ghcr.io/kevin-phan-25/kordex-agent
DIGEST=sha256:<release-manifest-digest>
TAG=v<major>.<minor>.<patch>

cosign verify \
  --certificate-identity "https://github.com/kevin-phan-25/kordex/.github/workflows/ci.yaml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${IMAGE}@${DIGEST}"

gh attestation verify "oci://${IMAGE}@${DIGEST}" \
  --repo kevin-phan-25/kordex \
  --signer-workflow github.com/kevin-phan-25/kordex/.github/workflows/ci.yaml \
  --source-digest <full-source-commit>
```

The Cosign check verifies the keyless signature identity and exact digest. The
GitHub CLI check verifies the SLSA provenance attestation and expected source
commit. Use the GitHub CLI's `--predicate-type` option when verifying a
non-provenance attestation such as the CycloneDX SBOM attestation. For a
negative check, substitute either a different image digest or an unauthorized
workflow identity; verification must exit nonzero.

For a downloaded SBOM, verify its recorded checksum and schema before using it:

```sh
cd <security-evidence-directory>
sha256sum -c sboms/SHA256SUMS
python3 scripts/validate_image_sbom.py sboms/agent.cdx.json
```

Compare the SBOM's `metadata.component` properties and the security manifest's
`image.manifestDigest` to the image digest being evaluated. An SBOM checksum
proves file integrity; it does not prove who built or signed the image.

## Previous Community RC1 local artifact status

The accepted `cc131ab1b7a368457a3f328ba9675e29842e9722` RC1 package contains
five `linux/amd64` OCI image archives. Their archive descriptors match the
package's recorded manifest digests. Supplementary CycloneDX SBOMs and a
machine-readable security manifest are stored outside the accepted package at
`~/.local/state/kordex/release-candidates/community-cc131ab-rc1-security/`.
The inventories include distro packages, Go module metadata embedded in the
Go binaries, and the dashboard's Node package inventory, as available to Trivy
from the packaged image contents.

Those local images have no verified Cosign signatures or trusted build
provenance. Source labels, archive checksums, and successful installation do
not replace attestations. The existing release workflow builds fresh
multi-architecture images and publishes them to GHCR, so it will produce new
digests. Signing and provenance for those digests require an authorized
workflow dispatch; the new digests would need to be distributed and accepted
as their own artifacts. The local RC1 package remains unchanged and must not be
described as signed or provenance-verified.

Do not reuse Kordex maintenance signing keys for release artifacts. The
release workflow's ephemeral GitHub OIDC identity is a separate trust domain
and does not require a long-lived release signing secret.

Reference command documentation: [GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify)
and [Sigstore Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/).

## Dedicated Community RC2 workflow

`.github/workflows/community-rc-release.yaml` is the Community-only path for
`v0.7.0-rc.2` at current Community product source
`819fd573a8438f6cd90322961f16781f2b12e2e7`. The earlier local RC1 remains
intact, but it predates the current main revision's configurable node pressure
alerts. It builds
only the five Community images for `linux/amd64`; the M3 workflow remains
unchanged. The workflow validates the exact Git tag and source commit, scans
and attests the image digests, verifies the Cosign identity and both
attestation types, then creates Helm charts and a Kustomize installer pinned
to the resulting GHCR digests. It does not create a GitHub Release.

Publication inputs default to false. The publishing job additionally requires
the `community-release-publication` GitHub Environment to have an authorized
required reviewer, plus explicit confirmation that GHCR visibility must be
public. The environment was configured for the earlier RC with
`kevin-phan-25` as the required reviewer, self-review allowed for this
solo-owner approval, and admin bypass disabled. Its deployment-tag rule must
be updated to allow `v0.7.0-rc.2` before dispatch. GHCR
visibility is checked before candidate push when a package exists and checked
again before release-tag promotion. A failed or unverifiable check stops
promotion.

GHCR's first publication for a personal account defaults to private. If one of
the five packages does not yet exist, the first explicitly approved run can
create its run-specific candidate package privately, then stops at the
visibility check. The owner must open the repository's **Packages** tab, open
each created `kordex-{component}` package, choose **Package settings → Change
visibility → Public**, and confirm. GitHub does not allow a public package to
be made private again, so this is a separate deliberate owner decision. After
all five packages are public, rerun the publishing dispatch; the workflow
rechecks each package before promoting any release tag. If that irreversible
publication choice is not approved, do not rerun with publication enabled.

The workflow and RC2 contract must first be merged to the default branch
(`main`); current `develop` contains the release tooling but `main` does not.
For a manual run, choose the release tag as the workflow ref. GitHub requires the
workflow file on the default branch; `github.workflow_sha` identifies that
workflow revision, while `GITHUB_SHA` and the separate `release-source`
checkout are checked against the fixed product SHA above. Thus release
tooling can be newer than the product source without retagging or modifying the
accepted product commit. The RC2 tag and workflow dispatch have not been
created or run. Run preflight with both publication inputs false; publish only
after the protected environment approval and explicit public-visibility
confirmation. This workflow publishes new image digests; it does not reuse the
locally accepted RC1 digests. The resulting installer manifest, charts,
Kustomize archive, SBOMs, and SHA256SUMS are retained as a workflow artifact.
The local RC1 package remains unchanged.

This is partial supply-chain evidence for production-upgrade requirement
UPG-19; it is not M3 qualification or a production-readiness claim.
