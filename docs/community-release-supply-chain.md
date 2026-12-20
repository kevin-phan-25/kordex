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

## Dedicated Community release-candidate workflow

`.github/workflows/community-rc-release.yaml` has two separate manual modes.
Both require `source_commit` to be a full immutable commit SHA. Preflight checks
that the checked-out source matches that SHA and that it is reachable from the
public `develop` branch.

For non-publishing validation, dispatch from `develop` with:

- `source_commit`: the exact 40-character lowercase SHA to evaluate.
- `publish_images`: `false`.
- `confirm_public_visibility`: `false`.

The workflow builds the five Community images as local Linux AMD64 OCI archives,
scans each exact archive for HIGH and CRITICAL vulnerabilities, validates its
CycloneDX SBOM, and records the source SHA and image digest in the run summary.
This mode has read-only repository permissions. It does not upload or retain
archives, publish to GHCR, create signatures or attestations, assemble a release
package, or produce release evidence. Its results are validation logs only.

The public RC8 path is restricted to a dispatch from `main` with
`release_tag=v0.7.0-rc.8`, `source_commit=1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4`,
`publish_images=true`, and `confirm_public_visibility=true`. The release helper
checks the frozen tag-to-SHA mapping; a different SHA or tag is rejected. Public
candidate staging and image publication also require the protected
`community-release-publication` environment. The main path validates all five
local OCI archives, their scans and SBOMs, and their source-to-digest statements;
it verifies the Cosign signature and GitHub attestations before candidate
staging. The aggregate check requires exactly five validated candidates before
the publication job can run.

For each image, publication checks package visibility, refuses to overwrite a
different existing digest, then verifies the registry digest and scans and
attests the exact registry object. If GitHub does not report the package as
public after publication, the workflow stops; an owner must set the package's
visibility in GitHub settings and retry. The digest-pinned installer is
assembled only after all five image publication jobs succeed. This workflow
publishes run-specific GHCR candidate tags; it does not create a SemVer Git tag
or GitHub Release. No release is claimed here: the workflow must be explicitly
dispatched with the required inputs and gates, and a successful dispatch alone
does not establish that a release is publicly available.
