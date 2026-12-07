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

The Community-only workflow at .github/workflows/community-rc-release.yaml builds
five linux/amd64 images for v0.7.0-rc.2 from frozen product revision
819fd573a8438f6cd90322961f16781f2b12e2e7: control-plane, dashboard, agent,
agent-relay, and operator. It checks out the reviewed workflow from main and the
product source by immutable commit SHA. It does not require a product tag and
does not create a GitHub Release. The M3 workflow is unchanged.

The validation matrix builds local OCI archives and does not log in to GHCR or
grant the build job package-write permission. Trivy scans each exact archive,
generates its CycloneDX SBOM, and the pinned validator checks the SBOM schema.
The job derives the OCI manifest digest from the archive, creates GitHub SLSA
provenance and SBOM attestations without pushing them to a registry, and adds a
source-material attestation binding the image digest to the frozen product
commit, component Dockerfile, and archive checksum. Cosign keylessly signs the
candidate digest statement. Cosign verifies the expected main workflow identity
and verifies each local GitHub attestation bundle against that exact image
digest. All five matrix jobs must succeed and the aggregate job rejects missing
or duplicate components before publication can begin.

Publication defaults to off. To create trusted CI candidate evidence without
publishing GHCR images, dispatch this workflow from main with publish_images=false
and confirm_public_visibility=false. The build output is retained as Actions
workflow artifacts. The local developer RC2 archives are separate evidence and
are not substituted for these CI builds.

When publication is later authorized, a separate job waits for all five
validations and the protected community-release-publication environment. That
job pushes the already-scanned OCI archives with digest preservation, checks the
registry digest, scans and generates a new SBOM for the exact registry digest,
creates attestations for that final digest, and signs and verifies the registry
image with Cosign. A digest rewrite therefore triggers validation and
attestation of the rewritten object before it can be accepted. The final
installer manifest is assembled only after every image publication job succeeds;
incomplete matrix publication cannot produce a release installer. Run-specific
candidate tags are immutable by convention and a retry refuses to replace a tag
that points at different content. No SemVer Git tag is created by this workflow.

GHCR package visibility is checked before and after publication. A pre-existing
private package is rejected. A missing first-release package can be created
privately by GHCR, after which the postcondition fails closed until an
administrator deliberately makes that package public. For such a package, open
the repository Packages tab, select kordex-{component}, choose Package
settings, Change visibility, Public, and confirm. GitHub restricts changing a
public package back to private, so do this only after the owner's publication
decision. The workflow never silently changes visibility. If only some
components become publicly visible after a GHCR/API failure, the workflow fails
and does not assemble the digest-pinned installer; the already-published images
have passed the full prepublication checks.

The protected environment must retain an owner-required reviewer, permit
solo-owner approval, and disable administrator bypass. The workflow ref is main;
no tag-based deployment rule is needed. The Cosign identity is
https://github.com/kevin-phan-25/kordex/.github/workflows/community-rc-release.yaml@refs/heads/main.
The exact product source ref recorded in release evidence is
commit:819fd573a8438f6cd90322961f16781f2b12e2e7; it is not claimed to be a tag
that has not been created.

The five historical local RC2 AMD64 archives and their clean scan evidence
remain preserved outside the package. They are not signed or trusted CI builds
and are not interchangeable with the new CI digests. A CI workflow run, GHCR
publication, public Git tag, GitHub Release, and website deployment have not
occurred. The local RC1 package and its evidence remain unchanged.
