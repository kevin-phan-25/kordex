# Private local Community candidate build

This procedure creates a private, Linux/amd64 Community candidate on the
qualification workstation. It stores all archives and installer files under
`~/.local/state/kordex/private-candidates/`. It does not use GitHub Actions
artifacts, a registry, GCP, or Enterprise source.

The current private candidate is `v0.7.0-rc.16`, bound to product source
`e608d924f3b1ad26030f41cc65dbb9a33f060f2d`. The release tool records its own
revision separately; the candidate manifest and image provenance must continue
to name the exact product source even when packaging tooling is newer. Keep
those revisions distinct in the evidence.

## Install the pinned local tools

From a clean checkout of the protected release tooling:

```sh
bash scripts/acquire_community_local_tools.sh
```

The tool lock records the supported versions and checksums. The acquisition
script verifies downloaded archive checksums and the Cosign release. The five
application Dockerfiles continue to use digest-pinned base images and the
`verify_container_base_lock.py` gate.

## Create a separate local candidate signer

Keep this key distinct from maintenance signing keys, audit signing keys, and
any production release identity. Store the private key and password outside the
repository, with owner-only permissions. The public key is included in the
private candidate bundle for independent verification.

```sh
umask 077
mkdir -p ~/.local/state/kordex/private-candidates/signing
python3 scripts/init_community_local_candidate_signer.py
```

The helper creates a random password and a distinct Cosign key pair in owner-only
local state, refuses to replace an existing identity, and prints only the
public-key SHA-256 fingerprint. Record that fingerprint in the qualification
ledger. Never copy the private key or password into a candidate bundle.

## Build and verify once

Run this only after the local-candidate contract tests pass on the integrated
packaging-tool revision. `SUPPORT_IMAGE_EVIDENCE` must point to owner-private
scan evidence for the exact images in the product source lock. The packager
checks both platform SBOMs for each image against the locked index and platform
manifest digests. A private candidate records failed vulnerability policy
results for review; public packaging rejects those results.

```sh
export PATH="$HOME/.local/state/kordex/private-candidates/tools/bin:$PATH"
OUTPUT="$HOME/.local/state/kordex/private-candidates/v0.7.0-rc.16-e608d92-$(date -u +%Y%m%dT%H%M%SZ)"
"$HOME/.local/state/kordex/private-candidates/tools/venv/bin/python" \
  scripts/build_community_local_candidate.py \
  --release-tag v0.7.0-rc.16 \
  --source-commit e608d924f3b1ad26030f41cc65dbb9a33f060f2d \
  --source-root "$PWD" \
  --output "$OUTPUT" \
  --signing-key "$HOME/.local/state/kordex/private-candidates/signing/community-local-candidate.key" \
  --signing-public-key "$HOME/.local/state/kordex/private-candidates/signing/community-local-candidate.pub" \
  --password-file "$HOME/.local/state/kordex/private-candidates/signing/community-local-candidate.password" \
  --support-image-evidence-dir "$SUPPORT_IMAGE_EVIDENCE"
```

The build creates five OCI archives locally and derives each digest from its OCI
manifest. For scanning, it securely extracts each archive into a private OCI
layout directory because the pinned Trivy version accepts a layout directory,
not an archive file. It validates each scan report against the original
archive's image digest, validates the CycloneDX SBOM against the pinned schema,
signs and verifies the image archive and source statement, and signs and
verifies local in-toto provenance and the SBOM attestation. It then assembles
the digest-pinned installer, signs `release-manifest.json`, and checks
`SHA256SUMS`. The signed manifest includes the six supporting-image SBOMs,
platform manifest digests, scan database identity and sanitized findings.
Provenance names Buildah as the builder, records the host/tooling
environment, exact product commit, pinned base-image materials, and local OCI
archive method. It explicitly records that the candidate has no GitHub OIDC
attestation.

Each build uses a new timestamped output directory. Never reuse an existing
attempt directory; failed attempts and their partial evidence stay intact.

Verify the top-level manifest signature and checksums before installation:

```sh
cd "$OUTPUT/bundle"
sha256sum -c SHA256SUMS
"$HOME/.local/state/kordex/private-candidates/tools/bin/cosign" verify-blob \
  --key signing/community-local-candidate.pub \
  --bundle release-manifest.sigstore.json release-manifest.json
```

Do not copy these files to public GitHub Actions artifacts. The workflow's
artifacts are readable by repository readers and are not private. Public
promotion requires the release gates and owner distribution authorization for
the exact manifest, followed by the approved publication process; this local
build procedure performs no upload.
