# Private local Community candidate build

This procedure creates a private, Linux/amd64 Community candidate on the
qualification workstation. It stores all archives and installer files under
`~/.local/state/kordex/private-candidates/`. It does not use GitHub Actions
artifacts, a registry, GCP, or Enterprise source.

The corrective qualification candidate is `v0.7.0-rc.14` from integrated
product source `ac901d55dc5fb4a448d702c11b31575b2a3772e9`. It includes the
registration-recovery correction and the protected Kind image-reference fix.
RC8 through RC13 remain unchanged historical candidates. The local release
tool records its own source commit separately from the product source commit;
the candidate provenance must identify `ac901d55dc5fb4a448d702c11b31575b2a3772e9`
as product source even when the release-tooling commit is newer.

## Install the pinned local tools

From a clean checkout of the protected release tooling:

```sh
bash scripts/acquire_community_local_tools.sh
```

The tool lock pins Buildah 1.45.2, Go 1.26.11, Helm 3.19.0, kubectl 1.36.4,
Trivy 0.69.3, Cosign 3.1.4, Python 3.12, PyYAML 6.0.2, and jsonschema 4.23.0.
The acquisition script verifies downloaded archive checksums and verifies the
Cosign release with the Cosign installer bootstrap binary pinned by the
Community workflow. The five application Dockerfiles continue to use the
existing digest-pinned base images and `verify_container_base_lock.py` gate.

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

Run this only after the CI correction and local-candidate contract tests pass
on the protected, merged tooling commit:

```sh
export PATH="$HOME/.local/state/kordex/private-candidates/tools/bin:$PATH"
OUTPUT="$HOME/.local/state/kordex/private-candidates/v0.7.0-rc.14-ac901d5-$(date -u +%Y%m%dT%H%M%SZ)"
"$HOME/.local/state/kordex/private-candidates/tools/venv/bin/python" \
  scripts/build_community_local_candidate.py \
  --release-tag v0.7.0-rc.14 \
  --source-commit ac901d55dc5fb4a448d702c11b31575b2a3772e9 \
  --source-root "$PWD" \
  --output "$OUTPUT" \
  --signing-key "$HOME/.local/state/kordex/private-candidates/signing/community-local-candidate.key" \
  --signing-public-key "$HOME/.local/state/kordex/private-candidates/signing/community-local-candidate.pub" \
  --password-file "$HOME/.local/state/kordex/private-candidates/signing/community-local-candidate.password"
```

The build creates five OCI archives locally and derives each digest from its OCI
manifest. For scanning, it securely extracts each archive into a private OCI
layout directory because the pinned Trivy version accepts a layout directory,
not an archive file. It validates each scan report against the original
archive's image digest, validates the CycloneDX SBOM against the pinned schema,
signs and verifies the image archive and source statement, and signs and
verifies local in-toto provenance and the SBOM attestation. It then assembles
the digest-pinned installer, signs `release-manifest.json`, and checks
`SHA256SUMS`. Provenance names Buildah as the builder, records the host/tooling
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

Do not copy these files to public GitHub Actions artifacts. The public release
workflow requires explicit visibility confirmation and a protected approval
before staging the frozen RC8 archives; those Actions artifacts are readable by
repository readers and are not private. That workflow does not build or accept
the RC9 or RC10 local candidates. It no longer creates a “private” installer in the
public repository. Public promotion of a local candidate requires separate
owner approval for the exact manifest, followed by an explicitly approved
publication process; this local build procedure performs no upload.
