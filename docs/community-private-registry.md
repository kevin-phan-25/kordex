# Private registry installation

Kordex image identity is the OCI manifest digest in the candidate
`release-manifest.json`. A registry URL is a location. It does not authorize a
different image, and it must never be used as a substitute for the digest.

## Connected registry copy

Use the exact upstream `image@sha256:...` from the verified release manifest.
First verify its release signature and provenance using
[Community supply-chain verification](community-release-supply-chain.md).
Copy the full image graph without changing the manifest digest, for example:

```sh
skopeo copy --all --preserve-digests \
  docker://ghcr.io/kevin-phan-25/kordex-agent@sha256:<manifest-digest> \
  docker://registry.example.internal/mirror/kordex-agent:rc
```

`skopeo copy` copies the image graph; it does not automatically copy detached
Cosign signatures or OCI referrers. Transfer those signature and attestation
objects separately with a registry-aware method
supported by the registry and verifier. Then inspect the destination image by
digest and require it to equal the original release digest. Verify the copied
signature and provenance against that exact destination digest and the
expected Kordex signer/source identity. Do not disable claim checking, signature
verification, TLS verification, or digest pinning to make a copy work. If the
registry or copy method rewrites the digest, stop; this direct-copy procedure
does not support that result.

Set only the chart's `image.repository` to the approved private repository.
Keep `image.digest` byte-for-byte equal to the release manifest value and keep
`image.requireDigest: true`. The chart renders `repository@digest`; it does not
resolve mutable tags at runtime.

For Kustomize, edit only the packaged overlay's `images` entries. Set each
`newName` to the approved private repository and retain the exact `digest` from
the release manifest. Remove any `newTag` field; do not replace the digest with
a tag. Render the overlay and verify every resulting image reference is
`repository@sha256:...` before applying it. Verify the relocated image digest,
signature, and provenance independently using the destination registry's
supported referrer transfer procedure. If the registry rewrites the digest or
the verifier cannot validate the original signed identity, stop.

## Disconnected image import

When the disconnected import process must reserialize an image, use the signed
offline bundle and its approved mirror-lock workflow in
[Air-gapped deployment](air-gapped-deployment.md). The signed mirror lock must
bind each destination digest to the independently verified release bundle.
Verify the lock, destination manifest digest, image architecture, and full
image content graph before configuring Helm or Kustomize. Do not edit the
release manifest or replace its digest with an unsigned registry result.

The first RC15 exact-candidate installation must exercise the documented
registry procedure with a real private registry. A documentation or render
test alone does not qualify registry relocation.
