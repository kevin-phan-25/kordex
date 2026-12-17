# Kordex SUC compatibility patch

Kordex pins the System Upgrade Controller source at
`96eced818739186f46a0ce1e343fe0aed6d499c7` (v0.20.2) for its K3s adapter.
The upstream Job builder places `Plan.Status.LatestVersion` directly into the
`upgrade.cattle.io/version` Kubernetes label. Normal K3s versions contain `+`
(for example `v1.36.7+k3s1`), which Kubernetes rejects in a label value. That
prevents the native privileged Job from being created.

The compatibility patch changes only this correlation label to the first 240
bits of the SHA-256 hash of the exact version. The Plan and Job environment
retain the literal version. The SUC Job observer compares the hash label
against the same encoding. A second patch disables runtime CRD mutation;
Kordex installs the pinned Plan CRD through the administrator-controlled Helm
release instead. Kordex independently binds the exact version in the signed
action, Plan spec, artifact digest, and Job environment.

The patched controller is a distinct artifact. Do not use the unmodified
upstream image with Kordex's K3s admission profile. Record the patched source
revision and final OCI digest in the maintenance policy before enabling any
K3s mutation. This patch does not enable K3s mutation by itself.

## Verify the patch

Set `SUC_SOURCE_DIR` to a clean checkout of the pinned SUC commit, then run:

```sh
integrations/system-upgrade-controller/v0.20.2/verify-patch.sh
```

The script verifies source identity and patch applicability, then runs the
label encoder and native Job/controller tests. The runtime controller image
must be built from that patched checkout using the pinned upstream build
definition and published or imported by the operator's authorized artifact
pipeline. The digest must be immutable and separately recorded; these source
patches are not image provenance. The optional Kordex SUC Helm chart requires
an explicit immutable `sha256` image digest and fails rendering when omitted.
Do not provide a development or unreviewed digest as a customer installation
value.
