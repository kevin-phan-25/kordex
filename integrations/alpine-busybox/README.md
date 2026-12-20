# AArch64 BusyBox source build

The pinned Alpine v3.25 AArch64 repository has not published the fix for
CVE-2026-124747. The PR candidate adds a native ARM64 source-build path for
BusyBox 1.38.0-r13 from the exact commit in Alpine's public GitHub aports
mirror, using Alpine's digest-pinned v3.25 AArch64 `build-base` image. The
mirror commit is verified to match the Alpine 3.25 stable source revision. The package recipe's
source archive and patch checksums are enforced by `abuild`; the exact
`APKBUILD` and fix patch hashes are also recorded in `source.lock`. This path
is not accepted until hosted package construction, image scans, SBOM checks,
and runtime checks pass.

The CI candidate uses a native `ubuntu-24.04-arm` runner. It creates a
temporary APK signing key, exports only the public key, and has the final
image verify those APK signatures before installation. The private signing
key remains in the disposable builder container. The unchanged HIGH/CRITICAL
Trivy gate and runtime checks remain mandatory. The packages are generated
within the same workflow run as the image; release-image provenance must bind
the resulting image to the exact KORDEX revision.

The source build is a build-time dependency remediation, not an Alpine package
repository mirror. It does not enable runtime package installation or bypass
APK signature verification. A release is blocked if the pinned source,
builder, package signatures, vulnerability scan, SBOM, or runtime checks do
not verify.
