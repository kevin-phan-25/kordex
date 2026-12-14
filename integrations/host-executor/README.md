# Narrow Debian host-execution profile (development candidate)

This profile replaces general-purpose `sudo` with one root-owned executable
that has no command-line arguments. Its only mutation is installing exact
Debian 13 `.deb` artifacts from `/var/cache/kordex/artifacts/` after it checks
the fresh Hub-signed `UpgradePackages` permit, organization/cluster/node
identity, fencing floor, policy digest, local machine ID, OS point release,
root-provisioned exact package/version/artifact-digest pins, artifact SHA-256
and package metadata. It accepts
strict forward upgrades only. It invokes fixed `/usr/bin/dpkg-deb` and
`/usr/bin/dpkg` argument vectors with a sanitized environment; it never runs a
shell, Ansible module, repository command, arbitrary hook, or caller-selected
executable. A root-only durable journal consumes an operation ID before the
first privileged command and rejects retries.

The only intended sudo rule is `sudoers/kordex-host-executor`: the dedicated
non-root `kordex-maintenance` SSH account may invoke
`/usr/local/libexec/kordex-host-executor` with no arguments. It does not receive
sudo access to Python, Bash, Ansible temporary scripts, `dpkg`, APT, DNF, or
other commands. The binary and configuration must be root-owned, the config
mode `0600`, the sudoers file root-owned mode `0440`, the state directory
root-owned mode `0700`, and the artifact directory root-owned mode `0755`.
Validate sudoers with `visudo -cf` during host provisioning. Root SSH remains
disallowed by the existing operator identity validation; this helper is not an
SSH daemon configuration tool.

The accepted `.deb` maintainer scripts execute as root as part of Debian's
package installation model. Therefore the root-owned host configuration must
pin the exact package name, version, and artifact digest only after Debian
repository metadata/signature verification. The signed policy must carry the
same pin and still pass independent campaign approval. The helper narrows
*which* root operation can execute; it does not make an untrusted package
safe. Updating the root-owned allowlist is an explicit administrative action,
not an automatic side effect of discovery or campaign creation.

## Scope and current limitation

This is a development candidate and is not wired into the existing Ansible
Job/playbook or customer installer yet. The existing playbooks still inherit
`become: true` for broad host inspection, marker management, package actions,
and reboot tasks. Consequently **host execution remains disabled and this
candidate does not yet close the production privilege boundary**. Do not
install the sudoers rule or enable `KORDEX_ENABLE_HOST_UPGRADES` until the
operator/EE request transports the original signed command, every privileged
task uses a reviewed bounded profile, package and reboot receipts are
integrated, and independent review plus isolated host qualification pass.

The profile currently supports only offline Debian 13 `UpgradePackages`; it
does not support RHEL, reboot, kernel changes, arbitrary dependency resolution,
or datastore/VM recovery. The local journal is replay protection on the current
host filesystem, not anti-rollback protection against privileged disk or VM
snapshot restoration. Kordex cluster fencing and authority recovery remain
required. Recovery of an ambiguous package operation is read-only inspection
or an authorized replacement/recovery procedure; the helper never retries an
operation ID.

## Tests

`go test ./integrations/host-executor/...` exercises a signed permitted package
request and rejects command-shaped arguments, packages outside the provisioned
allowlist, artifact substitutions, invalid signatures, expired permits,
wrong cluster/node identity, stale fencing, downgrade/no-op attempts, invalid
artifacts, and operation replay. The runner records every would-be privileged
argv, so rejected requests must invoke none. These tests exercise the helper's
authorization boundary with a fake package executor; they are not a live SSH,
sudo, VM snapshot, or Kordex campaign test.
