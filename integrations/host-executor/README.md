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

The `kordex.os-upgrade.debian.restricted.v1` policy is now represented in the
shared protocol, Operator EE request validation, and a separate Ansible EE
playbook. The Operator transports the original signed maintenance command; the
playbook passes that exact command to the helper and compares its result with
the signed cluster, node, campaign, policy revision, plan, fencing generation,
and command digest before constructing the standard KORDEX receipt. It uses
no Ansible `become`; the only privileged task invokes the fixed helper with no
arguments. The helper serializes host operations, consumes operation IDs
durably, and supports read-only inspection of an interrupted package action.

This is still an **unqualified development profile**, not a production-ready
host executor. A root-admin-operated offline installer/config validator and
artifact staging command are provided below, but the workflow has not been
independently reviewed, the latest Operator and EE artifacts have not been
rebuilt or deployed, and no end-to-end Hub campaign has run through this path. Keep
`KORDEX_ENABLE_HOST_UPGRADES` disabled and do not install the sudoers rule until
trust/host inventory provisioning, independent review, and isolated VM
recovery qualification are complete.

## Explicit administrator installation (offline)

Build the helper from the reviewed source and transfer the binary and a
per-host JSON profile through the administrator's approved offline process.
The profile contains public Hub verification keys only. Its exact Debian
package/version/digest allowlist must be populated only after verifying the
package hash against signed Debian repository metadata. The installer checks
the supplied binary/config checksums and validates profile structure/key
fingerprints; it does not establish package-repository provenance.

```sh
sudo integrations/host-executor/install-host-executor.sh check-config host-executor.json
sudo integrations/host-executor/install-host-executor.sh install \
  ./kordex-host-executor host-executor.json <binary-sha256> <config-sha256>
sudo integrations/host-executor/install-host-executor.sh stage \
  ./dbus-session-bus-common.deb <artifact-sha256>
```

The install command creates or validates the dedicated non-root
`kordex-maintenance` account, installs the root-owned helper/configuration and
the no-argument sudo rule, and validates it with `visudo`. It does not install
SSH credentials or authorize a KORDEX operation. Configure the matching
operator SSH Secret and a separately verified `known_hosts` entry using the
existing Operator deployment settings. Keep root SSH disabled. Run one
per-host profile; do not copy identities or configs between nodes. `stage`
accepts only a package exactly pinned in the installed root-owned config and
checks the staged `.deb` digest and metadata. Package signature/provenance
must already have been established from signed Debian repository metadata.

Uninstall disables the helper and removes its sudo rule while retaining
replay state, action markers, package artifacts, and the service account:

```sh
sudo integrations/host-executor/install-host-executor.sh uninstall
```

Removing the config is a separate explicit option. Do not remove or restore
host replay state while that node identity or an operation may still be
authoritative.

The baseline `kordex.os-upgrade.debian.restricted.v1` profile supports only
offline Debian 13 `UpgradePackages` with `Reboot: Never`. A second, separate
`kordex.os-upgrade.debian.restricted-kernel.v1` profile composes exact-kernel
package maintenance through the same `UpgradePackages` operation. It requires
the digest-pinned `linux-image-<ExpectedKernelVersion>` artifact, a required
reboot policy, systemd as PID 1, protected GRUB configuration passing
`grub-script-check`, and verified current and target kernel/initramfs files.
BIOS and UEFI with Secure Boot disabled are supported; enabled or unreadable
UEFI Secure Boot state is rejected until the target image signing chain is
qualified.
Only the exact versioned target kernel package may be absent before apply;
other packages must be fully installed and strictly upgraded. A durable
`packages-verified` marker must exist before the Operator-authorized reboot
phase. The helper persists reboot intent before calling fixed
`systemctl reboot --no-block`, then verifies the same machine ID, changed boot
ID, exact running kernel, package state, and GRUB artifacts before it records
`reboot-verified`. The entrypoint still accepts no caller-selected command or
reboot executable.

The restricted kernel profile is source-tested but not VM runtime-qualified.
It does not support non-GRUB Debian boot setups, RHEL, arbitrary dependency
resolution, or datastore/VM recovery. The local journal is replay protection on the current
host filesystem, not anti-rollback protection against privileged disk or VM
snapshot restoration. Kordex cluster fencing and authority recovery remain
required. Recovery inspection requires a valid Hub-signed authorization for
the same campaign snapshot, operation, policy revision, node, plan and fencing
generation; it verifies package state without repeating `dpkg`. Kernel reboot
continuation additionally requires the exact original signed command and the
Operator's durable reboot authorization derived from its verified apply
checkpoint. The helper itself does not independently attest with a host-held
key: Ansible receives its result over SSH authenticated by the pinned host key,
and the Agent signs the resulting KORDEX report. This authenticates the
Agent's report and the SSH peer in that session, not hardware-backed host
attestation. The helper cannot repair an incomplete package transaction. An
ambiguous or partial operation must remain fenced for the existing
intervention/replacement recovery path.

## Tests

`go test ./integrations/host-executor/...` exercises a signed permitted package
request and rejects command-shaped arguments, packages outside the provisioned
allowlist, artifact substitutions, invalid signatures, expired permits,
wrong cluster/node identity, stale fencing, downgrade/no-op attempts, invalid
artifacts, and operation replay. The runner records every would-be privileged
argv, so rejected requests must invoke none. These tests exercise the helper's
authorization boundary with a fake package executor; they are not a live SSH,
sudo, VM snapshot, or Kordex campaign test.
