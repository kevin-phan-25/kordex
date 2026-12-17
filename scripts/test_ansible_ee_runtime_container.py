#!/usr/bin/env python3
"""Exercise the restricted Debian preflight over pinned non-root SSH in an isolated container."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "integrations/ansible-ee/test-ssh-fixture"
FIXTURE_IMAGE = "localhost/kordex/ee-ssh-fixture:event370"


def run(args: list[str], *, capture: bool = False, check: bool = True,
        timeout: float | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(args)}\n{result.stdout or ''}")
    return result


def unshare_chown(path: Path, owner: str) -> None:
    run(["podman", "unshare", "chown", "-R", owner, str(path)])


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True, help="already-built local Ansible EE image")
    parser.add_argument("--arch", choices=("amd64", "arm64"), help="target image architecture to execute")
    parser.add_argument("--baseline-package", required=True, type=Path)
    parser.add_argument("--target-package", required=True, type=Path)
    parser.add_argument("--package-name", required=True)
    parser.add_argument("--baseline-version", required=True)
    parser.add_argument("--target-version", required=True)
    parser.add_argument("--target-sha256", required=True)
    args = parser.parse_args()
    image = args.image
    image_info = json.loads(run(["podman", "image", "inspect", image], capture=True).stdout)[0]
    if image_info["Config"].get("User") != "1000:1000":
        raise RuntimeError(f"EE image has unexpected configured user: {image_info['Config'].get('User')!r}")
    if args.arch and image_info.get("Architecture") != args.arch:
        raise RuntimeError(f"EE image architecture differs from requested runtime architecture {args.arch!r}")
    target_arch_args = ["--arch", args.arch] if args.arch else []
    digest = image_info.get("Digest", "")
    if not digest.startswith("sha256:") or len(digest) != 71:
        raise RuntimeError("Podman did not report a local manifest digest for the built EE image")
    if not args.baseline_package.is_file() or args.baseline_package.is_symlink():
        raise RuntimeError("baseline package must be a regular, non-symlink file")
    if not args.target_package.is_file() or args.target_package.is_symlink():
        raise RuntimeError("target package must be a regular, non-symlink file")
    target_sha256 = hashlib.sha256(args.target_package.read_bytes()).hexdigest()
    if not re.fullmatch(r"[a-f0-9]{64}", args.target_sha256) or target_sha256 != args.target_sha256:
        raise RuntimeError("target package checksum differs from the supplied verified digest")
    if args.baseline_version == args.target_version:
        raise RuntimeError("baseline and target package versions must differ")

    network = "kordex-ee-test-" + uuid.uuid4().hex[:10]
    fixture_name = "kordex-ee-ssh-" + uuid.uuid4().hex[:10]
    with tempfile.TemporaryDirectory(prefix="kordex-ee-runtime-test-") as temp_name:
        temp = Path(temp_name)
        private_dir = temp / "ssh-private"
        public_dir = temp / "ssh-authorized"
        known_dir = temp / "known-hosts"
        runtime_dir = temp / "runtime"
        modules_dir = temp / "modules"
        request_file = temp / "request.json"
        for directory in (private_dir, public_dir, known_dir, runtime_dir, modules_dir):
            directory.mkdir(mode=0o700)
        known_dir.chmod(0o755)
        for module in ("overlay", "br_netfilter"):
            (modules_dir / module).mkdir(mode=0o555)

        private_key = private_dir / "id_ed25519"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kordex-ee-test-only", "-f", str(private_key)])
        public_key = private_key.with_suffix(".pub").read_text(encoding="ascii").strip()
        auth_file = public_dir / "authorized_keys"
        auth_file.write_text(public_key + "\n", encoding="ascii")
        auth_file.chmod(0o444)

        run(["podman", "build", "-f", str(FIXTURE / "Containerfile"),
             "-t", FIXTURE_IMAGE, str(FIXTURE)])
        run(["podman", "network", "create", "--internal", network])
        try:
            run(["podman", "run", "-d", "--name", fixture_name, "--network", network,
                 "--network-alias", "worker-fixture", "-v", f"{public_dir}:/run/test-authorized:ro,Z",
                 "-v", f"{modules_dir}:/sys/module:ro,Z",
                 FIXTURE_IMAGE], capture=True)
            fixture_info = json.loads(run(["podman", "inspect", fixture_name], capture=True).stdout)[0]
            address = fixture_info["NetworkSettings"]["Networks"][network]["IPAddress"]
            if not address:
                raise RuntimeError("isolated SSH fixture has no private network address")
            host_key = run(["podman", "exec", fixture_name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"], capture=True).stdout.split()
            if len(host_key) < 2 or host_key[0] != "ssh-ed25519":
                raise RuntimeError("fixture did not provide an Ed25519 SSH host key")
            known_file = known_dir / "known_hosts"
            known_file.write_text("worker-01 " + host_key[0] + " " + host_key[1] + "\n", encoding="ascii")
            known_file.chmod(0o444)

            # Podman rootless maps container UID 1000 to its subordinate range.
            # Make the key readable before any SSH probe, including the negative
            # root-login check, so a local key-permission failure cannot pass it.
            unshare_chown(private_dir, "1000:1000")

            root_login_args = [
                "podman", "run", "--rm", "--passwd=false", "--user", "1000:1000",
                "--read-only", *target_arch_args, "--cap-drop=all", "--security-opt=no-new-privileges",
                "--network", network,
                "-v", f"{private_dir}:/run/kordex-ssh:ro,Z",
                "-v", f"{known_dir}:/run/kordex-known-hosts:ro,Z",
                "--entrypoint", "/usr/bin/ssh", image,
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "StrictHostKeyChecking=yes",
                "-o", "UserKnownHostsFile=/run/kordex-known-hosts/known_hosts",
                "-o", "HostKeyAlias=worker-01", "-o", "IdentitiesOnly=yes",
                "-i", "/run/kordex-ssh/id_ed25519", "root@" + address, "true",
            ]
            root_login = None
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                root_login = run(root_login_args, capture=True, check=False, timeout=4)
                root_output = root_login.stdout or ""
                if (root_login.returncode == 255 and
                        "Permission denied (publickey)" in root_output and
                        "Load key" not in root_output and
                        "UNPROTECTED PRIVATE KEY FILE" not in root_output):
                    break
                if "Connection refused" not in root_output:
                    raise RuntimeError(
                        "root SSH probe failed for a reason other than authentication rejection:\n" +
                        (root_output or "<no output>")
                    )
                time.sleep(0.25)
            else:
                raise RuntimeError("SSH fixture did not reach an authentication decision before timeout")

            distro_version = run(["podman", "exec", fixture_name, "cat", "/etc/debian_version"], capture=True).stdout.strip()
            if not distro_version.startswith("13."):
                raise RuntimeError(f"fixture is outside supported Debian 13 range: {distro_version}")
            run(["podman", "cp", str(args.baseline_package), fixture_name + ":/tmp/kordex-baseline.deb"])
            run(["podman", "cp", str(args.target_package), fixture_name + ":/tmp/kordex-target.deb"])
            baseline_name = run(["podman", "exec", fixture_name, "dpkg-deb", "--field", "/tmp/kordex-baseline.deb", "Package"], capture=True).stdout.strip()
            baseline_version = run(["podman", "exec", fixture_name, "dpkg-deb", "--field", "/tmp/kordex-baseline.deb", "Version"], capture=True).stdout.strip()
            target_name = run(["podman", "exec", fixture_name, "dpkg-deb", "--field", "/tmp/kordex-target.deb", "Package"], capture=True).stdout.strip()
            target_version = run(["podman", "exec", fixture_name, "dpkg-deb", "--field", "/tmp/kordex-target.deb", "Version"], capture=True).stdout.strip()
            expected_metadata = (args.package_name, args.baseline_version, args.package_name, args.target_version)
            if (baseline_name, baseline_version, target_name, target_version) != expected_metadata:
                raise RuntimeError("Debian package metadata differs from the requested operation fixture")
            run(["podman", "exec", fixture_name, "dpkg", "-i", "/tmp/kordex-baseline.deb"])
            run(["podman", "exec", fixture_name, "install", "-d", "-o", "root", "-g", "root", "-m", "0755", "/var/cache/kordex/artifacts"])
            run(["podman", "exec", fixture_name, "install", "-o", "root", "-g", "root", "-m", "0644", "/tmp/kordex-target.deb", "/var/cache/kordex/artifacts/" + target_sha256 + ".deb"])
            run(["podman", "exec", fixture_name, "rm", "-f", "/tmp/kordex-baseline.deb", "/tmp/kordex-target.deb"])
            machine_id = run(["podman", "exec", fixture_name, "cat", "/etc/machine-id"], capture=True, check=False).stdout.strip()
            if len(machine_id) != 32:
                machine_id = hashlib.sha256((fixture_name + "-machine").encode()).hexdigest()[:32]
            boot_id = run(["podman", "exec", fixture_name, "cat", "/proc/sys/kernel/random/boot_id"], capture=True).stdout.strip()

            policy = {
                "schemaVersion": 2, "id": "isolated-restricted-ssh-preflight",
                "artifactMode": "OfflineArtifacts", "osFamily": "debian",
                "osId": "debian", "osMajor": "13", "osMinor": "", "osPointRelease": distro_version,
                "executionBackend": "ansible-ee", "actionMarkerVersion": 1,
                "playbookCatalogId": "kordex.os-upgrade.debian.restricted.v1",
                "executionEnvironment": "registry.example/kordex/ansible-ee@" + digest,
                "playbookDigest": hashlib.sha256((ROOT / "integrations/ansible-ee/upgrade-debian-restricted.yml").read_bytes()).hexdigest(),
                "collectionsDigest": hashlib.sha256((ROOT / "integrations/ansible-ee/collections.lock").read_bytes()).hexdigest(),
                "channel": "stable", "reboot": "Never", "preHooks": [], "postHooks": [],
                "packages": [{"name": args.package_name, "version": args.target_version, "artifactSHA256": target_sha256}],
                "executionTimeout": 300_000_000_000, "rebootTimeout": 300_000_000_000,
                "verificationTimeout": 300_000_000_000, "maxAttempts": 1,
            }
            # Use the implementation under test to create the protocol's exact policy digest.
            import sys
            sys.path.insert(0, str(ROOT / "integrations/ansible-ee"))
            import upgrade

            request = {
                "operationId": str(uuid.uuid4()), "phase": "preflight", "rebootAuthorized": False,
                "node": {"name": "worker-01", "uid": str(uuid.uuid4()), "address": address,
                         "machineId": machine_id, "bootId": boot_id},
                "clusterId": str(uuid.uuid4()), "clusterUid": str(uuid.uuid4()),
                "policy": policy,
            }
            request["command"] = {
                "authorization": json.dumps({"developmentFixtureOnly": True}, separators=(",", ":")),
                "signature": base64.b64encode(b"development-fixture".ljust(64, b"0")).decode("ascii"),
            }
            request["planDigest"] = upgrade.upgrade_policy_digest(policy)
            request_file.write_text(json.dumps(request), encoding="utf-8")
            request_file.chmod(0o444)

            # Prepare only this disposable runtime directory, then restore its
            # host ownership before TemporaryDirectory removes test-generated files.
            unshare_chown(runtime_dir, "1000:1000")
            diagnostic_args = (
                ["-e", "KORDEX_EE_DIAGNOSTIC_OUTPUT=true"]
                if os.environ.get("KORDEX_EE_TEST_DIAGNOSTICS") == "true"
                else []
            )
            try:
                probe_script = (
                    "test \"$(id -u)\" = 1000; test \"$(id -g)\" = 1000; "
                    "test \"$(getent passwd 1000 | cut -d: -f1)\" = kordex; "
                    "test \"$(getent group 1000 | cut -d: -f1)\" = kordex; "
                    "python3 -c 'import grp,locale,pwd; assert pwd.getpwuid(1000).pw_name==\"kordex\"; "
                    "assert grp.getgrgid(1000).gr_name==\"kordex\"; locale.setlocale(locale.LC_ALL,\"C.UTF-8\"); "
                    "assert locale.getpreferredencoding(False).upper()==\"UTF-8\"'; "
                    "ssh -V; ssh -G -i /run/kordex-ssh/id_ed25519 -o IdentitiesOnly=yes worker-01 "
                    "| grep -F 'identityfile /run/kordex-ssh/id_ed25519'; "
                    "env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "
                    "LANG=C.UTF-8 LC_ALL=C.UTF-8 HOME=/var/run/kordex/home "
                    "ANSIBLE_HOME=/var/run/kordex/ansible ANSIBLE_LOCAL_TEMP=/var/run/kordex/tmp "
                    "ansible-playbook --version | grep -F 'ansible-playbook [core 2.21.7]'"
                )
                run([
                    "podman", "run", "--rm", "--passwd=false", "--user", "1000:1000", "--read-only",
                    *target_arch_args, "--cap-drop=all", "--security-opt=no-new-privileges", "--network", network,
                    "-v", f"{private_dir}:/run/kordex-ssh:ro,Z",
                    "-v", f"{runtime_dir}:/var/run/kordex:rw,Z",
                    "--entrypoint", "/bin/sh", image, "-ec", probe_script,
                ])
                result = run([
                    "podman", "run", "--rm", *target_arch_args, "--passwd=false", "--user", "1000:1000",
                    "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
                    "--network", network, "-e", "KORDEX_ANSIBLE_USER=kordex-maint",
                    *diagnostic_args,
                    "-v", f"{request_file}:/etc/kordex/request.json:ro,Z",
                    "-v", f"{private_dir}:/run/kordex-ssh:ro,Z",
                    "-v", f"{known_dir}:/run/kordex-known-hosts:ro,Z",
                    "-v", f"{runtime_dir}:/var/run/kordex:rw,Z",
                    image, "/usr/local/bin/kordex-upgrade", "--request=/etc/kordex/request.json",
                    "--result=/var/run/kordex/result.json",
                ], capture=True, check=False)
                output = result.stdout or ""
                if result.returncode == 0 and "KORDEX_EE_RECEIPT=" in output:
                    receipt = json.loads(output.split("KORDEX_EE_RECEIPT=", 1)[1].splitlines()[0])
                    if receipt.get("operationId") != request["operationId"] or receipt.get("planDigest") != request["planDigest"]:
                        raise RuntimeError("receipt did not bind the tested request identity")
                    print("UID/GID 1000, no passwd injection, read-only root, UTF-8 locale, SSH host-key validation, Ansible, catalog, and safe Debian preflight passed")
                    print("fixture receipt operationId=" + request["operationId"] + " osPointRelease=" + distro_version)
                else:
                    diagnostics = [line.split("=", 1)[1] for line in output.splitlines() if line.startswith("KORDEX_EE_DIAGNOSTIC=")]
                    errors = [line for line in output.splitlines() if line.startswith("KORDEX_EE_ERROR=")]
                    if result.returncode != 1 or len(diagnostics) != 1 or errors != ["KORDEX_EE_ERROR=PlaybookFailedAmbiguous"]:
                        raise RuntimeError("supported read-only preflight failed outside the expected test-fixture gate:\n" + output)
                    diagnostic = json.loads(diagnostics[0])
                    if diagnostic.get("taskName") != "Require the non-root Debian restricted profile":
                        detail = output if os.environ.get("KORDEX_EE_TEST_DIAGNOSTICS") == "true" else diagnostics[0]
                        raise RuntimeError("isolated fixture reached an unexpected safety gate: " + detail)
                    print("UID/GID 1000, no passwd injection, read-only root, UTF-8 locale, SSH host-key validation, Ansible catalog validation, and remote task execution passed")
                    print("read-only test fixture correctly stopped at the host systemd/cgroup safety gate; this container test is not host qualification")
                observed_package = run([
                    "podman", "exec", fixture_name, "dpkg-query", "--show",
                    "--showformat=${db:Status-Status} ${Version}", "--", args.package_name,
                ], capture=True).stdout.strip()
                if observed_package != "installed " + args.baseline_version:
                    raise RuntimeError("read-only preflight changed the fixture package version")
                print("direct root SSH rejected; package remains at its baseline version")
            finally:
                unshare_chown(runtime_dir, "0:0")
        finally:
            run(["podman", "rm", "-f", fixture_name], check=False)
            run(["podman", "network", "rm", network], check=False)
            # Files mounted into container UID 1000 can be owned by the subordinate
            # host range; return all ephemeral fixture material to the invoking user.
            unshare_chown(temp, "0:0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
