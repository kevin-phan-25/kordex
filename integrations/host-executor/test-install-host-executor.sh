#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
script=$root/install-host-executor.sh
sh -n "$script"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

python3 - "$work/valid.json" "$work/duplicate.json" <<'PY'
import base64, hashlib, json, sys
public = bytes(range(32))
value = {
    "schemaVersion": 1,
    "organizationId": "11111111-1111-4111-8111-111111111111",
    "clusterId": "22222222-2222-4222-8222-222222222222",
    "clusterUid": "kube-system-uid",
    "nodeName": "worker-01",
    "nodeUid": "00c85ae4-f827-42c8-b43b-b1b0085b1781",
    "machineId": "0123456789abcdef0123456789abcdef",
    "minimumFencingGeneration": 3,
    "allowedDebianArtifacts": [{"name": "dbus-session-bus-common", "version": "1.16.6-0+deb13u1", "artifactSHA256": "a" * 64}],
    "trustedKeys": {hashlib.sha256(public).hexdigest(): base64.b64encode(public).decode()},
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(value, f)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write('{"schemaVersion":1,"schemaVersion":1}')
PY

"$script" check-config "$work/valid.json" >/dev/null
if "$script" check-config "$work/duplicate.json" >"$work/out" 2>&1; then
    printf '%s\n' 'duplicate JSON configuration keys were accepted' >&2
    exit 1
fi
grep -q 'configuration is invalid' "$work/out"
"$script" --help >"$work/out"
grep -q 'Usage:' "$work/out"
if "$script" install "$work/valid.json" "$work/valid.json" "$(printf '%064d' 0)" "$(printf '%064d' 0)" >"$work/out" 2>&1; then
    printf '%s\n' 'installer unexpectedly accepted a mismatched binary checksum' >&2
    exit 1
fi
if [ "$(id -u)" -eq 0 ]; then
    grep -q 'SHA-256 does not match' "$work/out"
else
    grep -q 'must be run by an administrator as root' "$work/out"
fi
if grep -Eqi '(private key|password|token|secret data)' "$work/out"; then
    printf '%s\n' 'installer diagnostic included sensitive terminology' >&2
    exit 1
fi
grep -q 'Usage:' "$script"
grep -q 'for directory in /usr /usr/local /usr/local/libexec /etc /etc/kordex /etc/sudoers.d /var /var/lib /var/lib/kordex' "$script"
grep -q 'kordex-maintenance ALL=(root) NOPASSWD: /usr/local/libexec/kordex-host-executor ""' "$root/sudoers/kordex-host-executor"
grep -q 'mv -fT -- "$temporary_binary" "$helper"' "$script"
grep -q 'installed host executor configuration is invalid' "$script"
printf '%s\n' 'host executor installation/configuration checks passed'
