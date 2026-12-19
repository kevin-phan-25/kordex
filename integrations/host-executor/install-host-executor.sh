#!/bin/sh
set -eu
umask 077
export PYTHONDONTWRITEBYTECODE=1

helper=/usr/local/libexec/kordex-host-executor
config=/etc/kordex/host-executor.json
sudoers=/etc/sudoers.d/kordex-host-executor
artifacts=/var/cache/kordex/artifacts
state=/var/lib/kordex/host-executor
markers=/var/lib/kordex/operations
account=kordex-maintenance
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)

fail() { printf '%s\n' "kordex host executor: $1" >&2; exit 1; }
usage() {
    cat <<'EOF'
Usage:
  install-host-executor.sh install BINARY CONFIG BINARY_SHA256 CONFIG_SHA256
  install-host-executor.sh stage PACKAGE_DEB SHA256
  install-host-executor.sh uninstall [--remove-config]

Install and stage operations require explicit root administrator action.
EOF
}

require_root() { [ "$(id -u)" -eq 0 ] || fail 'must be run by an administrator as root'; }
is_digest() { printf '%s' "$1" | grep -Eq '^[a-f0-9]{64}$'; }
safe_source() { [ -f "$1" ] && [ ! -L "$1" ]; }
check_digest() {
    expected=$1
    file=$2
    is_digest "$expected" || fail 'invalid SHA-256 argument'
    actual=$(sha256sum -- "$file" | cut -d ' ' -f 1)
    [ "$actual" = "$expected" ] || fail 'input file SHA-256 does not match the approved value'
}

validate_config() {
    validator="$script_dir/kordex_host_executor_config.py"
    if [ ! -f "$validator" ] || [ -L "$validator" ]; then
        validator="$script_dir/../kordex_host_executor_config.py"
    fi
    if [ ! -f "$validator" ] || [ -L "$validator" ]; then
        validator="$script_dir/../../scripts/kordex_host_executor_config.py"
    fi
    [ -f "$validator" ] && [ ! -L "$validator" ] || fail 'shared host executor configuration validator is missing or unsafe'
    python3 "$validator" --check "$1" >/dev/null
}

install_profile() {
    [ "$#" -eq 4 ] || { usage >&2; exit 2; }
    binary=$1
    source_config=$2
    binary_digest=$3
    config_digest=$4
    safe_source "$binary" || fail 'helper binary must be a regular non-symlink file'
    safe_source "$source_config" || fail 'configuration must be a regular non-symlink file'
    check_digest "$binary_digest" "$binary"
    check_digest "$config_digest" "$source_config"
    validate_config "$source_config" || fail 'refusing invalid host executor configuration'
    [ -f "$script_dir/sudoers/kordex-host-executor" ] && [ ! -L "$script_dir/sudoers/kordex-host-executor" ] || fail 'packaged sudoers rule is missing or unsafe'
    command -v visudo >/dev/null 2>&1 || fail 'visudo is required to validate the sudo rule'
    for directory in /usr /usr/local /usr/local/libexec /etc /etc/kordex /etc/sudoers.d /var /var/lib /var/lib/kordex "$state" "$markers" /var/cache /var/cache/kordex "$artifacts"; do
        [ ! -L "$directory" ] || fail 'an installation directory is a symlink'
    done
    [ ! -L /etc/kordex ] && [ ! -L /usr/local/libexec ] || fail 'configuration or helper directory is a symlink'
    [ ! -L "$config" ] && [ ! -L "$sudoers" ] && [ ! -L "$helper" ] || fail 'installation target is a symlink'
    if [ -e "$sudoers" ] && ! cmp -s "$sudoers" "$script_dir/sudoers/kordex-host-executor"; then
        fail 'existing sudoers rule differs; review and preserve it before installation'
    fi

    if ! getent passwd "$account" >/dev/null; then
        useradd --system --user-group --create-home --home-dir "/var/lib/$account" --shell /bin/sh "$account"
        passwd --lock "$account" >/dev/null
    else
        account_uid=$(id -u "$account")
        account_gid=$(id -g "$account")
        account_groups=$(id -G "$account")
        account_shell=$(getent passwd "$account" | cut -d: -f7)
        [ "$account_uid" -ne 0 ] && [ "$account_groups" = "$account_gid" ] || fail 'existing maintenance account is privileged or has supplementary groups'
        case "$account_shell" in /bin/sh|/bin/bash) ;; *) fail 'existing maintenance account must have a usable restricted SSH shell' ;; esac
    fi

    install -d -o root -g root -m 0755 /usr/local/libexec /etc/kordex /var/cache/kordex "$artifacts"
    install -d -o root -g root -m 0700 /var/lib/kordex "$state" "$markers"
    [ "$(stat -c '%u:%a' "$state")" = '0:700' ] || fail 'existing replay state directory is not root-owned mode 0700'
    [ "$(stat -c '%u:%a' "$markers")" = '0:700' ] || fail 'existing action marker directory is not root-owned mode 0700'
    [ "$(stat -c '%u:%a' "$artifacts")" = '0:755' ] || fail 'package artifact directory is not root-owned mode 0755'
    temporary_binary="$helper.new.$$"
    temporary_config="$config.new.$$"
    temporary_sudoers="$sudoers.new.$$"
    trap 'rm -f "$temporary_binary" "$temporary_config" "$temporary_sudoers"' EXIT HUP INT TERM
    install -o root -g root -m 0755 "$binary" "$temporary_binary"
    install -o root -g root -m 0600 "$source_config" "$temporary_config"
    install -o root -g root -m 0440 "$script_dir/sudoers/kordex-host-executor" "$temporary_sudoers"
    visudo -cf "$temporary_sudoers" >/dev/null || fail 'packaged sudoers rule failed validation'
    mv -fT -- "$temporary_binary" "$helper"
    mv -fT -- "$temporary_config" "$config"
    mv -fT -- "$temporary_sudoers" "$sudoers"
    visudo -cf "$sudoers" >/dev/null || fail 'installed sudoers rule failed validation'
    printf '%s\n' 'restricted Debian host profile installed; SSH credentials and pinned known_hosts remain administrator-managed'
}

stage_artifact() {
    [ "$#" -eq 2 ] || { usage >&2; exit 2; }
    source_deb=$1
    digest=$2
    safe_source "$source_deb" || fail 'package artifact must be a regular non-symlink file'
    is_digest "$digest" || fail 'invalid package SHA-256'
    check_digest "$digest" "$source_deb"
    [ "$(stat -c '%u:%a' "$config")" = '0:600' ] || fail 'host executor configuration is missing or unsafe'
    validate_config "$config" || fail 'installed host executor configuration is invalid'
    package_name=$(dpkg-deb --field -- "$source_deb" Package)
    package_version=$(dpkg-deb --field -- "$source_deb" Version)
    package_arch=$(dpkg-deb --field -- "$source_deb" Architecture)
    case "$package_arch" in amd64|all) ;; *) fail 'only Debian amd64 or architecture-independent artifacts are supported' ;; esac
    python3 - "$config" "$package_name" "$package_version" "$package_arch" "$digest" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    c = json.load(f)
if not any(p["name"].split(":", 1)[0] == sys.argv[2] and (":" not in p["name"] or p["name"].split(":", 1)[1] == sys.argv[4]) and p["version"] == sys.argv[3] and p["artifactSHA256"] == sys.argv[5] for p in c["allowedDebianArtifacts"]):
    print("package is not in the root-approved exact package/version/digest allowlist", file=sys.stderr)
    sys.exit(1)
PY
    install -d -o root -g root -m 0755 "$artifacts"
    [ "$(stat -c '%u:%a' "$artifacts")" = '0:755' ] || fail 'package artifact directory is not root-owned mode 0755'
    destination="$artifacts/$digest.deb"
    [ ! -L "$destination" ] || fail 'artifact destination is a symlink'
    if [ -e "$destination" ]; then
        [ "$(sha256sum -- "$destination" | cut -d ' ' -f 1)" = "$digest" ] || fail 'existing artifact destination differs from the approved digest'
        return 0
    fi
    temporary="$destination.new.$$"
    trap 'rm -f "$temporary"' EXIT HUP INT TERM
    install -o root -g root -m 0644 "$source_deb" "$temporary"
    mv -n -- "$temporary" "$destination"
    [ "$(sha256sum -- "$destination" | cut -d ' ' -f 1)" = "$digest" ] || fail 'staged package verification failed'
}

uninstall_profile() {
    remove_config=false
    if [ "$#" -eq 1 ]; then
        [ "$1" = '--remove-config' ] || { usage >&2; exit 2; }
        remove_config=true
    elif [ "$#" -ne 0 ]; then
        usage >&2
        exit 2
    fi
    for target in "$sudoers" "$helper"; do
        [ ! -L "$target" ] || fail 'uninstall target is a symlink'
        rm -f -- "$target"
    done
    if [ "$remove_config" = true ]; then
        [ ! -L "$config" ] || fail 'configuration is a symlink'
        rm -f -- "$config"
    fi
    printf '%s\n' 'helper disabled; replay state, action markers, staged artifacts, and maintenance account were preserved'
}

[ "$#" -ge 1 ] || { usage >&2; exit 2; }
action=$1
shift
case "$action" in
    install) require_root; install_profile "$@" ;;
    stage) require_root; stage_artifact "$@" ;;
    uninstall) require_root; uninstall_profile "$@" ;;
    check-config)
        [ "$#" -eq 1 ] || { usage >&2; exit 2; }
        safe_source "$1" || fail 'configuration must be a regular non-symlink file'
        validate_config "$1" || fail 'refusing invalid host executor configuration'
        printf '%s\n' 'host executor configuration structure and public-key fingerprints are valid'
        ;;
    -h|--help) usage ;;
    *) usage >&2; exit 2 ;;
esac
