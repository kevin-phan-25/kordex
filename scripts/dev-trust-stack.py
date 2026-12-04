#!/usr/bin/env python3
"""Run Kordex's disposable, local trust-service integration environment.

This is a development-only Podman profile. PostgreSQL state and generated
identities live under the user's state directory, outside the repository.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[1]
IMAGE = "docker.io/library/postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
STACK_LABEL = "io.kordex.dev-stack"
PROJECT_LABEL = "io.kordex.dev-project"
ROLE_LABEL = "io.kordex.dev-role"
STACK_VALUE = "local-trust-v1"
SCHEMA = 1
DB_ROLES = ("primary", "recovery", "witness")
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


class DevStackError(RuntimeError):
    pass


def state_root() -> Path:
    override = os.environ.get("KORDEX_DEV_STATE_DIR", "").strip()
    if override:
        path = Path(override).expanduser()
    else:
        xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
        base = Path(xdg_state).expanduser() if xdg_state else Path.home() / ".local/state"
        path = base / "kordex" / "dev-trust"
    if path.is_symlink():
        raise DevStackError("development state directory may not be a symlink")
    resolved = path.resolve(strict=False)
    repository = REPO_ROOT.resolve()
    if resolved == repository or repository in resolved.parents:
        raise DevStackError("development state must be outside the repository")
    return resolved


def _run(args: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(args, input=input_text, text=True, capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise DevStackError(f"command failed to run: {Path(args[0]).name}") from exc
    if check and proc.returncode:
        detail = _safe_diagnostic(proc.stderr)
        suffix = f": {detail}" if detail else ""
        raise DevStackError(f"{Path(args[0]).name} failed (exit {proc.returncode}){suffix}")
    return proc


def _safe_diagnostic(value: str) -> str:
    return " ".join(_sanitize_output(value).strip().split())[-800:]


def _sanitize_output(value: str) -> str:
    value = re.sub(r"(?i)(password|token|secret)(\s*[=:]\s*)[^\s,;]+", r"\1\2[REDACTED]", value)
    value = re.sub(r'''(?i)(["']?(?:password|token|secret|privateKey)["']?\s*:\s*["'])[^"']+(["'])''', r"\1[REDACTED]\2", value)
    value = re.sub(r"(postgres(?:ql)?://[^:/\s]+:)[^@/\s]+(@)", r"\1[REDACTED]\2", value)
    value = re.sub(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED PRIVATE KEY]", value)
    value = re.sub(r"(?i)(authorization:\s*bearer\s+)[^\s]+", r"\1[REDACTED]", value)
    return value


def _require_tools() -> str:
    missing = [tool for tool in ("podman", "go", "python3", "openssl") if not shutil.which(tool)]
    if missing:
        raise DevStackError("missing prerequisites: " + ", ".join(missing))
    runtime = shutil.which("podman")
    if not runtime:
        raise DevStackError("Podman is required for the local development trust profile")
    return runtime


def _manifest_path(root: Path) -> Path:
    return root / "stack.json"


def _read_manifest(root: Path) -> dict:
    if root.is_symlink() or not root.is_dir():
        raise DevStackError("development state directory is missing or unsafe")
    root_stat = root.stat()
    if root_stat.st_uid != os.getuid() or root_stat.st_mode & 0o077:
        raise DevStackError("development state directory must be owned by this user and mode 0700")
    path = _manifest_path(root)
    if not path.exists():
        raise DevStackError(f"no local development stack at {root}; run make dev-up")
    if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise DevStackError("development stack manifest must be a private regular file owned by this user")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DevStackError("development stack manifest is unreadable") from exc
    if data.get("schemaVersion") != SCHEMA or data.get("profile") != "development-only":
        raise DevStackError("unsupported or non-development stack manifest")
    if not re.fullmatch(r"[a-f0-9]{16}", str(data.get("projectId", ""))):
        raise DevStackError("invalid development project identity")
    if data.get("image") != IMAGE:
        raise DevStackError("stack image differs from the pinned development image")
    project = data["projectId"]
    expected_containers = {role: f"kordex-dev-trust-{project}-{role}" for role in DB_ROLES}
    expected_volumes = {role: f"kordex-dev-trust-{project}-{role}-data" for role in DB_ROLES}
    expected_env = {role: str(root / "credentials" / f"{role}.env") for role in DB_ROLES}
    if (Path(str(data.get("runtime", ""))).name != "podman" or
            data.get("containers") != expected_containers or data.get("volumes") != expected_volumes or
            data.get("envFiles") != expected_env or data.get("identities") != str(root / "development-identities")):
        raise DevStackError("development stack resources do not match its protected project directory")
    return data


def _write_private(path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, PRIVATE_FILE_MODE)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, PRIVATE_FILE_MODE)


def _new_manifest(root: Path, runtime: str) -> dict:
    root.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    os.chmod(root, PRIVATE_DIR_MODE)
    if any(item.name != ".lock" for item in root.iterdir()):
        raise DevStackError(f"incomplete state exists at {root}; refusing to overwrite it")
    project = secrets.token_hex(8)
    creds = root / "credentials"
    creds.mkdir(mode=PRIVATE_DIR_MODE)
    fixture_dir = root / "development-identities"
    fixture = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/dev-trust-fixture.py"), "--output-dir", str(fixture_dir)],
        text=True, capture_output=True,
    )
    if fixture.returncode:
        detail = _safe_diagnostic(fixture.stderr)
        raise DevStackError("development identity generation failed" + (f": {detail}" if detail else ""))
    env_paths: dict[str, str] = {}
    for role in DB_ROLES:
        env_path = creds / f"{role}.env"
        password = secrets.token_urlsafe(36)
        _write_private(
            env_path,
            f"POSTGRES_USER=kordex\nPOSTGRES_PASSWORD={password}\nPOSTGRES_DB=kordex_{role}_service\n",
        )
        env_paths[role] = str(env_path)
    data = {
        "schemaVersion": SCHEMA,
        "profile": "development-only",
        "projectId": project,
        "runtime": runtime,
        "image": IMAGE,
        "identities": str(fixture_dir),
        "createdAt": int(time.time()),
        "containers": {role: f"kordex-dev-trust-{project}-{role}" for role in DB_ROLES},
        "volumes": {role: f"kordex-dev-trust-{project}-{role}-data" for role in DB_ROLES},
        "envFiles": env_paths,
        "databaseNames": {},
        "lastCheck": None,
    }
    _write_private(_manifest_path(root), json.dumps(data, sort_keys=True, indent=2) + "\n")
    return data


def _runtime(manifest: dict) -> str:
    runtime = shutil.which("podman")
    if not runtime or str(Path(runtime).resolve()) != str(Path(manifest.get("runtime", "")).resolve()):
        raise DevStackError("the runtime recorded by this stack is no longer installed")
    return runtime


@contextmanager
def _state_lock(root: Path):
    root.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    os.chmod(root, PRIVATE_DIR_MODE)
    lock_path = root / ".lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), PRIVATE_FILE_MODE)
    os.fchmod(fd, PRIVATE_FILE_MODE)
    with os.fdopen(fd, "r+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _inspect(runtime: str, name: str) -> dict | None:
    result = _run([runtime, "container", "inspect", name], check=False)
    if result.returncode:
        return None
    try:
        obj = json.loads(result.stdout)[0]
    except (json.JSONDecodeError, IndexError) as exc:
        raise DevStackError(f"runtime returned invalid inspect data for {name}") from exc
    return obj


def _validate_owned(runtime: str, manifest: dict, role: str, obj: dict) -> None:
    labels = obj.get("Config", {}).get("Labels") or obj.get("Labels") or {}
    if (labels.get(STACK_LABEL) != STACK_VALUE or
            labels.get(PROJECT_LABEL) != manifest["projectId"] or
            labels.get(ROLE_LABEL) != role):
        raise DevStackError(f"container {manifest['containers'][role]} is not owned by this exact development stack")
    config = obj.get("Config", {})
    if config.get("Image") != IMAGE:
        raise DevStackError(f"owned container {role} uses a different image than the pinned profile")
    bindings = (obj.get("HostConfig", {}).get("PortBindings") or {}).get("5432/tcp") or []
    if not bindings or any(binding.get("HostIp") != "127.0.0.1" for binding in bindings):
        raise DevStackError(f"owned container {role} is not bound exclusively to loopback")
    expected_volume = manifest.get("volumes", {}).get(role)
    mounts = obj.get("Mounts", [])
    if (len(mounts) != 1 or not any(
            mount.get("Type") == "volume" and mount.get("Name") == expected_volume and
            mount.get("Destination") == "/var/lib/postgresql/data" for mount in mounts)):
        raise DevStackError(f"owned container {role} does not use its declared persistent volume")
    env_path = Path(manifest.get("envFiles", {}).get(role, ""))
    if env_path.is_symlink() or not env_path.is_file() or env_path.stat().st_uid != os.getuid() or env_path.stat().st_mode & 0o077:
        raise DevStackError(f"private database environment file for {role} is missing or unsafe")
    expected_env = dict(line.split("=", 1) for line in env_path.read_text(encoding="utf-8").splitlines())
    actual_env = dict(item.split("=", 1) for item in config.get("Env", []) if "=" in item)
    if any(actual_env.get(key) != value for key, value in expected_env.items()):
        raise DevStackError(f"owned container {role} environment differs from protected local configuration")
    if expected_env.get("POSTGRES_DB") != f"kordex_{role}_service":
        raise DevStackError(f"owned container {role} has an unexpected default database")


def _ensure_image(runtime: str) -> None:
    exists = _run([runtime, "image", "exists", IMAGE], check=False)
    if exists.returncode:
        _run([runtime, "pull", IMAGE])
    inspected = _run([runtime, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", IMAGE])
    platform = inspected.stdout.strip()
    if platform not in {"linux/amd64", "linux/arm64"}:
        raise DevStackError(f"pinned PostgreSQL image has unsupported platform {platform!r}")


def _container_up(runtime: str, manifest: dict, role: str) -> None:
    name = manifest["containers"][role]
    existing = _inspect(runtime, name)
    if existing:
        _validate_owned(runtime, manifest, role, existing)
        if not existing.get("State", {}).get("Running"):
            _run([runtime, "start", name])
        return
    volume = manifest["volumes"][role]
    volume_info = _run([runtime, "volume", "inspect", volume], check=False)
    if volume_info.returncode:
        _run([runtime, "volume", "create", "--label", f"{STACK_LABEL}={STACK_VALUE}",
              "--label", f"{PROJECT_LABEL}={manifest['projectId']}", volume])
    else:
        try:
            metadata = json.loads(volume_info.stdout)[0]
        except (json.JSONDecodeError, IndexError) as exc:
            raise DevStackError(f"runtime returned invalid volume data for {volume}") from exc
        labels = metadata.get("Labels") or {}
        if labels.get(STACK_LABEL) != STACK_VALUE or labels.get(PROJECT_LABEL) != manifest["projectId"]:
            raise DevStackError(f"volume {volume} is not owned by this exact development stack")
    env_path = Path(manifest["envFiles"][role])
    if env_path.is_symlink() or not env_path.is_file() or env_path.stat().st_uid != os.getuid() or env_path.stat().st_mode & 0o077:
        raise DevStackError(f"private database environment file is missing or too permissive: {env_path}")
    _run([
        runtime, "run", "--detach", "--name", name,
        "--label", f"{STACK_LABEL}={STACK_VALUE}",
        "--label", f"{PROJECT_LABEL}={manifest['projectId']}",
        "--label", f"{ROLE_LABEL}={role}",
        "--env-file", str(env_path),
        "--volume", f"{volume}:/var/lib/postgresql/data",
        "--publish", "127.0.0.1::5432",
        IMAGE,
    ])


def _port(runtime: str, name: str) -> int:
    result = _run([runtime, "port", name, "5432/tcp"])
    match = re.search(r"127\.0\.0\.1:(\d+)", result.stdout)
    if not match:
        raise DevStackError(f"container {name} has no loopback-only PostgreSQL port mapping")
    return int(match.group(1))


def _wait_postgres(runtime: str, manifest: dict, role: str) -> None:
    name = manifest["containers"][role]
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        result = _run([runtime, "exec", name, "pg_isready", "-U", "kordex", "-d", f"kordex_{role}_service"], check=False)
        if result.returncode == 0:
            return
        time.sleep(1)
    logs = _run([runtime, "logs", "--tail", "40", name], check=False).stdout
    diagnostic = manifest.get("diagnostics")
    if diagnostic:
        _write_private(Path(diagnostic) / f"{role}-postgres.log", logs)
    raise DevStackError(f"PostgreSQL {role} did not become ready; bounded container logs saved under the local state directory")


def _create_database(runtime: str, manifest: dict, role: str, db_name: str) -> None:
    if not re.fullmatch(r"kdx_[a-f0-9]{16}_[a-z]+", db_name):
        raise DevStackError("refusing unexpected disposable database name")
    name = manifest["containers"][role]
    exists = _run([runtime, "exec", name, "psql", "-U", "kordex", "-d", f"kordex_{role}_service",
                   "-tAc", "SELECT 1 FROM pg_database WHERE datname = '" + db_name + "'"], check=False)
    if exists.returncode:
        raise DevStackError(f"could not inspect PostgreSQL {role} database state")
    if exists.stdout.strip() == "1":
        raise DevStackError("disposable database identity collision; choose a new check ID")
    _run([runtime, "exec", name, "createdb", "-U", "kordex", db_name])


def _drop_database(runtime: str, manifest: dict, role: str, db_name: str) -> None:
    if not re.fullmatch(r"kdx_[a-f0-9]{16}_[a-z]+", db_name):
        raise DevStackError("refusing to remove a database outside this disposable check")
    _run([runtime, "exec", manifest["containers"][role], "dropdb", "--if-exists", "-U", "kordex", db_name])


def _database_url(role: str, db_name: str, port: int, env_path: Path) -> str:
    values = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        key, value = line.split("=", 1)
        values[key] = value
    return f"postgresql://kordex:{quote(values['POSTGRES_PASSWORD'], safe='')}@127.0.0.1:{port}/{db_name}?sslmode=disable"


def _ensure_stack(root: Path, runtime: str) -> dict:
    if not _manifest_path(root).exists():
        manifest = _new_manifest(root, runtime)
    else:
        manifest = _read_manifest(root)
        runtime = _runtime(manifest)
    manifest["diagnostics"] = str(root / "diagnostics")
    (root / "diagnostics").mkdir(mode=PRIVATE_DIR_MODE, exist_ok=True)
    os.chmod(root / "diagnostics", PRIVATE_DIR_MODE)
    _ensure_image(runtime)
    for role in DB_ROLES:
        _container_up(runtime, manifest, role)
        _wait_postgres(runtime, manifest, role)
    ports = {role: _port(runtime, manifest["containers"][role]) for role in DB_ROLES}
    manifest["ports"] = ports
    _write_private(_manifest_path(root), json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    return manifest


def action_up(root: Path) -> int:
    runtime = _require_tools()
    manifest = _ensure_stack(root, runtime)
    print(f"development PostgreSQL stack ready ({manifest['projectId']}); state preserved at {root}")
    for role in DB_ROLES:
        print(f"  {role}: {manifest['containers'][role]} on 127.0.0.1:{manifest['ports'][role]}")
    print("Generated identities: development-only, outside repository; see stack manifest for location")
    return 0


def action_status(root: Path) -> int:
    manifest = _read_manifest(root)
    runtime = _runtime(manifest)
    for role in DB_ROLES:
        obj = _inspect(runtime, manifest["containers"][role])
        if not obj:
            print(f"{role}: missing")
            return 1
        _validate_owned(runtime, manifest, role, obj)
        running = bool(obj.get("State", {}).get("Running"))
        port = _port(runtime, manifest["containers"][role]) if running else None
        if running:
            result = _run([runtime, "exec", manifest["containers"][role], "pg_isready", "-U", "kordex",
                           "-d", f"kordex_{role}_service"], check=False)
            healthy = result.returncode == 0
            print(f"{role}: {'healthy' if healthy else 'unhealthy'} 127.0.0.1:{port}")
            if not healthy:
                return 1
        else:
            print(f"{role}: stopped")
    return 0


def action_down(root: Path) -> int:
    manifest = _read_manifest(root)
    runtime = _runtime(manifest)
    owned: list[tuple[str, dict]] = []
    for role in DB_ROLES:
        name = manifest["containers"][role]
        obj = _inspect(runtime, name)
        if not obj:
            continue
        _validate_owned(runtime, manifest, role, obj)
        owned.append((role, obj))
    for role, obj in owned:
        name = manifest["containers"][role]
        if obj.get("State", {}).get("Running"):
            _run([runtime, "stop", "--time", "15", name])
    print(f"development services stopped; PostgreSQL volumes and identities preserved at {root}")
    return 0


def action_check(root: Path) -> int:
    runtime = _require_tools()
    manifest = _ensure_stack(root, runtime)
    check_id = secrets.token_hex(8)
    names = {
        "trust": f"kdx_{check_id}_trust",
        "recovery": f"kdx_{check_id}_recovery",
        "witness": f"kdx_{check_id}_witness",
        "replay": f"kdx_{check_id}_replay",
    }
    for role in ("primary", "recovery", "witness"):
        db_name = names["trust"] if role == "primary" else names[role]
        _create_database(runtime, manifest, role, db_name)
    _create_database(runtime, manifest, "primary", names["replay"])
    primary_port = manifest["ports"]["primary"]
    env = os.environ.copy()
    primary_env = Path(manifest["envFiles"]["primary"])
    recovery_env = Path(manifest["envFiles"]["recovery"])
    witness_env = Path(manifest["envFiles"]["witness"])
    env.update({
        "KORDEX_TEST_DATABASE_URL": _database_url("primary", names["trust"], primary_port, primary_env),
        "KORDEX_RECOVERY_TEST_DATABASE_URL": _database_url("recovery", names["recovery"], manifest["ports"]["recovery"], recovery_env),
        "KORDEX_WITNESS_TEST_DATABASE_URL": _database_url("witness", names["witness"], manifest["ports"]["witness"], witness_env),
        "KORDEX_TEST_PG_CONTAINER": manifest["containers"]["primary"],
        "KORDEX_TRUST_TEST_DATABASE_NAME": names["trust"],
        "KORDEX_REPLAY_TEST_DATABASE_NAME": names["replay"],
        "KORDEX_DEV_TRUST_FIXTURE_DIR": manifest["identities"],
        "KORDEX_DEV_PROFILE": "local-disposable",
    })
    replay_env = env.copy()
    replay_env["KORDEX_TEST_DATABASE_URL"] = _database_url(
        "primary", names["replay"], primary_port, primary_env
    )
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log_path = root / "diagnostics" / f"dev-check-{timestamp}-{check_id}.log"
    commands = [
        [sys.executable, "-m", "unittest", "tests.infrastructure.test_m3_reference_trust_state_e2e.TestM3ReferenceTrustStateRealPostgresE2E", "-v"],
        [sys.executable, "-m", "unittest", "tests.infrastructure.test_m3_reference_replay_registry_e2e.TestReplayRegistryRealPostgresE2E", "-v"],
    ]
    sections = []
    failures = []
    for command, command_env in zip(commands, (env, replay_env), strict=True):
        try:
            result = subprocess.run(command, cwd=REPO_ROOT, env=command_env, capture_output=True, text=True, timeout=900)
            output = result.stdout + result.stderr
            returncode = result.returncode
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            output = stdout + stderr + "\nlocal E2E suite exceeded the 15-minute safety timeout\n"
            returncode = 124
        # Passwords and tokens are never expected in test output; scrub known values defensively.
        for env_path in (primary_env, recovery_env, witness_env):
            for line in env_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("POSTGRES_PASSWORD="):
                    output = output.replace(line.split("=", 1)[1], "[REDACTED]")
        output = _sanitize_output(output)
        sections.append("$ " + " ".join(command) + "\n" + output)
        if returncode:
            failures.append(returncode)
    cleaned = False
    if not failures:
        try:
            _drop_database(runtime, manifest, "primary", names["trust"])
            _drop_database(runtime, manifest, "primary", names["replay"])
            _drop_database(runtime, manifest, "recovery", names["recovery"])
            _drop_database(runtime, manifest, "witness", names["witness"])
            cleaned = True
            sections.append("scratch databases created by this successful check were removed")
        except DevStackError as exc:
            failures.append(1)
            sections.append("scratch database cleanup failed: " + _safe_diagnostic(str(exc)))
    else:
        sections.append("failed-check databases were retained for diagnosis")
    _write_private(log_path, "\n".join(sections))
    manifest["databaseNames"][check_id] = {"databases": names, "cleaned": cleaned}
    manifest["lastCheck"] = {"id": check_id, "log": str(log_path), "passed": not failures, "completedAt": int(time.time())}
    _write_private(_manifest_path(root), json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    if failures:
        print(f"development E2E failed; complete diagnostics (mode 0600): {log_path}", file=sys.stderr)
        for section in sections:
            tail = "\n".join(section.splitlines()[-18:])
            print(tail, file=sys.stderr)
        return 1
    print(f"development trust E2E passed; detailed diagnostics (mode 0600): {log_path}")
    print("Verified real Go trust-state, recovery signer, replay registry, and PostgreSQL-backed suites.")
    print("This local disposable integration result is not production trust or M3 acceptance.")
    return 0


def action_reset(root: Path, confirm_project: str | None) -> int:
    manifest = _read_manifest(root)
    if confirm_project != manifest["projectId"]:
        raise DevStackError(f"destructive reset requires --confirm-project {manifest['projectId']}")
    runtime = _runtime(manifest)
    containers: list[str] = []
    for role in DB_ROLES:
        name = manifest["containers"][role]
        obj = _inspect(runtime, name)
        if obj:
            _validate_owned(runtime, manifest, role, obj)
            containers.append(name)
    volumes: list[str] = []
    for volume in manifest["volumes"].values():
        info = _run([runtime, "volume", "inspect", volume], check=False)
        if not info.returncode:
            metadata = json.loads(info.stdout)[0]
            labels = metadata.get("Labels") or {}
            if labels.get(STACK_LABEL) != STACK_VALUE or labels.get(PROJECT_LABEL) != manifest["projectId"]:
                raise DevStackError(f"refusing to remove unowned volume {volume}")
            volumes.append(volume)
    # Validate every resource before the first destructive operation.
    for name in containers:
        _run([runtime, "rm", "--force", name])
    for volume in volumes:
        _run([runtime, "volume", "rm", volume])
    shutil.rmtree(root)
    print("explicit destructive reset removed only this development stack's containers, volumes, and identities")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "check", "status", "down", "reset"))
    parser.add_argument("--confirm-project", help="exact project ID required for destructive reset")
    args = parser.parse_args(argv)
    try:
        root = state_root()
        with _state_lock(root):
            if args.action == "up":
                return action_up(root)
            if args.action == "check":
                return action_check(root)
            if args.action == "status":
                return action_status(root)
            if args.action == "down":
                return action_down(root)
            return action_reset(root, args.confirm_project)
    except DevStackError as exc:
        print(f"local development trust stack: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
