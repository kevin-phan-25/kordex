#!/usr/bin/env python3
"""Exercise a disposable PostgreSQL image on its target architecture."""

from __future__ import annotations

import os
import secrets
import subprocess
import time
import uuid


def docker(args: list[str], *, env: dict[str, str] | None = None,
           capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    process_env = os.environ.copy()
    if env:
        process_env.update(env)
    result = subprocess.run(["docker", *args], env=process_env, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None)
    if capture and result.stdout:
        # The local Podman Docker-CLI shim emits this informational line before
        # command output; GitHub's Docker Engine does not.
        output = "\n".join(line for line in result.stdout.splitlines()
                            if line != "Emulate Docker CLI using podman. Create /etc/containers/nodocker to quiet msg.")
        result = subprocess.CompletedProcess(result.args, result.returncode, output)
    if check and result.returncode:
        # Arguments contain only variable names; the generated password is passed
        # through the process environment and is never included in this error.
        raise RuntimeError(f"docker command failed ({result.returncode}): {' '.join(args)}\n{result.stdout or ''}")
    return result


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--platform", required=True, choices=("linux/amd64", "linux/arm64"))
    args = parser.parse_args()

    expected_arch = {"linux/amd64": "amd64", "linux/arm64": "arm64"}[args.platform]
    name = "kordex-postgres-eval-" + uuid.uuid4().hex[:12]
    volume = name + "-data"
    network = name + "-network"
    password = secrets.token_urlsafe(24)
    environment = {"POSTGRES_USER": "kordex_eval", "POSTGRES_PASSWORD": password,
                   "POSTGRES_DB": "kordex_eval", "POSTGRES_HOST_AUTH_METHOD": "scram-sha-256",
                   "PGDATA": "/var/lib/postgresql/data/pgdata"}
    image_platform = docker(["image", "inspect", args.image, "--format", "{{.Os}}/{{.Architecture}}"], capture=True).stdout.strip()
    if image_platform != args.platform:
        raise RuntimeError(f"loaded image platform mismatch: expected {args.platform}, got {image_platform}")

    docker(["volume", "create", volume], capture=True)
    docker(["network", "create", network], capture=True)
    try:
        # This disposable volume starts empty. Prepare its numeric owner explicitly,
        # then run PostgreSQL as the same UID/GID used by the GKE deployment.
        docker(["run", "--rm", "--platform", args.platform, "--user", "0:0", "--volume", f"{volume}:/volume",
                "--entrypoint", "/bin/sh", args.image, "-ec", "chown 999:999 /volume"], capture=True)
        docker(["run", "--detach", "--platform", args.platform, "--name", name, "--network", network,
                "--network-alias", "pg-evaluation", "--user", "999:999",
                "--mount", f"type=volume,src={volume},dst=/var/lib/postgresql/data",
                "--env", "POSTGRES_USER", "--env", "POSTGRES_PASSWORD", "--env", "POSTGRES_DB",
                "--env", "POSTGRES_HOST_AUTH_METHOD",
                "--env", "PGDATA", args.image], env=environment, capture=True)

        def psql(sql: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
            result = docker(["run", "--rm", "--platform", args.platform, "--network", network, "--env", "PGPASSWORD",
                             "--entrypoint", "psql", args.image, "-X", "-h", "pg-evaluation",
                             "-U", "kordex_eval", "-d", "kordex_eval", "-At", "-v", "ON_ERROR_STOP=1",
                             "-c", sql], env={"PGPASSWORD": password}, capture=True, check=check)
            return result

        def wait_ready() -> None:
            # pg_isready against the local socket can report ready before TCP
            # startup/recovery is complete. Probe through the same authenticated
            # TCP path used by the data checks and only proceed after SQL works.
            deadline = time.monotonic() + 90
            last_error = ""
            while time.monotonic() < deadline:
                result = psql("SELECT 1;", check=False)
                if result.returncode == 0 and (result.stdout or "").strip() == "1":
                    return
                last_error = (result.stdout or "")[-2000:]
                time.sleep(2)
            logs = docker(["logs", name], capture=True, check=False).stdout or ""
            raise RuntimeError("PostgreSQL did not become SQL-ready over authenticated TCP; "
                               f"last probe output:\n{last_error}\ncontainer logs follow:\n{logs[-8000:]}")

        wait_ready()
        identity = docker(["exec", "--env", "EXPECTED_ARCH", name, "/bin/sh", "-ec",
                           "test \"$(id -u)\" = 999; test \"$(id -g)\" = 999; "
                           "test \"$(readlink -f \"$PGDATA\")\" = /var/lib/postgresql/data/pgdata; "
                           "test \"$(uname -m)\" = \"$(case \"$EXPECTED_ARCH\" in amd64) echo x86_64;; arm64) echo aarch64;; esac)\"; "
                           "stat -c '%u:%g' \"$PGDATA\""], env={"EXPECTED_ARCH": expected_arch}, capture=True).stdout.strip()
        if identity != "999:999":
            raise RuntimeError(f"unexpected PGDATA ownership: {identity!r}")
        version = (psql("SHOW server_version;").stdout or "").strip()
        if not version.startswith("17."):
            raise RuntimeError(f"unexpected PostgreSQL major version: {version}")
        psql("CREATE TABLE lifecycle_eval (version integer PRIMARY KEY, sample text NOT NULL); "
             "CREATE INDEX lifecycle_eval_sample_idx ON lifecycle_eval (sample); "
             "INSERT INTO lifecycle_eval VALUES (17, 'Kordex α résumé Ångström'); "
             "CREATE TABLE schema_migrations (version integer PRIMARY KEY); "
             "INSERT INTO schema_migrations VALUES (17);")
        before = psql("SELECT version || '|' || sample FROM lifecycle_eval ORDER BY sample; "
                      "SELECT max(version) FROM schema_migrations;").stdout or ""
        if "Kordex α résumé Ångström" not in before or not before.rstrip().endswith("17"):
            raise RuntimeError("initial SQL, UTF-8 data, or migration marker verification failed")
        rejected = docker(["run", "--rm", "--platform", args.platform, "--network", network, "--env", "PGPASSWORD",
                           "--entrypoint", "psql", args.image, "-X", "-h", "pg-evaluation",
                           "-U", "kordex_eval", "-d", "kordex_eval", "-At", "-c", "SELECT 1;"],
                          env={"PGPASSWORD": "intentionally-invalid"}, capture=True, check=False)
        if rejected.returncode == 0:
            raise RuntimeError("PostgreSQL accepted an invalid TCP password")

        docker(["restart", name], capture=True)
        wait_ready()
        after = psql("SELECT version || '|' || sample FROM lifecycle_eval ORDER BY sample; "
                     "SELECT max(version) FROM schema_migrations;").stdout or ""
        if after != before:
            raise RuntimeError("database rows or index ordering changed after container restart")
        print(f"PostgreSQL {version}; image and runtime platform {args.platform}; UID/GID 999:999; "
              "PGDATA contract, password authentication, UTF-8 indexed data, migration marker, and restart persistence passed")
    finally:
        docker(["rm", "--force", name], capture=True, check=False)
        docker(["network", "rm", network], capture=True, check=False)
        docker(["volume", "rm", "--force", volume], capture=True, check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
