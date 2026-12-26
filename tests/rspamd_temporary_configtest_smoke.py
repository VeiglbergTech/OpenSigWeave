#!/usr/bin/env python3
"""Reproduce Mailcow 4.2.3's one-off Rspamd initialization requirement.

This test uses a synthetic Lua probe and the official immutable multi-arch
Mailcow Rspamd image. It proves that bypassing the image entrypoint leaves the
Lua cjson module unavailable, then exercises the exact initialization script
used by the adapter. No Mailcow host files, credentials, or persistent volumes
are mounted.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import types


ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "ghcr.io/mailcow/rspamd:4.2.3-1"
    "@sha256:f3297589f88eb6c268ba43c1a075b0f90c7593b929349b81fb3fe97531e7794e"
)
PROBE = b'local cjson = require "cjson"\nassert(type(cjson.encode) == "function")\n'


def adapter_module():
    source = (ROOT / "adapters/mailcow/osw-adapter.sh").read_text(encoding="utf-8")
    body = source.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
    module = types.ModuleType("rspamd_configtest_smoke_adapter")
    exec(compile(body, "osw-adapter.sh", "exec"), module.__dict__)
    return module


def run_compose(root: Path, project: str, *args: str) -> subprocess.CompletedProcess:
    command = [
        "docker", "--host", "unix:///var/run/docker.sock", "compose",
        "--project-directory", str(root), "-p", project, *args,
    ]
    return subprocess.run(
        command, cwd=root, env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=False,
    )


def main() -> None:
    version = subprocess.run(
        ["docker", "--host", "unix:///var/run/docker.sock", "compose", "version", "--short"],
        env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True,
    ).stdout.decode("ascii", errors="replace").strip().removeprefix("v")
    if version != "5.8.1":
        raise SystemExit("Rspamd configtest smoke requires Docker Compose 5.8.1")

    with tempfile.TemporaryDirectory(prefix="osw-rspamd-init-", dir="/var/lib") as name:
        root = Path(name)
        project = "osw-rspamd-init-" + root.name.rsplit("-", 1)[-1]
        (root / "cjson_probe.lua").write_bytes(PROBE)
        (root / "compose.yaml").write_text(
            "services:\n"
            "  rspamd-mailcow:\n"
            f"    image: {IMAGE}\n"
            "    volumes:\n"
            "      - type: bind\n"
            "        source: ./cjson_probe.lua\n"
            "        target: /etc/rspamd/plugins.d/osw-init-regression.lua\n"
            "        read_only: true\n"
            "        bind:\n"
            "          create_host_path: false\n",
            encoding="ascii",
        )

        try:
            rspamd_version = run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "rspamadm",
                "rspamd-mailcow", "--version",
            )
            if rspamd_version.returncode != 0 or b"4.2.3" not in rspamd_version.stdout + rspamd_version.stderr:
                raise SystemExit("Pinned Rspamd image did not report version 4.2.3")

            bypassed = run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "rspamadm",
                "rspamd-mailcow", "configtest",
            )
            output = (bypassed.stdout + bypassed.stderr).lower()
            if bypassed.returncode == 0 or b"cjson" not in output:
                raise SystemExit("Entry-point bypass did not reproduce the missing cjson failure")

            adapter = adapter_module()
            adapter.COMPOSE_OPERATION = "install"
            fixed_output = adapter.compose_at(
                root, "temporary_rspamd_configtest", "run", "--rm", "--no-deps",
                "--entrypoint", "/bin/sh", "rspamd-mailcow", "-ec",
                adapter.TEMP_RSPAMD_CONFIGTEST_SCRIPT,
            )
            if b"syntax OK" not in fixed_output:
                raise SystemExit("Initialized temporary Rspamd configtest did not pass")
        finally:
            run_compose(root, project, "down", "--remove-orphans")

    print("Rspamd 4.2.3 / Docker Compose 5.8.1 temporary configtest smoke passed")


if __name__ == "__main__":
    main()
