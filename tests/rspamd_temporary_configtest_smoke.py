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
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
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
        (root / "rspamd.local.lua").write_bytes(PROBE)
        (root / "rspamd.local.lua").chmod(0o644)
        module_root = ROOT / "adapters/mailcow/rspamd"
        module_names = (
            "opensigweave.lua", "opensigweave_cid.lua", "opensigweave_domain_policy.lua",
            "opensigweave_mime.lua", "opensigweave_runtime.lua",
        )
        module_mounts = []
        for module_name in module_names:
            shutil.copyfile(module_root / module_name, root / module_name)
            (root / module_name).chmod(0o644)
            target = "/etc/rspamd/plugins.d/opensigweave.lua" if module_name == "opensigweave.lua" else f"/etc/rspamd/lua/{module_name}"
            module_mounts.append((f"./{module_name}", target, True))

        engine_key = secrets.token_urlsafe(48)
        (root / "rspamd.conf.local").write_text(
            '.include(try=false) "/etc/osw-adapter/opensigweave.conf"\n', encoding="ascii"
        )
        (root / "rspamd.conf.local").chmod(0o644)
        (root / "opensigweave.conf").write_text(
            "opensigweave {\n"
            '  api_url = "https://engine.example.test/api/v1/engine/signatures/";\n'
            f'  engine_api_key = "{engine_key}";\n'
            '  failure_policy = "enabled";\n'
            '  domain_policy_file = "/etc/opensigweave-policy/policy.json";\n'
            "  policy_sync_interval_seconds = 30;\n"
            f'  runtime_installation_id = "{"a" * 32}";\n'
            f'  runtime_root_sha256 = "{"b" * 64}";\n'
            f'  runtime_source_commit = "{"c" * 40}";\n'
            f'  runtime_content_sha256 = "{"d" * 64}";\n'
            f'  runtime_config_revision = "{"e" * 64}";\n'
            '  runtime_engine_version = "2026.12-beta";\n'
            '  runtime_channel = "beta";\n'
            '  runtime_rspamd_version = "4.2.3";\n'
            '  domain_policy_runtime_file = "/etc/opensigweave-policy/runtime/policy.json";\n'
            "}\n",
            encoding="ascii",
        )
        (root / "opensigweave.conf").chmod(0o600)

        policy_root = root / "policy"
        runtime_root = policy_root / "runtime"
        runtime_root.mkdir(parents=True, mode=0o700)
        domains = {"example.test": True}
        canonical_domains = json.dumps(domains, sort_keys=True, separators=(",", ":")).encode("ascii")
        policy = {
            "format": "opensigweave-domain-policy-v2",
            "generated_at": int(time.time()),
            "policy_version": hashlib.sha256(canonical_domains).hexdigest(),
            "domains": domains,
        }
        (policy_root / "policy.json").write_text(json.dumps(policy, separators=(",", ":")), encoding="ascii")
        (policy_root / "policy.json").chmod(0o644)

        mounts = [
            ("./rspamd.conf.local", "/etc/rspamd/rspamd.conf.local", True),
            ("./rspamd.local.lua", "/etc/rspamd/rspamd.local.lua", True),
            ("./opensigweave.conf", "/etc/osw-adapter/opensigweave.conf", True),
            ("./policy", "/etc/opensigweave-policy", True),
            ("./policy/runtime", "/etc/opensigweave-policy/runtime", False),
            *module_mounts,
        ]
        compose_lines = ["services:", "  rspamd-mailcow:", f"    image: {IMAGE}", "    volumes:"]
        for source, target, read_only in mounts:
            compose_lines.extend((
                "      - type: bind", f"        source: {source}", f"        target: {target}",
                f"        read_only: {'true' if read_only else 'false'}", "        bind:",
                "          create_host_path: false",
            ))
        (root / "compose.yaml").write_text("\n".join(compose_lines) + "\n", encoding="ascii")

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
