#!/usr/bin/env python3
"""Exercise the exact current Mailcow Rspamd image and managed runtime mounts.

This test verifies the exact 4.3.2-1 image, Rspamd capability/config checks,
the accepted-heartbeat receipt logic, and Mailcow's silent console log
configuration. It also reproduces the nested-file bind failure under a
read-only /etc/rspamd/lua parent. No host Mailcow files, credentials, or
persistent volumes are mounted.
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
    "ghcr.io/mailcow/rspamd:4.3.2-1"
    "@sha256:1cb42d655b05d37111a2789d2839db58dc931126e77360588b7ad8c167eb0c69"
)
PROBE = b'local cjson = require "cjson"\nassert(type(cjson.encode) == "function")\n'


def adapter_module():
    source = (ROOT / "adapters/mailcow/osw-adapter.sh").read_text(encoding="utf-8")
    body = source.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
    module = types.ModuleType("rspamd_configtest_smoke_adapter")
    exec(compile(body, "osw-adapter.sh", "exec"), module.__dict__)
    return module


def docker_env() -> dict[str, str]:
    env = {"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"}
    if os.environ.get("DOCKER_CONFIG"):
        env["DOCKER_CONFIG"] = os.environ["DOCKER_CONFIG"]
    return env


def run_compose(root: Path, project: str, *args: str) -> subprocess.CompletedProcess:
    command = [
        "docker", "--host", "unix:///var/run/docker.sock", "compose",
        "--project-directory", str(root), "-p", project, *args,
    ]
    return subprocess.run(
        command, cwd=root, env=docker_env(),
        stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=False,
    )


def main() -> None:
    version = subprocess.run(
        ["docker", "--host", "unix:///var/run/docker.sock", "compose", "version", "--short"],
        env=docker_env(),
        stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True,
    ).stdout.decode("ascii", errors="replace").strip().removeprefix("v")
    if version != "5.8.1":
        raise SystemExit("Rspamd configtest smoke requires Docker Compose 5.8.1")

    with tempfile.TemporaryDirectory(prefix="osw-rspamd-init-", dir=ROOT.parent) as name:
        root = Path(name)
        project = "osw-rspamd-init-" + root.name.rsplit("-", 1)[-1]
        (root / "rspamd.local.lua").write_bytes(PROBE)
        (root / "rspamd.local.lua").chmod(0o644)
        (root / "logging.inc").write_text(
            'level = "silent";\ntype = "console";\nsystemd = false;\n', encoding="ascii"
        )
        (root / "logging.inc").chmod(0o644)
        shutil.copyfile(ROOT / "tests/rspamd_runtime_test.lua", root / "rspamd_runtime_test.lua")
        (root / "rspamd_runtime_test.lua").chmod(0o644)
        module_root = ROOT / "adapters/mailcow/rspamd"
        module_names = (
            "opensigweave.lua", "opensigweave_cid.lua", "opensigweave_domain_policy.lua",
            "opensigweave_mime.lua", "opensigweave_runtime.lua",
        )
        adapter = adapter_module()
        life = adapter.Lifecycle(root)
        module_dir = life.store / "active/rspamd"
        module_dir.mkdir(parents=True, mode=0o755)
        mailcow_lua = root / "mailcow-lua"
        mailcow_lua.mkdir(mode=0o755)
        (mailcow_lua / "mailcow-placeholder.lua").write_text("-- synthetic Mailcow Lua tree\n", encoding="ascii")
        for module_name in module_names:
            destination = module_dir / module_name
            shutil.copyfile(module_root / module_name, destination)
            destination.chmod(0o644)

        engine_key = secrets.token_urlsafe(48)
        (root / "rspamd.conf.local").write_text(
            '.include(try=false) "/etc/osw-adapter/opensigweave.conf"\n', encoding="ascii"
        )
        (root / "rspamd.conf.local").chmod(0o644)
        (life.paths["ucl"]).parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        life.paths["ucl"].write_text(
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
        life.paths["ucl"].chmod(0o600)

        policy_root = life.store / "policy"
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

        common_mounts = [
            ("./rspamd.conf.local", "/etc/rspamd/rspamd.conf.local", True),
            ("./rspamd.local.lua", "/etc/rspamd/rspamd.local.lua", True),
            ("./logging.inc", "/etc/rspamd/override.d/logging.inc", True),
            ("./rspamd_runtime_test.lua", "/tmp/rspamd_runtime_test.lua", True),
        ]

        def write_compose(mounts):
            compose_lines = ["services:", "  rspamd-mailcow:", f"    image: {IMAGE}", "    volumes:"]
            for source, target, read_only in mounts:
                compose_lines.extend((
                    "      - type: bind", f"        source: {source}", f"        target: {target}",
                    f"        read_only: {'true' if read_only else 'false'}", "        bind:",
                    "          create_host_path: false",
                ))
            (root / "compose.yaml").write_text("\n".join(compose_lines) + "\n", encoding="ascii")

        parent_mount = ("./mailcow-lua", "/etc/rspamd/lua", True)
        managed_volumes = adapter.strict_json(life.override())["services"]["rspamd-mailcow"]["volumes"]
        legacy_volumes = adapter.strict_json(life.legacy_override())["services"]["rspamd-mailcow"]["volumes"]
        as_mount = lambda volume: (volume["source"], volume["target"], volume["read_only"])
        fixed_mounts = [parent_mount, *(as_mount(volume) for volume in managed_volumes), *common_mounts]
        legacy_nested_mounts = [parent_mount, *(as_mount(volume) for volume in legacy_volumes), *common_mounts]
        write_compose(fixed_mounts)
        cjson_init_script = adapter.TEMP_RSPAMD_CONFIGTEST_SCRIPT.split(
            "printf 'OSW_RSPAMD_CONFIGTEST_STARTED\\n' >&2", 1
        )[0] + 'exec "$@"\n'

        def run_rspamd_with_cjson(*command):
            return run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "/bin/sh",
                "rspamd-mailcow", "-ec", cjson_init_script, "rspamd-command", *command,
            )

        try:
            rspamd_version = run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "rspamd",
                "rspamd-mailcow", "--version",
            )
            if rspamd_version.returncode != 0 or b"4.3.2-dev" not in rspamd_version.stdout + rspamd_version.stderr:
                raise SystemExit("Pinned Mailcow Rspamd 4.3.2-1 image did not report 4.3.2-dev")

            # Inspect the image's logging configuration without loading the
            # adapter module probe: this standalone fixture intentionally lacks
            # the entrypoint-created cjson link used by the later configtest.
            write_compose([
                mount for mount in fixed_mounts
                if mount[1] not in {"/etc/rspamd/rspamd.conf.local", "/etc/rspamd/rspamd.local.lua"}
            ])
            logging = run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "rspamadm",
                "rspamd-mailcow", "configdump", "logging",
            )
            logging_output = logging.stdout + logging.stderr
            if (logging.returncode != 0 or b'type = "console"' not in logging_output
                    or b'level = "silent"' not in logging_output):
                detail = logging_output.decode("utf-8", errors="replace")[:1024]
                raise SystemExit("Mailcow's silent Rspamd logger fixture did not resolve as expected: " + detail)

            # Reproduce the live failure: individual helper-file binds target
            # missing paths inside Mailcow's read-only parent Lua bind. runc
            # cannot create those mountpoints in the read-only mounted parent.
            write_compose(legacy_nested_mounts)
            nested_failure = run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "/bin/true",
                "rspamd-mailcow",
            )
            failure_text = (nested_failure.stdout + nested_failure.stderr).decode("utf-8", errors="replace").lower()
            if nested_failure.returncode == 0:
                raise SystemExit("Legacy nested Lua binds unexpectedly initialized under the read-only parent")
            if not any(marker in failure_text for marker in ("read-only file system", "permission denied")):
                raise SystemExit("Legacy nested Lua bind did not report the expected read-only mountpoint failure")
            if not any(marker in failure_text for marker in ("mount", "mkdir", "runc")):
                raise SystemExit("Legacy nested Lua bind failure did not identify container mount initialization")

            write_compose(fixed_mounts)
            bypassed = run_compose(
                root, project, "run", "--rm", "--no-deps", "--entrypoint", "rspamadm",
                "rspamd-mailcow", "configtest",
            )
            output = (bypassed.stdout + bypassed.stderr).lower()
            if bypassed.returncode == 0 or b"cjson" not in output:
                raise SystemExit("Entry-point bypass did not reproduce the missing cjson failure")

            adapter.COMPOSE_OPERATION = "install"
            fixed_volumes = adapter.strict_json(life.override())["services"]["rspamd-mailcow"]["volumes"]
            fixed_targets = {volume["target"] for volume in fixed_volumes}
            if "/etc/osw-adapter/lua" not in fixed_targets or "/etc/opensigweave-runtime" not in fixed_targets:
                raise SystemExit("Adapter override omits the dedicated or rollback-compatible Lua directory mount")
            if any(target.startswith("/etc/rspamd/lua/opensigweave_") for target in fixed_targets):
                raise SystemExit("Adapter override still nests individual helpers under Mailcow's Lua mount")
            fixed_output = adapter.compose_at(
                root, "temporary_rspamd_configtest", "run", "--rm", "--no-deps",
                "--entrypoint", "/bin/sh", "rspamd-mailcow", "-ec",
                adapter.TEMP_RSPAMD_CONFIGTEST_SCRIPT,
            )
            if b"syntax OK" not in fixed_output:
                raise SystemExit("Initialized temporary Rspamd configtest did not pass")

            module_probe = run_rspamd_with_cjson("rspamadm", "configdump", "-m")
            module_output = module_probe.stdout + module_probe.stderr
            modules = adapter.rspamd_modules_from_output(module_output.decode("ascii", errors="replace"))
            if (module_probe.returncode != 0 or modules is None or "opensigweave" not in modules[0]
                    or "opensigweave" in modules[1]):
                detail = module_output.decode("utf-8", errors="replace")[:4096]
                raise SystemExit("Exact Mailcow image did not register the managed OpenSigWeave module: " + detail)

            runtime = run_rspamd_with_cjson(
                "rspamadm", "lua", "/tmp/rspamd_runtime_test.lua",
                "/etc/osw-adapter/lua/opensigweave_runtime.lua",
            )
            if runtime.returncode != 0 or b"accepted heartbeat receipt" not in runtime.stdout + runtime.stderr:
                detail = (runtime.stdout + runtime.stderr).decode("utf-8", errors="replace")[:4096]
                raise SystemExit("Rspamd 4.3.2 Lua runtime did not publish its accepted heartbeat receipt: " + detail)
        finally:
            run_compose(root, project, "down", "--remove-orphans")

    print("Rspamd 4.3.2-1 / Docker Compose 5.8.1 runtime and configtest smoke passed")


if __name__ == "__main__":
    main()
