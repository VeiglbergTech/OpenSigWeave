#!/usr/bin/env python3
"""Real Docker Compose mount smoke in a disposable local CI project.

The image is the same pinned Alpine PostgreSQL image already used by the
unit job. Its entrypoint is replaced by a small process that simulates
Mailcow's ownership rewrite of the old mount. This is not real Rspamd
or SMTP acceptance. No production Mailcow path or service is touched.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from core.domain_failure_policy import build_snapshot
from scripts import mailcow_policy_mount as mount
from scripts import mailcow_setup as setup
from scripts import sync_domain_policy as sync

IMAGE = "postgres:17-alpine@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065"


def compose(root: Path, *args: str, check: bool = True):
    return subprocess.run(
        ["docker", "compose", *args], cwd=root, text=True,
        capture_output=True, check=check, timeout=90,
    )


def verify_global_manager_launcher(base: Path) -> None:
    """Run the actual generated launcher with real management modules."""
    runtime = base / "manager-runtime"
    runtime.mkdir(mode=0o755)
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    for name in ("osw_adapter.py", "mailcow_lifecycle.py", "mailcow_setup.py",
                 "mailcow_policy_mount.py", "adapter_lock.py", "sync_domain_policy.py"):
        target = runtime / name
        shutil.copyfile(scripts / name, target)
        target.chmod(0o644)
    launcher = base / "osw-adapter"
    # The only fixture substitution is the install location. Exercise the
    # identical production shebang, ownership checks and module loading.
    launcher.write_bytes(setup.launcher_bytes().replace(
        b"/usr/local/lib/opensigweave-mailcow", str(runtime).encode()))
    launcher.chmod(0o755)
    poison = base / "poison"
    poison.mkdir()
    (poison / "osw_adapter.py").write_text("raise RuntimeError('untrusted PYTHONPATH')\n")
    env = dict(os.environ, PYTHONPATH=str(poison))
    report = subprocess.run([str(launcher), "version", "--json"], env=env,
                            cwd=poison, capture_output=True, text=True, check=True, timeout=15)
    result = json.loads(report.stdout)
    assert result["supported_adapters"] == ["mailcow_rspamd"]
    assert result["manager_version"] and result["smtp_verified"] is False
    # An unsafe sibling must be rejected before importing anything.
    (runtime / "mailcow_lifecycle.py").chmod(0o666)
    denied = subprocess.run([str(launcher), "version", "--json"], env=env,
                            capture_output=True, text=True, timeout=15)
    assert denied.returncode == 5
    print("Isolated global manager launcher smoke passed")


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run this disposable CI test as root")
    for key in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "COMPOSE_PATH_SEPARATOR",
                "COMPOSE_PROFILES"):
        os.environ.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="osw-policy-smoke-", dir="/var/lib") as name:
        base = Path(name)
        verify_global_manager_launcher(base)
        # A non-root worker inside the bind needs traversal of the mounted
        # directory, not access to the host fixture's private parent.
        root = base / "mailcow"
        root.mkdir()
        old = root / "data/conf/rspamd/local.d/opensigweave-policy"
        old.mkdir(parents=True)
        old_file = old / "policy.json"
        old_file.write_text("legacy fixture\n")
        config = root / "docker-compose.yml"
        config.write_text(json.dumps({
            "name": base.name.lower(),
            "services": {"rspamd-mailcow": {
                "image": IMAGE,
                "entrypoint": ["sh", "-c"],
                "command": ["chown -R 65534:65534 /legacy-policy && exec sleep 600"],
                "volumes": [{"type": "bind", "source": str(old),
                             "target": "/legacy-policy"}],
            }},
        }))
        config_before = config.read_bytes()
        with patch.object(mount, "POLICY_DIRECTORY", base / "policy"):
            target = mount.ensure_policy_directory()
            first = build_snapshot([SimpleNamespace(domain_name="example.test",
                        is_active=True, signature_required=False)])
            second = build_snapshot([SimpleNamespace(domain_name="example.test",
                        is_active=True, signature_required=True)])
            sync.atomic_install(first, target)
            assert target.stat().st_uid == 0
            override_sha = mount.publish_override(root)
            project = mount.verify_effective_config(mount.effective_config(root))
            try:
                compose(root, "up", "-d", "--no-deps", "--pull", "never", "rspamd-mailcow")
                mount.verify_running(root, project=project)
                def read_policy():
                    output = compose(root, "exec", "-T", "--user", "65534:65534",
                                     "rspamd-mailcow", "cat",
                                     "/etc/opensigweave-policy/policy.json").stdout
                    return json.loads(output)
                def worker_access():
                    compose(root, "exec", "-T", "--user", "65534:65534",
                            "rspamd-mailcow", "sh", "-c",
                            "test -r /etc/opensigweave-policy/policy.json && "
                            "test ! -w /etc/opensigweave-policy/policy.json && "
                            "test ! -w /etc/opensigweave-policy")
                    denied = compose(root, "exec", "-T", "--user", "0:0",
                                     "rspamd-mailcow", "sh", "-c",
                                     "printf tamper > /etc/opensigweave-policy/policy.json",
                                     check=False)
                    assert denied.returncode != 0, "Even container root must not write policy"
                worker_access()
                assert read_policy() == first
                old_id = compose(root, "ps", "-q", "rspamd-mailcow").stdout.strip()
                assert old_id
                sync.atomic_install(second, target)
                assert read_policy() == second
                assert compose(root, "ps", "-q", "rspamd-mailcow").stdout.strip() == old_id
                compose(root, "restart", "rspamd-mailcow")
                mount.verify_running(root, project=project)
                worker_access()
                assert read_policy() == second
                compose(root, "up", "-d", "--no-deps", "--pull", "never",
                        "--force-recreate", "rspamd-mailcow")
                mount.verify_running(root, project=project)
                worker_access()
                assert read_policy() == second
                assert compose(root, "ps", "-q", "rspamd-mailcow").stdout.strip() != old_id
                assert old_file.stat().st_uid == 65534, "Legacy owner rewrite was not exercised"
                assert target.stat().st_uid == target.parent.stat().st_uid == 0
                assert target.stat().st_mode & 0o777 == 0o644
                assert target.parent.stat().st_mode & 0o777 == 0o755
                assert config.read_bytes() == config_before
                assert mount.publish_override(root, recorded_sha=override_sha) == override_sha
            finally:
                compose(root, "down", "--remove-orphans")
            mount.remove_owned_override(root, override_sha)
            assert not (root / mount.OVERRIDE_NAME).exists()
            assert config.read_bytes() == config_before
    print("Disposable Compose policy bind smoke passed; real Mailcow SMTP not tested")


if __name__ == "__main__":
    main()
