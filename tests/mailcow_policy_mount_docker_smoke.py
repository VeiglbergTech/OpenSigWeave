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
from scripts import osw_adapter as manager, adapter_distribution as distribution, adapter_trust as trust, adapter_package as package, mailcow_lifecycle as lifecycle
from contextlib import ExitStack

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


def verify_central_storage(base: Path) -> None:
    """Root-owned real files, symlinks, Compose binds and full-removal safety."""
    root = base / "central-mailcow"
    conf = root / "data/conf/rspamd"
    for folder in (conf / "plugins.d", conf / "lua", conf / "local.d",
                   base / "central-bin", base / "central-units"):
        folder.mkdir(parents=True)
    (conf / "rspamd.conf.local").write_text("foreign { enabled = true; }\n")
    storage = root / "data/conf/osw-adapter"
    config = root / "docker-compose.yml"
    config.write_text(json.dumps({
        "name": base.name.lower() + "-central",
        "services": {"rspamd-mailcow": {
            "image": IMAGE, "entrypoint": ["sh", "-c"],
            "command": ["chown -R 65534:65534 /etc/rspamd/plugins.d && exec sleep 600"],
            "volumes": [
                {"type": "bind", "source": str(conf / "plugins.d"), "target": "/etc/rspamd/plugins.d"},
                {"type": "bind", "source": str(conf / "lua"), "target": "/etc/rspamd/lua", "read_only": True},
                {"type": "volume", "source": "mailcow-fixture", "target": "/fixture"},
            ],
        }},
        "volumes": {"mailcow-fixture": {}},
    }))
    original = config.read_bytes()
    with ExitStack() as stack:
        # Keep the actual host's /etc and /usr/local completely untouched.
        setup_paths = dict(STORAGE_ROOT=None, RUNTIME=base / "unused-runtime",
                           SECRET=base / "unused-etc/engine.key",
                           STATE=base / "unused-etc/install-state.json",
                           LEGACY_BACKUP=base / "unused-etc/legacy-backup.json",
                           UPDATE_BACKUP=base / "unused-etc/previous-managed.json",
                           JOURNAL=base / "unused-etc/transaction-pending.json",
                           LAUNCHER=base / "central-bin/osw-adapter",
                           SERVICE=base / "central-units/opensigweave-mailcow-policy.service",
                           TIMER=base / "central-units/opensigweave-mailcow-policy.timer")
        stack.enter_context(patch.multiple(setup, **setup_paths))
        stack.enter_context(patch.multiple(manager, CONFIG=base / "unused-manager/config.json",
                            BACKUP_DIR=base / "unused-backups", PUBLISHER_TRUST=base / "unused-manager/trust/publisher.json",
                            RELEASE_HISTORY=base / "unused-manager/trust/accepted-releases.json"))
        stack.enter_context(patch.multiple(mount, STORAGE_ROOT=None, RSPAMD_DIRECTORY=None,
                                          OVERRIDE_SOURCE=None, POLICY_DIRECTORY=base / "unused-policy"))
        stack.enter_context(patch.multiple(distribution, TRUST_STATE=distribution.TRUST_STATE,
                                          RELEASES=distribution.RELEASES, INSTALLED_RELEASE=distribution.INSTALLED_RELEASE))
        stack.enter_context(patch.object(trust, "TRUST_FILE", trust.TRUST_FILE))
        stack.enter_context(patch.object(manager, "_signed_modules", return_value=(package, distribution, trust)))
        assert setup.configure_storage(root, fresh=True)
        assert setup.STORAGE_ROOT == storage
        assert (storage / ".gitignore").read_bytes() == setup.STORAGE_IGNORE
        subprocess.run(["git", "init", "-q", str(root)], check=True, timeout=30)
        subprocess.run(["git", "-C", str(root), "check-ignore", str(storage / "private/engine.key")],
                       check=True, stdout=subprocess.DEVNULL, timeout=30)
        assert setup.installed_storage_root(str(setup.RUNTIME / "osw_adapter.py")) == root
        assert setup.SECRET.parent.stat().st_mode & 0o777 == 0o700
        assert manager.CONFIG.parent.stat().st_mode & 0o777 == 0o700
        assert manager.PUBLISHER_TRUST.parent.stat().st_mode & 0o777 == 0o700
        before = setup._snapshot(root)
        assert json.loads(before)["version"] == 6
        setup.atomic(setup.LAUNCHER, setup.launcher_bytes(), 0o755)
        setup.atomic(setup.SERVICE, b"service fixture\n")
        setup.atomic(setup.TIMER, b"timer fixture\n")
        for rel in setup.FILES.values():
            setup.atomic(setup.adapter_file(root, rel), b"module fixture\n")
        target = mount.ensure_policy_directory()
        first = build_snapshot([SimpleNamespace(domain_name="example.test",
                    is_active=True, signature_required=False)])
        sync.atomic_install(first, target)
        setup.atomic(setup.SECRET, b"k" * 40 + b"\n", 0o600)
        assert setup.LAUNCHER.is_symlink() and setup.SERVICE.is_symlink()
        wanted = setup.TIMER.parent / "timers.target.wants" / setup.TIMER.name
        wanted.parent.mkdir()
        wanted.symlink_to(setup._control_reference(setup.TIMER))
        with patch.object(setup, "run"), patch.object(setup.subprocess, "run",
                return_value=SimpleNamespace(stdout="linked\n")):
            setup._disable_timer()
        assert not os.path.lexists(wanted) and setup.TIMER.is_symlink()
        assert setup.checked_regular(setup.TIMER) == b"timer fixture\n"
        assert not setup.rspamd_references(root)
        override_sha = mount.publish_override(root)
        assert (root / mount.OVERRIDE_NAME).is_symlink()
        setup.set_rspamd_references(root, sorted(setup.FILES.values()))
        project = mount.verify_effective_config(mount.effective_config(root))
        actual = mount.effective_config(root)
        actual["services"]["other"] = {"volumes": [{"type": "bind", "source": str(storage),
                                                       "target": "/private"}]}
        try:
            mount.verify_effective_config(actual)
        except ValueError:
            pass
        else:
            raise AssertionError("Another service may not mount private storage")
        try:
            compose(root, "up", "-d", "--no-deps", "--pull", "never", "rspamd-mailcow")
            mount.verify_running(root, project=project)
            for rel in setup.FILES.values():
                path = "/etc/rspamd/" + rel
                assert compose(root, "exec", "-T", "--user", "65534:65534", "rspamd-mailcow",
                               "cat", path).stdout == "module fixture\n"
                denied = compose(root, "exec", "-T", "--user", "0:0", "rspamd-mailcow",
                                 "sh", "-c", 'printf tamper > "$1"', "test", path, check=False)
                assert denied.returncode != 0
            compose(root, "exec", "-T", "rspamd-mailcow", "sh", "-c",
                    "test ! -e /etc/osw-adapter/private/engine.key")
            assert json.loads(compose(root, "exec", "-T", "rspamd-mailcow", "cat",
                                      "/etc/opensigweave-policy/policy.json").stdout) == first
            rel = next(iter(setup.FILES.values()))
            setup.atomic(setup.adapter_file(root, rel), b"replaced fixture\n")
            assert compose(root, "exec", "-T", "rspamd-mailcow", "cat",
                           "/etc/rspamd/" + rel).stdout == "replaced fixture\n"
            assert mount.publish_override(root, recorded_sha=override_sha) == override_sha
        finally:
            compose(root, "down", "--remove-orphans")
        # No -v: unrelated Mailcow fixture volume must still exist.
        volume = project + "_mailcow-fixture"
        subprocess.run(["docker", "volume", "inspect", volume], check=True,
                       stdout=subprocess.DEVNULL, timeout=30)
        try:
            setup._restore_snapshot(root, before)
            assert not setup.rspamd_references(root)
            assert not os.path.lexists(setup.LAUNCHER)
            assert not os.path.lexists(root / mount.OVERRIDE_NAME)
            assert not setup.SECRET.exists()
            assert config.read_bytes() == original
            # Interrupted link-first publication must recover even if target was
            # never written (no generic acceptance of foreign symlinks).
            mount.create_reference(root / mount.OVERRIDE_NAME, mount.OVERRIDE_SOURCE)
            setup._restore_snapshot(root, before)
            assert not os.path.lexists(root / mount.OVERRIDE_NAME)
            # A bound, already deinstalled host can be fully removed.
            ctx = manager.Context("mailcow_rspamd", root, "beta")
            manager.save_config(ctx)
            setup.atomic(setup.LAUNCHER, setup.launcher_bytes(), 0o755)
            setup.atomic(setup.SECRET, b"k" * 40 + b"\n", 0o600)
            foreign = storage / "unrelated.txt"
            foreign.write_text("foreign")
            try:
                lifecycle._uninstall_inventory(ctx)
            except ValueError:
                pass
            else:
                raise AssertionError("Unrecognized file must block removal")
            assert foreign.read_text() == "foreign" and setup.SECRET.exists()
            foreign.unlink()
            secret_link = storage / "private/status-installation-id"
            secret_link.symlink_to(config)
            try:
                lifecycle._uninstall_inventory(ctx)
            except ValueError:
                pass
            else:
                raise AssertionError("Foreign symlink must block removal")
            secret_link.unlink()
            lifecycle._remove_uninstall_inventory(ctx)
            assert not storage.exists() and not os.path.lexists(setup.LAUNCHER)
            assert config.read_bytes() == original
            subprocess.run(["docker", "volume", "inspect", volume], check=True,
                           stdout=subprocess.DEVNULL, timeout=30)
        finally:
            # Explicitly clean only the disposable CI-created volume.
            subprocess.run(["docker", "volume", "rm", volume], check=True,
                           stdout=subprocess.DEVNULL, timeout=30)
    print("Central adapter storage / read-only Lua mounts / reference recovery / uninstall smoke passed")


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run this disposable CI test as root")
    for key in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "COMPOSE_PATH_SEPARATOR",
                "COMPOSE_PROFILES"):
        os.environ.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="osw-policy-smoke-", dir="/var/lib") as name:
        base = Path(name)
        verify_global_manager_launcher(base)
        verify_central_storage(base)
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
