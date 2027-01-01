"""Regression tests for the verified, data-free updater bootstrap."""
from __future__ import annotations

import json
import os
import pty
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch

from scripts import updater_bootstrap as boot

BASE = "1" * 40
TARGET = "2" * 40
NEW_TARGET = "3" * 40


class UpdaterBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / ".git").mkdir()
        self.payload = {name: ("verified:" + name + "\n").encode() for name in boot.FILES}
        self.payload["scripts/osw_lifecycle.py"] = b"# lifecycle entrypoint\n"
        self.payload["scripts/deploy_common.py"] = b"# deployment helpers\n"
        self.payload["osw.sh"] = b"#!/bin/sh\n# original installed entrypoint\n"
        self.original = self.payload["osw.sh"]
        (self.root / "osw.sh").write_bytes(self.original)
        self.persistent = self.root / "volumes" / "signature.dat"
        self.persistent.parent.mkdir()
        self.persistent.write_bytes(b"persistent-data\n")
        self.env_patch = patch.dict(os.environ, {}, clear=False)
        self.env_patch.start()
        os.environ.pop(boot.MARKER, None)
        self.addCleanup(self.env_patch.stop)
        self.addCleanup(self.temp.cleanup)

    def beta_source(self):
        def git(*args):
            if args[:2] == ("merge-base", BASE):
                return BASE
            if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
                return TARGET
            return ""

        return (
            patch.object(boot.host, "pristine"),
            patch.object(boot.host, "current_sha", return_value=BASE),
            patch.object(boot.host, "remote_sha", return_value=TARGET),
            patch.object(boot.host, "git", side_effect=git),
            patch.object(boot, "_verified_git_file", side_effect=lambda _root, _target, rel: self.payload[rel]),
        )

    def test_beta_success_is_atomic_and_preserves_head_deployment_and_data(self):
        with self.beta_source()[0], self.beta_source()[1], self.beta_source()[2], \
             self.beta_source()[3], self.beta_source()[4]:
            self.assertEqual(boot.bootstrap(self.root, "beta"), TARGET)

        active = json.loads((self.root / ".opensigweave" / boot.ACTIVE_NAME).read_text())
        tool_root = self.root / ".opensigweave" / boot.TOOLCHAINS / TARGET
        self.assertEqual(active["base"], BASE)
        self.assertEqual(active["channel"], "beta")
        self.assertEqual((tool_root / "osw.sh").read_bytes(), self.payload["osw.sh"])
        self.assertEqual((self.root / "osw.sh").read_bytes(), self.original)
        self.assertEqual(self.persistent.read_bytes(), b"persistent-data\n")

    def test_repeated_execution_reuses_verified_stage_and_marker_stops_restart_loop(self):
        source = self.beta_source()
        with source[0], source[1], source[2], source[3], source[4]:
            self.assertEqual(boot.bootstrap(self.root, "beta"), TARGET)
            self.assertEqual(boot.bootstrap(self.root, "beta"), TARGET)
            os.environ[boot.MARKER] = TARGET
            self.assertIsNone(boot.bootstrap(self.root, "beta"))

    def test_active_stage_refreshes_when_approved_channel_moves(self):
        source = self.beta_source()
        with source[0], source[1], source[2], source[3], source[4]:
            self.assertEqual(boot.bootstrap(self.root, "beta"), TARGET)

        def git(*args):
            if args[:1] == ("merge-base",):
                return BASE
            if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
                return NEW_TARGET
            return ""

        with patch.object(boot.host, "pristine"), \
             patch.object(boot.host, "current_sha", return_value=BASE), \
             patch.object(boot.host, "remote_sha", return_value=NEW_TARGET), \
             patch.object(boot.host, "git", side_effect=git), \
             patch.object(boot, "_verified_git_file", side_effect=lambda _root, _target, rel: self.payload[rel]):
            self.assertEqual(boot.bootstrap(self.root, "beta"), NEW_TARGET)
        state = self.root / ".opensigweave" / boot.TOOLCHAINS
        active = json.loads((self.root / ".opensigweave" / boot.ACTIVE_NAME).read_text())
        self.assertEqual(active["target"], NEW_TARGET)
        self.assertFalse((state / TARGET).exists())

    def test_failed_download_leaves_no_active_toolchain_or_file_changes(self):
        source = self.beta_source()
        with source[0], source[1], source[2], source[3], \
             patch.object(boot, "_verified_git_file", side_effect=OSError("injected download failure")):
            with self.assertRaisesRegex(OSError, "injected download"):
                boot.bootstrap(self.root, "beta")
        self.assertFalse((self.root / ".opensigweave" / boot.ACTIVE_NAME).exists())
        toolchains = self.root / ".opensigweave" / boot.TOOLCHAINS
        self.assertFalse(toolchains.exists() and list(toolchains.iterdir()))
        self.assertEqual((self.root / "osw.sh").read_bytes(), self.original)
        self.assertEqual(self.persistent.read_bytes(), b"persistent-data\n")

    def test_git_blob_mismatch_rejects_manipulated_updater_source(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": b"wrong-blob\n"})()
        with patch.object(boot, "_git_bytes", return_value=b"tampered updater"), \
             patch.object(boot.host, "git", return_value="expected-blob"), \
             patch.object(boot.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(boot.host.DeploymentError, "differs from verified"):
                boot._verified_git_file(self.root, TARGET, "scripts/osw_lifecycle.py")

    def test_beta_diverged_target_is_rejected_before_staging(self):
        source = self.beta_source()
        with source[0], source[1], source[2], \
             patch.object(boot.host, "git", side_effect=lambda *args: "0" * 40
                          if args[:1] == ("merge-base",) else TARGET):
            with self.assertRaisesRegex(boot.host.DeploymentError, "not a fast-forward"):
                boot.bootstrap(self.root, "beta")
        self.assertFalse((self.root / ".opensigweave" / boot.ACTIVE_NAME).exists())
        self.assertEqual((self.root / "osw.sh").read_bytes(), self.original)

    def test_activation_failure_cleans_partial_stage_and_preserves_installation(self):
        source = self.beta_source()
        real_atomic = boot._atomic

        def fail_activation_pointer(path, data, mode=0o600):
            if path.name == boot.ACTIVE_NAME:
                raise OSError("injected activation failure")
            real_atomic(path, data, mode)

        with source[0], source[1], source[2], source[3], source[4], \
             patch.object(boot, "_atomic", side_effect=fail_activation_pointer):
            with self.assertRaisesRegex(OSError, "injected activation"):
                boot.bootstrap(self.root, "beta")
        state = self.root / ".opensigweave"
        self.assertFalse((state / boot.ACTIVE_NAME).exists())
        self.assertEqual(list((state / boot.TOOLCHAINS).iterdir()), [])
        self.assertEqual((self.root / "osw.sh").read_bytes(), self.original)
        self.assertEqual(self.persistent.read_bytes(), b"persistent-data\n")

    def test_stable_uses_only_digest_verified_release_bundle_and_stages_dependencies(self):
        release_files = tuple(
            path for path in __import__("scripts.release_bundle", fromlist=["FILES"]).FILES
            if path == "osw.sh" or path.startswith("scripts/")
        )
        with tempfile.TemporaryDirectory() as staged_dir:
            staged = Path(staged_dir)
            for rel in release_files:
                path = staged / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(("stable:" + rel).encode())
            with patch("scripts.release_target.latest_release", return_value="2027.01"), \
                 patch("scripts.release_target.release_tag_sha", return_value=TARGET), \
                 patch("scripts.release_bundle.fetch_verified_bundle",
                       return_value=(staged, {"revision": TARGET})), \
                 patch.object(boot.host, "_bundle_manifest", return_value={"revision": BASE}):
                self.assertEqual(boot.bootstrap(self.root, "main"), TARGET)
        record = json.loads((self.root / ".opensigweave" / boot.ACTIVE_NAME).read_text())
        self.assertEqual(record["channel"], "main")
        tool_root = self.root / ".opensigweave" / boot.TOOLCHAINS / TARGET
        self.assertTrue((tool_root / "scripts" / "config_manager.py").is_file())
        self.assertTrue((tool_root / "scripts" / "lifecycle_journal.py").is_file())
        self.assertEqual((self.root / "osw.sh").read_bytes(), self.original)
        self.assertEqual(self.persistent.read_bytes(), b"persistent-data\n")

    def test_stable_download_failure_does_not_activate_partial_code(self):
        with patch("scripts.release_target.latest_release", return_value="2027.01"), \
             patch("scripts.release_target.release_tag_sha", return_value=TARGET), \
             patch("scripts.release_bundle.fetch_verified_bundle",
                   side_effect=ValueError("asset digest mismatch")), \
             patch.object(boot.host, "_bundle_manifest", return_value={"revision": BASE}):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                boot.bootstrap(self.root, "main")
        state = self.root / ".opensigweave"
        self.assertFalse((state / boot.ACTIVE_NAME).exists())
        self.assertEqual((self.root / "osw.sh").read_bytes(), self.original)
        self.assertEqual(self.persistent.read_bytes(), b"persistent-data\n")

    def test_active_toolchain_is_channel_bound(self):
        source = self.beta_source()
        with source[0], source[1], source[2], source[3], source[4]:
            boot.bootstrap(self.root, "beta")
        with self.assertRaisesRegex(boot.host.DeploymentError, "different release channel"):
            boot.bootstrap(self.root, "main")

    def test_active_manifest_detects_tampering_before_restart(self):
        source = self.beta_source()
        with source[0], source[1], source[2], source[3], source[4]:
            boot.bootstrap(self.root, "beta")
        path = self.root / ".opensigweave" / boot.TOOLCHAINS / TARGET / "scripts" / "osw_lifecycle.py"
        path.write_text("tampered\n")
        with self.assertRaisesRegex(boot.host.DeploymentError, "changed after staging"):
            boot.bootstrap(self.root, "beta")

    def test_restart_executes_verified_stage_with_root_and_loop_marker(self):
        source = self.beta_source()
        with source[0], source[1], source[2], source[3], source[4]:
            boot.bootstrap(self.root, "beta")
        with patch.object(boot.os, "execve") as execute:
            boot.restart_for_bootstrap(TARGET, self.root, ["update", "--beta"])
        executable, argv, env = execute.call_args.args
        self.assertEqual(executable, boot.sys.executable)
        self.assertIn(str(self.root / ".opensigweave" / boot.TOOLCHAINS / TARGET), env["PYTHONPATH"])
        self.assertEqual(env["OSW_ROOT"], str(self.root.resolve()))
        self.assertEqual(env[boot.MARKER], TARGET)
        self.assertEqual(argv[-2:], ["update", "--beta"])

    def test_bootstrap_exec_restart_preserves_interactive_terminal_input(self):
        tool_root = self.root / "staged-toolchain"
        (tool_root / "scripts").mkdir(parents=True)
        entrypoint = tool_root / "scripts" / "osw_lifecycle.py"
        entrypoint.write_text(
            'print("BOOTSTRAPPED", flush=True)\n'
            'print("ANSWER=" + input("Apply this update? [y/N]: "), flush=True)\n',
            encoding="utf-8",
        )
        runner = self.root / "restart.py"
        runner.write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})\n"
            "from pathlib import Path\n"
            "from unittest.mock import patch\n"
            "from scripts import updater_bootstrap as boot\n"
            f"root = Path({str(self.root)!r})\n"
            f"tool_root = Path({str(tool_root)!r})\n"
            f"target = {TARGET!r}\n"
            "with patch.object(boot, '_load_active', return_value={'target': target}), \\\n"
            "     patch.object(boot, '_verify_toolchain', return_value=tool_root):\n"
            "    boot.restart_for_bootstrap(target, root, ['update', '--beta'])\n",
            encoding="utf-8",
        )
        master, slave = pty.openpty()
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        process = subprocess.Popen(
            [sys.executable, str(runner)], stdin=slave, stdout=slave, stderr=slave,
            env=environment, close_fds=True,
        )
        os.close(slave)
        output = bytearray()
        sent = False
        try:
            deadline = __import__("time").monotonic() + 10
            while __import__("time").monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        output.extend(os.read(master, 4096))
                    except OSError:
                        break
                if b"Apply this update?" in output and not sent:
                    os.write(master, b"y\n")
                    sent = True
                if process.poll() is not None:
                    break
            self.assertEqual(process.wait(timeout=2), 0, output.decode("utf-8", "replace"))
        finally:
            os.close(master)
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)
        text = output.decode("utf-8", "replace")
        self.assertTrue(sent, text)
        self.assertIn("BOOTSTRAPPED", text)
        self.assertIn("ANSWER=y", text)

    def test_legacy_bootstrap_cli_continues_into_requested_update(self):
        with patch.object(boot.host, "exclusive_lock", return_value=nullcontext()), \
             patch.object(boot, "bootstrap", return_value=TARGET), \
             patch.object(boot, "restart_for_bootstrap") as restart:
            self.assertEqual(boot.main([
                "--root", str(self.root), "--channel", "beta", "--run-update",
                "update", "--beta",
            ]), 0)
        restart.assert_called_once_with(TARGET, self.root.resolve(), ["update", "--beta"])

    def test_host_commands_use_bootstrap_install_root_after_root_override(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()
        with patch.object(boot.host, "ROOT", self.root), \
             patch.object(boot.host.subprocess, "run", return_value=completed) as run:
            self.assertEqual(boot.host.run("git", "status"), "ok")
        self.assertEqual(run.call_args.kwargs["cwd"], self.root)

    def test_beta_toolchain_contains_only_files_shipped_in_the_current_source_tree(self):
        repository = Path(__file__).resolve().parents[1]
        missing = [name for name in boot.FILES if not (repository / name).is_file()]
        self.assertEqual(missing, [], "Updater manifest references files absent from Beta source")

    def test_staged_toolchain_imports_its_own_dependencies_with_install_root(self):
        repository = Path(__file__).resolve().parents[1]
        names = (
            "scripts/osw_lifecycle.py", "scripts/deploy_common.py",
            "scripts/lifecycle_metadata.py", "scripts/updater_bootstrap.py",
        )
        content = {name: (repository / name).read_bytes() for name in names}
        boot._stage(self.root, "beta", BASE, TARGET, content)
        tool_root = self.root / ".opensigweave" / boot.TOOLCHAINS / TARGET
        script = """
import os
from pathlib import Path
from unittest.mock import patch
from scripts import deploy_common as host
from scripts import osw_lifecycle as lifecycle
root = Path(os.environ['OSW_ROOT']).resolve()
code = Path(os.environ['OSW_CODE_ROOT']).resolve()
assert host.ROOT == root and lifecycle.ROOT == root
assert Path(host.__file__).resolve().is_relative_to(code)
assert Path(lifecycle.__file__).resolve().is_relative_to(code)
with patch.object(lifecycle.subprocess, 'run') as run:
    lifecycle._execute('update_manager.py')
    command = run.call_args.args[0]
    assert Path(command[1]) == code / 'scripts' / 'update_manager.py'
"""
        environment = dict(os.environ, OSW_ROOT=str(self.root), OSW_CODE_ROOT=str(tool_root),
                           OSW_UPDATER_BOOTSTRAP_TARGET=TARGET, PYTHONPATH=str(tool_root))
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run([sys.executable, "-c", script], cwd=cwd,
                                    env=environment, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
