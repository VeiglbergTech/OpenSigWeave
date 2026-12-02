"""Offline transactional full-stack integration tests (never contact a Mailcow host)."""
from pathlib import Path
import json
import os
import secrets
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from scripts import mailcow_full_stack as full
from scripts import mailcow_setup as setup
from scripts import mailcow_recovery as recovery

SOURCE = Path(__file__).resolve().parents[1]
REAL_VALIDATE_BRIDGE = full._validate_bridge


class FullStackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        self.root = home / "mailcow"
        self.root.mkdir()
        (self.root / "docker-compose.yml").write_text("services: {}\n")
        conf = self.root / "data/conf/rspamd"
        postfix = self.root / "data/conf/postfix"
        conf.mkdir(parents=True)
        postfix.mkdir(parents=True)
        self.master = postfix / "master.cf"
        self.master.write_text("smtp      inet  n  -  n  -  -  smtpd\n")
        self.before_master = self.master.read_bytes()
        self.state = home / "etc/install-state.json"
        self.engine_secret = home / "etc/engine.key"
        self.receipt_secret = home / "etc/submission-receipt.key"
        self.runtime = home / "runtime"
        self.runtime.mkdir()
        self.recovery = home / "etc"
        self.recovery.mkdir(exist_ok=True)
        self.url = "https://signatures.example.test/api/v1/engine/signatures/"
        self.key = secrets.token_urlsafe(48)
        (conf / "rspamd.conf.local").write_text(
            setup.managed_block(self.url, self.key) + "\n"
        )
        self.engine_secret.write_text(self.key + "\n")
        self.engine_secret.chmod(0o600)
        (conf / "local.d/opensigweave-policy").mkdir(parents=True)
        (conf / setup.POLICY_REL).write_text("{}\n")
        for src, relative in setup.FILES.items():
            dest = conf / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((SOURCE / src).read_bytes())
        sync = self.runtime / "sync_domain_policy.py"
        sync.write_bytes((SOURCE / "scripts/sync_domain_policy.py").read_bytes())
        stage_a = {
            "root": str(self.root), "revision": "a" * 40,
            "engine_url": self.url, "failure_policy": "enabled",
            "files": {src: setup.digest((SOURCE / src).read_bytes()) for src in setup.FILES},
            "sync_hash": setup.digest(sync.read_bytes()),
        }
        self.state.write_text(json.dumps(stage_a) + "\n")
        self.state.chmod(0o600)
        self.before_state = self.state.read_bytes()
        self.before_config = (conf / "rspamd.conf.local").read_bytes()
        patchers = [
            mock.patch.object(setup, "STATE", self.state),
            mock.patch.object(setup, "SECRET", self.engine_secret),
            mock.patch.object(setup, "RECEIPT_SECRET", self.receipt_secret),
            mock.patch.object(setup, "RUNTIME", self.runtime),
            mock.patch.object(full, "BASE", self.recovery),
            mock.patch.object(full, "SNAPSHOT", self.recovery / "full-rollback-before.json"),
            mock.patch.object(full, "INSTALLED", self.recovery / "full-rollback-installed.json"),
            mock.patch.object(full, "MANIFEST", self.recovery / "full-rollback-manifest.json"),
            mock.patch.object(full, "COMPLETE", self.recovery / "full-rollback-completed.json"),
            mock.patch.object(full, "JOURNAL", self.recovery / "full-rollback-journal.json"),
            mock.patch.object(full, "RECOVERY_BIN", self.recovery / "recovery-bin"),
            mock.patch.object(full, "LAUNCHER", home / "opt/rollback.py"),
            mock.patch.object(full, "GATE_UNIT", home / "systemd/gate.service"),
            mock.patch.object(full, "MILTER_UNIT", home / "systemd/milter.service"),
            mock.patch.object(full, "_private_directory", lambda: None),
            mock.patch.object(full, "_check_systemd", lambda: None),
            mock.patch.object(full, "_validate_bridge", lambda *_: None),
            mock.patch.object(full, "_postfix_configuration", lambda *_: "test managed Postfix master\n"),
            mock.patch.object(full, "_verify_effective_postfix", lambda *_: None),
            mock.patch.object(full, "_check_listeners", lambda *_args, **_kwargs: None),
            mock.patch.object(full, "_run", return_value="active\n"),
            mock.patch.object(full.setup, "status", return_value=None),
            mock.patch.object(full.setup, "root_only", return_value=None),
            mock.patch.object(full.setup, "_key", return_value=self.key),
            mock.patch.object(full.subprocess, "run",
                              return_value=SimpleNamespace(returncode=1)),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.conf = conf / "rspamd.conf.local"

    def stage(self):
        full.prepare(self.root, SOURCE, "172.22.1.1")

    def test_real_bridge_validation_requires_shared_container_gateway(self):
        def fake_run(*cmd, **_):
            if cmd[:2] == ("ip", "-j"):
                return json.dumps([{"ifname": "br-mailcow", "addr_info": [
                    {"family": "inet", "local": "172.22.1.1"}]}])
            if cmd[:4] == ("docker", "compose", "ps", "-q"):
                return "abc123def456\n" if cmd[4] == "postfix-mailcow" else "aaa123bbb456\n"
            if cmd[:3] == ("docker", "inspect", "--format"):
                return json.dumps({"mailcow": {"Gateway": "172.22.1.1",
                                                "NetworkID": "shared-network"}})
            return ""
        with mock.patch.object(full, "_validate_bridge", wraps=REAL_VALIDATE_BRIDGE), \
             mock.patch.object(full, "_run", side_effect=fake_run):
            full._validate_bridge(self.root, "172.22.1.1")
        def bad_run(*cmd, **kwargs):
            result = fake_run(*cmd, **kwargs)
            if cmd[:3] == ("docker", "inspect", "--format") and cmd[4] == "aaa123bbb456":
                return json.dumps({"mailcow": {"Gateway": "172.22.1.1",
                                                "NetworkID": "other-network"}})
            return result
        with mock.patch.object(full, "_validate_bridge", wraps=REAL_VALIDATE_BRIDGE), \
             mock.patch.object(full, "_run", side_effect=bad_run):
            with self.assertRaisesRegex(ValueError, "shared proof bridge"):
                full._validate_bridge(self.root, "172.22.1.1")

    def test_prepare_preserves_stage_a_and_writes_complete_recovery_before_change(self):
        self.stage()
        self.assertNotEqual(self.conf.read_bytes(), self.before_config)
        self.assertEqual(self.master.read_bytes(), self.before_master)
        self.assertIn(b"test managed Postfix master",
                      (full.RECOVERY_BIN / "submission-master.cf").read_bytes())
        self.assertIn(b"submission_receipt_url", self.conf.read_bytes())
        self.assertTrue(full.SNAPSHOT.exists())
        self.assertTrue(full.INSTALLED.exists())
        self.assertTrue(full.MANIFEST.exists())
        self.assertTrue(full.LAUNCHER.exists())
        self.assertTrue((full.RECOVERY_BIN / "mailcow_setup.py").exists())
        self.assertTrue((full.RECOVERY_BIN.stat().st_mode & 0o777) == 0o700)
        self.assertFalse(full.COMPLETE.exists())
        self.assertEqual(full.SNAPSHOT.stat().st_mode & 0o777, 0o600)
        self.assertEqual(full.INSTALLED.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.receipt_secret.stat().st_mode & 0o777, 0o600)
        self.assertEqual(full.MANIFEST.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(full.SNAPSHOT.read_bytes())["files"]["installer_state"]["sha256"],
                         recovery.sha(self.before_state))

    def test_legacy_activation_and_partial_rollback_are_blocked(self):
        self.stage()
        for unsafe in (setup.activate, setup.rollback):
            with self.subTest(operation=unsafe.__name__):
                with self.assertRaisesRegex(ValueError, "full-stack|Full-stack|rollback-all"):
                    unsafe(self.root)
        self.assertIn(b"submission_receipt_url", self.conf.read_bytes())
        self.assertEqual(full.MANIFEST.exists(), True)

    def test_repeat_prepare_fails_without_modifying_initial_backup(self):
        self.stage()
        snapshot = full.SNAPSHOT.read_bytes()
        with self.assertRaisesRegex(ValueError, "Pre-existing"):
            self.stage()
        self.assertEqual(snapshot, full.SNAPSHOT.read_bytes())

    def test_services_not_ready_prevent_postfix_override(self):
        self.stage()
        with mock.patch.object(full, "_check_listeners",
                               side_effect=ValueError("not ready")):
            with self.assertRaisesRegex(ValueError, "not ready"):
                full.activate(self.root)
        self.assertEqual(self.master.read_bytes(), self.before_master)

    def test_activate_commits_master_only_after_services_start(self):
        self.stage()
        full.activate(self.root)
        self.assertIn(b"test managed Postfix master", self.master.read_bytes())

    def test_one_command_backend_restores_exact_original_and_is_repeatable(self):
        self.stage()
        full.rollback(self.root)
        self.assertEqual(self.conf.read_bytes(), self.before_config)
        self.assertEqual(self.master.read_bytes(), self.before_master)
        self.assertEqual(self.state.read_bytes(), self.before_state)
        self.assertFalse(self.receipt_secret.exists())
        self.assertFalse(full.GATE_UNIT.exists())
        self.assertFalse(full.MILTER_UNIT.exists())
        self.assertTrue(full.LAUNCHER.exists())
        self.assertTrue(full.COMPLETE.exists())
        self.assertEqual(json.loads(full.COMPLETE.read_text())["result"], "completed")
        full.rollback(self.root)
        self.assertEqual(self.state.read_bytes(), self.before_state)

    def test_foreign_drift_fails_closed_before_mutating(self):
        self.stage()
        self.master.write_text("third-party change")
        with mock.patch.object(full, "_run", side_effect=AssertionError("services touched")):
            with self.assertRaisesRegex(ValueError, "Unrelated edits"):
                full.rollback(self.root)
        self.assertIn(b"submission_receipt_url", self.conf.read_bytes())
        self.assertFalse(full.JOURNAL.exists())
        self.assertFalse(full.COMPLETE.exists())

    def test_interrupted_file_recovery_resumes(self):
        self.stage()
        real = recovery._atomic_restore
        counter = [0]
        def fail_second(*args):
            counter[0] += 1
            if counter[0] == 2:
                raise OSError("injected crash")
            return real(*args)
        with mock.patch.object(recovery, "_atomic_restore", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "injected crash"):
                full.rollback(self.root)
        self.assertTrue(full.JOURNAL.exists())
        self.assertFalse(full.COMPLETE.exists())
        full.rollback(self.root)
        self.assertEqual(self.state.read_bytes(), self.before_state)
        self.assertTrue(full.COMPLETE.exists())

    def test_crash_after_file_restore_can_retry_service_finalization(self):
        self.stage()
        def fail_only_after_restore(*command, **kwargs):
            if command[:2] == ("docker", "compose"):
                raise ValueError("restart failed")
            return "active\n"
        with mock.patch.object(full, "_run", side_effect=fail_only_after_restore):
            with self.assertRaisesRegex(ValueError, "restart failed"):
                full.rollback(self.root)
        self.assertEqual(self.state.read_bytes(), self.before_state)
        self.assertFalse(full.COMPLETE.exists())
        full.rollback(self.root)
        self.assertTrue(full.COMPLETE.exists())

    def test_corrupt_backup_refuses_rollback(self):
        self.stage()
        full.SNAPSHOT.write_text("{}")
        with self.assertRaises(ValueError):
            full.rollback(self.root)
        self.assertNotEqual(self.state.read_bytes(), self.before_state)
        self.assertFalse(full.COMPLETE.exists())

    def test_status_and_activation_require_intact_rollback_backend(self):
        self.stage()
        (full.RECOVERY_BIN / "mailcow_setup.py").write_text("replaced")
        with self.assertRaisesRegex(ValueError, "rollback backend"):
            full.status(self.root)
        with self.assertRaisesRegex(ValueError, "rollback backend"):
            full.activate(self.root)
        self.assertFalse(full.COMPLETE.exists())

    def test_reject_modified_rollback_launcher(self):
        self.stage()
        full.LAUNCHER.write_text("tampered")
        with self.assertRaisesRegex(ValueError, "rollback backend"):
            full.status(self.root)

    def test_status_detects_runtime_drift(self):
        self.stage()
        full.activate(self.root)
        full.status(self.root)
        full.GATE_UNIT.write_text("tampered")
        with self.assertRaisesRegex(ValueError, "Installed file drift"):
            full.status(self.root)


if __name__ == "__main__":
    unittest.main()
