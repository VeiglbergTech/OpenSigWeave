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
from scripts import mailcow_rollback_entrypoint as entrypoint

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
        # Store secret-bearing fixtures with the same restrictive atomic path
        # as the production installer, never with Path.write_text defaults.
        setup.atomic(conf / "rspamd.conf.local",
                     (setup.managed_block(self.url, self.key) + "\n").encode(),
                     0o600)
        setup.atomic(self.engine_secret, (self.key + "\n").encode(), 0o600)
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
            mock.patch.object(full, "UPDATE_BEFORE", self.recovery / "full-update-before.json"),
            mock.patch.object(full, "UPDATE_TARGET", self.recovery / "full-update-target.json"),
            mock.patch.object(full, "UPDATE_PAYLOADS", self.recovery / "full-update-payloads.json"),
            mock.patch.object(full, "UPDATE_INTENT", self.recovery / "full-update-intent.json"),
            mock.patch.object(full, "UPDATE_RECOVERY", self.recovery / "full-update-recovery-journal.json"),
            mock.patch.object(full, "UPDATE_HISTORY", self.recovery / "full-update-history.json"),
            mock.patch.object(full, "UPDATE_FILES", (
                self.recovery / "full-update-before.json",
                self.recovery / "full-update-target.json",
                self.recovery / "full-update-payloads.json",
                self.recovery / "full-update-intent.json",
                self.recovery / "full-update-recovery-journal.json",
            )),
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


    # Verified in-place updates use the existing full-stack fixture, which
    # already verifies exact Stage-A preservation and isolated Submission.
    def update_to(self, revision):
        full.update(self.root, SOURCE, revision, full.source_hash(SOURCE, revision))

    def test_update_keeps_original_snapshot_and_all_configuration_and_keys(self):
        self.stage()
        full.activate(self.root)
        original = full.SNAPSHOT.read_bytes()
        manifest_original = full.MANIFEST.read_bytes()
        config = self.conf.read_bytes()
        master = self.master.read_bytes()
        engine = self.engine_secret.read_bytes()
        receipt = self.receipt_secret.read_bytes()
        self.update_to("b" * 40)
        self.assertEqual(full.SNAPSHOT.read_bytes(), original)
        self.assertEqual(self.conf.read_bytes(), config)
        self.assertEqual(self.master.read_bytes(), master)
        self.assertEqual(self.engine_secret.read_bytes(), engine)
        self.assertEqual(self.receipt_secret.read_bytes(), receipt)
        self.assertEqual(json.loads(self.state.read_text())["revision"], "b" * 40)
        self.assertNotEqual(full.MANIFEST.read_bytes(), manifest_original)
        self.assertEqual(json.loads(full.UPDATE_HISTORY.read_text())["entries"][0]["outcome"],
                         "committed")
        self.assertFalse(full.UPDATE_INTENT.exists())
        full.status(self.root)

    def test_repeated_updates_and_original_rollback(self):
        self.stage()
        full.activate(self.root)
        original = full.SNAPSHOT.read_bytes()
        self.update_to("b" * 40)
        self.update_to("c" * 40)
        self.assertEqual(len(json.loads(full.UPDATE_HISTORY.read_text())["entries"]), 2)
        self.assertEqual(full.SNAPSHOT.read_bytes(), original)
        full.rollback(self.root)
        self.assertEqual(self.before_master, self.master.read_bytes())
        self.assertEqual(self.before_config, self.conf.read_bytes())
        self.assertEqual(self.before_state, self.state.read_bytes())
        self.assertFalse(full.GATE_UNIT.exists())
        self.assertFalse(full.MILTER_UNIT.exists())
        full.rollback(self.root)
        self.assertTrue(full.COMPLETE.exists())

    def test_update_requires_out_of_band_digest_and_does_not_accept_same_revision(self):
        self.stage()
        full.activate(self.root)
        baseline = full.INSTALLED.read_bytes()
        with self.assertRaisesRegex(ValueError, "checksum"):
            full.update(self.root, SOURCE, "b" * 40, "0" * 64)
        with self.assertRaisesRegex(ValueError, "checksum"):
            full.update(self.root, SOURCE, "b" * 40, "")
        self.assertEqual(baseline, full.INSTALLED.read_bytes())
        self.update_to("b" * 40)
        with self.assertRaisesRegex(ValueError, "already installed"):
            self.update_to("b" * 40)

    def test_update_refuses_missing_backups_tampered_files_and_state(self):
        self.stage()
        full.activate(self.root)
        self.runtime.joinpath("opensigweave_submission_gate.py").write_text("edited")
        with self.assertRaisesRegex(ValueError, "drift"):
            self.update_to("b" * 40)
        self.assertFalse(full.UPDATE_INTENT.exists())
        self.runtime.joinpath("opensigweave_submission_gate.py").write_bytes(
            (SOURCE / "scripts/opensigweave_submission_gate.py").read_bytes())
        original = full.SNAPSHOT.read_bytes()
        full.SNAPSHOT.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.update_to("b" * 40)
        full.SNAPSHOT.write_bytes(original)
        full.SNAPSHOT.chmod(0o600)
        self.state.write_text('{"corrupt": true}')
        with self.assertRaises(ValueError):
            self.update_to("b" * 40)
        self.assertFalse(full.UPDATE_INTENT.exists())

    def test_staging_failure_never_changes_active_submission(self):
        self.stage()
        full.activate(self.root)
        original = self.state.read_bytes()
        original_master = self.master.read_bytes()
        real_write = full._write
        def fail_staging(path, *args, **kwargs):
            if path == full.UPDATE_PAYLOADS:
                raise OSError("staging disk full")
            return real_write(path, *args, **kwargs)
        with mock.patch.object(full, "_write", side_effect=fail_staging):
            with self.assertRaisesRegex(OSError, "staging disk full"):
                self.update_to("b" * 40)
        self.assertFalse(full.UPDATE_INTENT.exists())
        self.assertEqual(self.state.read_bytes(), original)
        self.assertEqual(self.master.read_bytes(), original_master)
        self.update_to("b" * 40)
        self.assertEqual(json.loads(self.state.read_text())["revision"], "b" * 40)

    def test_failed_live_file_write_recovers_previous_version(self):
        self.stage()
        full.activate(self.root)
        old_state = self.state.read_bytes()
        old_inventory = full.INSTALLED.read_bytes()
        real_atomic = setup.atomic
        triggered = [False]
        def fail_once(path, *args, **kwargs):
            if path == self.runtime / "opensigweave_submission_gate.py" and not triggered[0]:
                triggered[0] = True
                raise OSError("injected write failure")
            return real_atomic(path, *args, **kwargs)
        with mock.patch.object(setup, "atomic", side_effect=fail_once):
            with self.assertRaisesRegex(ValueError, "last working"):
                self.update_to("b" * 40)
        self.assertTrue(triggered[0])
        self.assertEqual(self.state.read_bytes(), old_state)
        self.assertEqual(full.INSTALLED.read_bytes(), old_inventory)
        self.assertFalse(full.UPDATE_INTENT.exists())
        full.status(self.root)

    def test_failed_service_restart_restores_last_known_good_generation(self):
        self.stage()
        full.activate(self.root)
        self.update_to("b" * 40)
        saved = self.state.read_bytes()
        old_hash = full.INSTALLED.read_bytes()
        real_run = full._run
        seen = [False]
        def bad_restart(*argv, **kwargs):
            if argv[:2] == ("systemctl", "restart") and not seen[0]:
                seen[0] = True
                raise ValueError("restart failure")
            return real_run(*argv, **kwargs)
        with mock.patch.object(full, "_run", side_effect=bad_restart):
            with self.assertRaisesRegex(ValueError, "last working"):
                self.update_to("c" * 40)
        self.assertTrue(seen[0])
        self.assertEqual(self.state.read_bytes(), saved)
        self.assertEqual(full.INSTALLED.read_bytes(), old_hash)
        full.status(self.root)

    def test_interrupted_update_recovers_then_can_reapply(self):
        self.stage()
        full.activate(self.root)
        old = self.state.read_bytes()
        real_atomic = setup.atomic
        triggered = [False]
        def crash_mid_write(path, *args, **kwargs):
            if path == self.state and not triggered[0]:
                triggered[0] = True
                raise KeyboardInterrupt("simulated power loss")
            return real_atomic(path, *args, **kwargs)
        with mock.patch.object(setup, "atomic", side_effect=crash_mid_write):
            with self.assertRaises(KeyboardInterrupt):
                self.update_to("b" * 40)
        self.assertTrue(full.UPDATE_INTENT.exists())
        with self.assertRaisesRegex(ValueError, "Interrupted full-stack update"):
            full.status(self.root)
        self.assertTrue(full.recover_update(self.root))
        self.assertEqual(self.state.read_bytes(), old)
        self.assertFalse(full.UPDATE_INTENT.exists())
        self.update_to("b" * 40)
        full.status(self.root)

    def test_interrupted_update_can_be_followed_by_complete_original_rollback(self):
        self.stage()
        full.activate(self.root)
        self.update_to("b" * 40)
        self.update_to("c" * 40)
        real_atomic = setup.atomic
        hit = [False]
        def interrupted(path, *args, **kwargs):
            if path == full.INSTALLED and not hit[0]:
                hit[0] = True
                raise KeyboardInterrupt("crash before committed inventory")
            return real_atomic(path, *args, **kwargs)
        with mock.patch.object(setup, "atomic", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.update_to("d" * 40)
        self.assertTrue(full.UPDATE_INTENT.exists())
        # update state may already be target while manifest still belongs to old
        # version, and rollback must first reconstruct the previous generation.
        full.rollback(self.root)
        self.assertEqual(self.state.read_bytes(), self.before_state)
        self.assertEqual(self.master.read_bytes(), self.before_master)
        self.assertTrue(full.COMPLETE.exists())

    def test_update_retains_submission_override_and_never_touches_port_25(self):
        self.stage()
        full.activate(self.root)
        master = self.master.read_bytes()
        calls = []
        def check_run(*args, **kwargs):
            calls.append(args)
            return "active\n"
        with mock.patch.object(full, "_run", side_effect=check_run):
            self.update_to("b" * 40)
        self.assertEqual(self.master.read_bytes(), master)
        self.assertFalse(any(args[:2] == ("systemctl", "stop") for args in calls))
        self.assertTrue(any(args[:2] == ("docker", "compose") for args in calls))
        self.assertIn(b"test managed Postfix master", master)


    def test_short_launcher_authenticates_interrupted_manifest_transition(self):
        self.stage()
        full.activate(self.root)
        real_atomic = setup.atomic
        hit = [False]
        def crash_after_new_state(path, *args, **kwargs):
            if path == full.INSTALLED and not hit[0]:
                hit[0] = True
                raise KeyboardInterrupt("power loss during inventory write")
            return real_atomic(path, *args, **kwargs)
        with mock.patch.object(setup, "atomic", side_effect=crash_after_new_state):
            with self.assertRaises(KeyboardInterrupt):
                self.update_to("b" * 40)
        self.assertTrue(hit[0])
        self.assertTrue(full.UPDATE_INTENT.exists())
        self.assertEqual(json.loads(self.state.read_text())["revision"], "b" * 40)
        backend = (full.RECOVERY_BIN / "mailcow_setup.py").read_bytes()
        manifest = full.MANIFEST.read_bytes()
        with mock.patch.object(entrypoint, "STATE", self.state), \
             mock.patch.object(entrypoint, "protected_file",
                               side_effect=lambda path, **_: Path(path).read_bytes()):
            with self.assertRaises(entrypoint.RollbackNotReady):
                entrypoint.verify_manifest(self.state.read_bytes(), manifest, backend)
            self.assertEqual(entrypoint.interrupted_update_root(manifest, backend),
                             self.root)
        full.rollback(self.root)
        self.assertEqual(self.state.read_bytes(), self.before_state)


    def test_updater_reads_only_verified_source_bytes_once(self):
        self.stage()
        full.activate(self.root)
        digest = full.source_hash(SOURCE, "b" * 40)
        original = full._file_bytes
        calls = {}
        def tracking(path):
            if path.is_relative_to(SOURCE):
                key = str(path)
                calls[key] = calls.get(key, 0) + 1
            return original(path)
        with mock.patch.object(full, "_file_bytes", side_effect=tracking):
            full.update(self.root, SOURCE, "b" * 40, digest)
        self.assertTrue(calls)
        self.assertEqual(set(calls.values()), {1})

    def test_update_rejects_unreviewed_systemd_template_change(self):
        self.stage()
        full.activate(self.root)
        home = self.root.parent / "candidate"
        home.mkdir()
        (home / "scripts").mkdir()
        (home / "rspamd").mkdir()
        for path in [*(f"scripts/{x}" for x in full.ASSETS),
                     "scripts/sync_domain_policy.py", *setup.FILES]:
            dest = home / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((SOURCE / path).read_bytes())
        unit = home / "scripts/mailcow_service_units.py"
        unit.write_bytes(unit.read_bytes() + b"\n# incompatible unit update\n")
        target = "b" * 40
        pinned = full.source_hash(home, target)
        with self.assertRaisesRegex(ValueError, "explicit migration required"):
            full.update(self.root, home, target, pinned)
        self.assertFalse(full.UPDATE_INTENT.exists())


    def _interrupt_update_at_state(self):
        real_atomic = setup.atomic
        interrupted = [False]
        def crash(path, *args, **kwargs):
            if path == self.state and not interrupted[0]:
                interrupted[0] = True
                raise KeyboardInterrupt("simulated update interruption")
            return real_atomic(path, *args, **kwargs)
        with mock.patch.object(setup, "atomic", side_effect=crash):
            with self.assertRaises(KeyboardInterrupt):
                self.update_to("b" * 40)
        self.assertTrue(full.UPDATE_INTENT.exists())

    def test_corrupt_pending_update_intent_refuses_unsafe_recovery(self):
        self.stage()
        full.activate(self.root)
        self._interrupt_update_at_state()
        state_before = self.state.read_bytes()
        full.UPDATE_INTENT.write_text('{"unexpected":true}')
        with self.assertRaisesRegex(ValueError, "Invalid protected"):
            full.recover_update(self.root)
        self.assertEqual(self.state.read_bytes(), state_before)
        self.assertTrue(full.UPDATE_INTENT.exists())

    def test_missing_pending_update_backup_blocks_recovery(self):
        self.stage()
        full.activate(self.root)
        self._interrupt_update_at_state()
        old = self.state.read_bytes()
        full.UPDATE_BEFORE.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            full.recover_update(self.root)
        self.assertEqual(self.state.read_bytes(), old)
        self.assertTrue(full.UPDATE_INTENT.exists())

    def test_edited_pending_update_backup_blocks_recovery(self):
        self.stage()
        full.activate(self.root)
        self._interrupt_update_at_state()
        old = self.state.read_bytes()
        full.UPDATE_TARGET.write_text("{}")
        with self.assertRaisesRegex(ValueError, "hash|modified|snapshot"):
            full.recover_update(self.root)
        self.assertEqual(self.state.read_bytes(), old)
        self.assertTrue(full.UPDATE_INTENT.exists())


if __name__ == "__main__":
    unittest.main()
