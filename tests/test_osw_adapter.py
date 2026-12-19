"""Generic CLI contract tests without Mailcow, systemd or network."""
from contextlib import contextmanager, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from scripts import osw_adapter as manager


class FakeAdapter:
    def __init__(self):
        self.state = manager.Discovery("absent")
        self.calls = []
    def resolve_root(self, value):
        return Path(value)
    def discover(self, ctx):
        return self.state
    def plan_protected_key_migration(self, ctx):
        self.calls.append(("migration-check",))
        return {"eligible": True, "changes_applied": False}
    def migrate_protected_key(self, ctx):
        self.calls.append(("migrate-key",))

    def verify_source(self, candidate):
        self.calls.append(("verify_source", candidate.revision))
    def plan(self, ctx, candidate, **kwargs):
        self.calls.append(("plan", candidate.revision))
    def apply(self, ctx, candidate, **kwargs):
        self.calls.append(("apply", candidate.revision))
        self.state = manager.Discovery("managed", candidate.revision,
                                       "configured-unverified", "verified", "external")
    def repair(self, ctx, candidate):
        self.calls.append(("repair", candidate.revision))
        self.state = manager.Discovery("managed", candidate.revision,
                                       "configured-unverified", "verified", "external")
    def rollback(self, ctx):
        self.calls.append(("rollback",))
    def uninstall(self, ctx):
        self.calls.append(("uninstall",))
        self.state = manager.Discovery("absent")
    def uninstall_all(self, ctx):
        self.calls.append(("uninstall_all",))
        self.state = manager.Discovery("absent")
    def sync(self, ctx):
        self.calls.append(("sync",))
    def recover(self, ctx):
        self.calls.append(("recover",))
        self.state = manager.Discovery("managed", "a" * 40,
                                       "configured-unverified", "verified", "external")
    def backup(self, ctx):
        self.calls.append(("backup",))
        return b"local fixture"


@contextmanager
def unlocked():
    yield


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fake = FakeAdapter()
        self.config = None
        self.saved = []
        patches = [
            patch.object(manager, "_require_root"),
            patch.object(manager, "publisher_trust_exists", return_value=False),
            patch.object(manager, "_secure_dir"),
            patch.object(manager, "lifecycle_lock", unlocked),
            patch.object(manager, "read_config", side_effect=lambda: self.config),
            patch.object(manager, "save_config", side_effect=self.save),
            patch.object(manager, "_write_private"),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
    def save(self, ctx):
        self.config = {"schema_version": 1, "adapter": ctx.adapter,
                       "root": str(ctx.root), "release_channel": ctx.channel}
        self.saved.append(ctx)
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = manager.main(list(args), backends={"mailcow_rspamd": self.fake})
        return code, buf.getvalue()
    def source(self, revision="a"):
        return ("--source", str(self.root), "--revision", revision * 40)
    def install(self):
        return self.run_cli("install", "--mailserver-root", str(self.root),
                            "--channel", "beta", "--yes", *self.source())
    def test_protected_key_opt_in_only_accepted_on_install_and_forwarded(self):
        for action in ("update", "repair", "rollback", "check"):
            with self.subTest(action=action):
                code, output = self.run_cli(action, "--protected-engine-key",
                                            "--mailserver-root", str(self.root))
                self.assertEqual(code, manager.Exit.INPUT)
                self.assertIn("PROTECTED_KEY_FRESH_INSTALL_ONLY", output)
        with patch.object(self.fake, "apply", wraps=self.fake.apply) as apply:
            code, _ = self.run_cli(
                "install", "--protected-engine-key", "--mailserver-root",
                str(self.root), "--channel", "beta", "--yes", *self.source())
            self.assertEqual(code, 0)
            self.assertTrue(apply.call_args.kwargs["protected_engine_key"])

    def test_migration_check_is_read_only_and_returns_machine_readable_plan(self):
        code, result = self.run_cli("migration-check", "--mailserver-root",
                                    str(self.root), "--json")
        self.assertEqual(code, manager.Exit.CONFLICT)
        self.assertIn("MANAGED_INSTALL_REQUIRED", result)
        self.assertEqual(self.install()[0], 0)
        code, result = self.run_cli("migration-check", "--mailserver-root",
                                    str(self.root), "--json")
        self.assertEqual(code, 0)
        report = json.loads(result)
        self.assertTrue(report["eligible"])
        self.assertFalse(report["changes_applied"])
        self.assertIn(("migration-check",), self.fake.calls)
        self.assertNotIn("apply", [call[0] for call in self.fake.calls[-1:]])

    def test_migrate_key_requires_existing_install_and_explicit_approval(self):
        code, result = self.run_cli("migrate-key", "--mailserver-root",
                                    str(self.root), "--yes")
        self.assertEqual(code, manager.Exit.INTEGRITY)
        self.assertNotIn(("migrate-key",), self.fake.calls)
        self.assertEqual(self.install()[0], 0)
        code, result = self.run_cli("migrate-key", "--mailserver-root",
                                    str(self.root), "--yes")
        self.assertEqual(code, 0)
        self.assertIn(("migrate-key",), self.fake.calls)

    def test_version_is_unprivileged_and_does_not_claim_other_adapters(self):
        code, output = self.run_cli("version", "--json")
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data["supported_adapters"], ["mailcow_rspamd"])
        self.assertFalse(data["smtp_verified"])
    def test_install_then_status_preserves_channel_and_root(self):
        self.assertEqual(self.install()[0], 0)
        self.assertEqual(self.fake.calls, [("verify_source", "a" * 40),
                                           ("plan", "a" * 40), ("apply", "a" * 40)])
        code, output = self.run_cli("status", "--json")
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data["state"], "managed")
        self.assertEqual(data["release_channel"], "beta")
        self.assertEqual(data["installed_revision"], "a" * 40)
        self.assertFalse(data["smtp_verified"])
    def test_full_uninstall_requires_binding_and_explicit_approval(self):
        self.assertEqual(self.run_cli("uninstall", "--all", "--yes", "--mailserver-root", str(self.root))[0],
                         manager.Exit.CONFLICT)
        self.assertEqual(self.install()[0], 0)
        self.assertEqual(self.run_cli("version", "--all")[0], manager.Exit.INPUT)
        self.assertEqual(self.run_cli("status", "--all")[0], manager.Exit.INPUT)
        with patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(self.run_cli("uninstall", "--all")[0], manager.Exit.PENDING)
        self.assertNotIn(("uninstall_all",), self.fake.calls)
        self.assertEqual(self.run_cli("uninstall", "--all", "--yes")[0], 0)
        self.assertIn(("uninstall_all",), self.fake.calls)
        self.assertNotIn(("uninstall",), self.fake.calls)

    def test_full_uninstall_after_normal_uninstall(self):
        self.assertEqual(self.install()[0], 0)
        self.assertEqual(self.run_cli("uninstall", "--yes")[0], 0)
        self.assertEqual(self.run_cli("uninstall", "--all", "--yes")[0], 0)
        self.assertEqual(self.fake.calls[-2:], [("uninstall",), ("uninstall_all",)])

    def test_noninteractive_approval_required(self):
        with patch("sys.stdin.isatty", return_value=False):
            code, _ = self.run_cli("install", "--mailserver-root", str(self.root),
                                   "--channel", "beta", *self.source())
        self.assertEqual(code, manager.Exit.PENDING)
        self.assertFalse(self.saved)
        self.assertNotIn(("apply", "a" * 40), self.fake.calls)
    def test_check_does_not_invent_release_order_or_download(self):
        self.install()
        code, output = self.run_cli("check", "--json", *self.source("b"))
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertTrue(data["candidate_differs"])
        self.assertIsNone(data["update_available"])
        self.assertFalse(data["version_order_verified"])
        self.assertFalse(data["publisher_signature_verified"])
    def test_update_requires_explicit_unordered_revision_approval(self):
        self.install()
        self.assertEqual(self.run_cli("update", "--yes", *self.source("b"))[0],
                         manager.Exit.PENDING)
        self.assertEqual(self.run_cli("update", "--yes", "--confirm-unordered-revision",
                                      *self.source("b"))[0], 0)
        self.assertEqual(self.fake.state.revision, "b" * 40)
    def test_channel_switch_and_second_root_fail_closed(self):
        self.install()
        self.assertEqual(self.run_cli("update", "--channel", "stable", "--yes",
                                      *self.source())[0], manager.Exit.CONFLICT)
        self.assertEqual(self.run_cli("status", "--mailserver-root", "/other",
                                      "--json")[0], manager.Exit.CONFLICT)
        self.assertEqual(self.run_cli("update", "--channel", "stable", "--switch-channel",
                                      "--yes", *self.source())[0], 0)
        self.assertEqual(self.config["release_channel"], "stable")
    def test_signed_check_is_read_only_and_update_accepts_before_apply(self):
        from scripts import adapter_package as pkg
        self.install()
        release = pkg.VerifiedPackage(
            {"source_commit": "b" * 40, "adapter_version": "0.2.0",
             "release_id": "adapter-mailcow-rspamd-0.2.0-beta", "channel": "beta"},
            "c" * 64, {},
        )
        verifier, distribution = Mock(), Mock()
        verifier.PackageError = pkg.PackageError
        distribution.stage.return_value = self.root
        distribution.update_status.return_value = {"update_available": None, "installed_adapter_version": None}
        order = []
        distribution.accept.side_effect = lambda value: order.append("accepted")
        original_apply = self.fake.apply
        def apply(ctx, candidate, **kwargs):
            order.append("applied")
            original_apply(ctx, candidate, **kwargs)
        with patch.object(manager, "publisher_trust_exists", return_value=True), \
             patch.object(manager, "_signed_candidate", return_value=(verifier, distribution, release)), \
             patch.object(self.fake, "compatibility", create=True, return_value={"fixture": True}), \
             patch.object(self.fake, "apply", side_effect=apply):
            code, output = self.run_cli("check", "--json")
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(output)["publisher_signature_verified"])
            distribution.accept.assert_not_called()
            distribution.stage.assert_not_called()
            with patch("sys.stdin.isatty", return_value=False):
                self.assertEqual(self.run_cli("update", "--release-version", "0.2.0")[0],
                                 manager.Exit.PENDING)
            distribution.accept.assert_not_called()
            self.assertEqual(self.run_cli("update", "--yes")[0], 0)
            self.assertEqual(order, ["accepted", "applied"])
            distribution.record_installed.assert_called_once()
            self.assertEqual(self.fake.state.revision, "b" * 40)

    def test_signed_check_reports_only_on_explicit_request_without_applying(self):
        from scripts import adapter_package as pkg
        self.install()
        release = pkg.VerifiedPackage(
            {"source_commit": "b"*40, "adapter_version": "0.2.0",
             "release_id": "adapter-mailcow-rspamd-0.2.0-beta", "channel": "beta"},
            "c"*64, {})
        verifier, distribution = Mock(), Mock()
        verifier.PackageError = pkg.PackageError
        distribution.update_status.return_value = {"update_available": True, "installed_adapter_version": "0.1.0"}
        with patch.object(manager, "publisher_trust_exists", return_value=True), \
             patch.object(manager, "_signed_candidate", return_value=(verifier, distribution, release)), \
             patch.object(self.fake, "report_candidate", create=True, return_value=True) as report:
            self.assertEqual(self.run_cli("check", "--json")[0], 0)
            report.assert_not_called()
            code, output = self.run_cli("check", "--report-status", "--json")
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(output)["host_report_sent"])
            self.assertEqual(report.call_args.args[1], release)
            self.assertFalse(report.call_args.kwargs["exact"])
            code, output = self.run_cli("check", "--release-version", "0.2.0", "--report-status", "--json")
            self.assertEqual(code, 0)
            self.assertTrue(report.call_args.kwargs["exact"])
            distribution.accept.assert_not_called()
            distribution.stage.assert_not_called()
            self.assertEqual(self.fake.state.revision, "a"*40)
        self.assertEqual(self.run_cli("check", "--report-status", "--json")[0], manager.Exit.INPUT)
        self.assertEqual(self.run_cli("update", "--report-status", "--yes")[0], manager.Exit.INPUT)

    def test_signed_update_stops_before_apply_when_revalidation_fails(self):
        from scripts import adapter_package as pkg
        self.install()
        release = pkg.VerifiedPackage({"source_commit": "b"*40,
                                       "release_id": "fixture"}, "c"*64, {})
        verifier, distribution = Mock(), Mock()
        verifier.PackageError = pkg.PackageError
        verifier.require_compatible.side_effect = pkg.PackageError("UNTESTED_HOST_OR_ENGINE_COMBINATION")
        distribution.stage.return_value = self.root
        with patch.object(manager, "publisher_trust_exists", return_value=True), \
             patch.object(manager, "_signed_candidate", return_value=(verifier, distribution, release)), \
             patch.object(self.fake, "compatibility", create=True, return_value={}), \
             patch.object(self.fake, "apply") as apply:
            code, _ = self.run_cli("update", "--release-version", "0.2.0", "--yes")
            self.assertEqual(code, manager.Exit.INTEGRITY)
            apply.assert_not_called()
            distribution.accept.assert_not_called()

    def test_configured_publisher_never_falls_back_to_hash_only_update(self):
        self.install()
        with patch.object(manager, "publisher_trust_exists", return_value=True):
            code, output = self.run_cli("update", "--yes", "--confirm-unordered-revision",
                                        *self.source("b"))
        self.assertEqual(code, manager.Exit.INTEGRITY)
        self.assertIn("SIGNED_RELEASE_REQUIRED", output)
        self.assertEqual(self.fake.state.revision, "a" * 40)

    def test_signed_release_cannot_be_combined_with_local_source(self):
        self.install()
        code, output = self.run_cli("check", "--json", "--release-version", "0.1.0",
                                    *self.source())
        self.assertEqual(code, manager.Exit.INPUT)
        self.assertIn("SIGNED_RELEASE_OPTIONS_CONFLICT", output)

    def test_failed_channel_switch_does_not_change_config(self):
        self.install()
        with patch.object(self.fake, "apply", side_effect=ValueError("controlled failure")):
            code, _ = self.run_cli("update", "--channel", "stable", "--switch-channel",
                                   "--yes", *self.source())
        self.assertEqual(code, manager.Exit.FAILED)
        self.assertEqual(self.config["release_channel"], "beta")

    def test_legacy_requires_adoption(self):
        self.fake.state = manager.Discovery("legacy")
        self.assertEqual(self.install()[0], manager.Exit.PENDING)
        self.assertEqual(self.run_cli("install", "--mailserver-root", str(self.root),
                                     "--channel", "beta", "--adopt-unmanaged", "--yes",
                                     *self.source())[0], 0)
    def test_interrupted_transaction_blocks_mutation_except_recovery(self):
        self.install()
        self.fake.state = manager.Discovery("interrupted")
        self.assertEqual(self.run_cli("verify", "--json")[0], manager.Exit.RECOVERY)
        self.assertEqual(self.run_cli("sync", "--yes")[0], manager.Exit.RECOVERY)
        self.assertEqual(self.run_cli("recover", "--yes")[0], 0)
    def test_repair_requires_exact_revision(self):
        self.install()
        self.fake.state = manager.Discovery("damaged", "a" * 40, integrity="failed")
        self.assertEqual(self.run_cli("repair", "--yes", *self.source("b"))[0],
                         manager.Exit.CONFLICT)
        self.assertEqual(self.run_cli("repair", "--yes", *self.source())[0], 0)
    def test_backup_rollback_sync_uninstall_delegate(self):
        self.install()
        for action in ("backup", "rollback", "sync", "uninstall"):
            self.assertEqual(self.run_cli(action, "--yes")[0], 0)
            self.assertIn((action,), self.fake.calls)
        self.assertEqual(self.fake.state.state, "absent")
        path, envelope = manager._write_private.call_args.args
        self.assertEqual(path.parent, manager.BACKUP_DIR)
        self.assertEqual(json.loads(envelope)["adapter"], "mailcow_rspamd")
        self.assertTrue(manager._write_private.call_args.kwargs["exclusive"])
    def test_json_output_does_not_render_foreign_error(self):
        self.install()
        with patch.object(self.fake, "discover", side_effect=ValueError("secret-value")):
            code, output = self.run_cli("doctor", "--json")
        self.assertEqual(code, manager.Exit.FAILED)
        self.assertNotIn("secret-value", output)
        self.assertEqual(json.loads(output)["reason"], "LOCAL_OPERATION_FAILED")


if __name__ == "__main__":
    unittest.main()
