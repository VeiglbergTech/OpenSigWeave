"""Security and contract tests for the unified host entrypoint groundwork."""
from __future__ import annotations

from pathlib import Path
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import config_manager as config

from scripts import lifecycle_metadata as m
from scripts import osw_lifecycle as cli


def fixture(channel="beta"):
    return {
        "schema": 1, "channel": channel, "version": "2026.12-beta",
        "git_commit": "a" * 40, "image_id": "sha256:" + "b" * 64,
        "registry_digest": None, "database_schema_version": "abc123",
        "filesystem_layout_version": "1",
        "effective_compose_sha256": "c" * 64,
        "last_successful_operation": "install",
    }


class LifecycleMetadataTests(unittest.TestCase):
    def test_roundtrip_private_permissions_and_atomic_replace(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "private"
            root.mkdir(mode=0o700)
            path = root / "state.json"
            m.atomic_write(path, fixture())
            self.assertEqual(m.read(path), fixture())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            m.atomic_write(path, fixture("stable"))
            self.assertEqual(m.read(path)["channel"], "stable")

    def test_invalid_or_tampered_metadata_fails_closed(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "lifecycle.json"
            self.assertIsNone(m.read(path))
            invalid = fixture()
            invalid["image_id"] = "not-a-digest"
            with self.assertRaises(m.MetadataError):
                m.atomic_write(path, invalid)
            path.write_text(json.dumps(fixture()))
            path.chmod(0o644)
            with self.assertRaises(m.MetadataError):
                m.read(path)
            path.chmod(0o600)
            self.assertEqual(m.read(path), fixture())
            path.write_text("{bad json")
            with self.assertRaises(m.MetadataError):
                m.read(path)

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "actual"
            target.write_text("test")
            link = Path(work) / "state"
            link.symlink_to(target)
            with self.assertRaises(m.MetadataError):
                m.read(link)
            with self.assertRaises(m.MetadataError):
                m.atomic_write(link, fixture())


class LifecycleCliTests(unittest.TestCase):
    def setUp(self):
        # The updater-bootstrap trust boundary is exercised independently in
        # test_updater_bootstrap; keep these lifecycle-gate tests offline and
        # independent of the checkout's local branch/working-tree state.
        self.bootstrap_patch = patch(
            "scripts.updater_bootstrap.bootstrap", return_value=None
        )
        self.bootstrap_patch.start()
        self.addCleanup(self.bootstrap_patch.stop)
        self.channel_patch = patch("scripts.deploy_common.current_channel", return_value="beta")
        self.channel_patch.start()
        self.addCleanup(self.channel_patch.stop)

    def test_invalid_flags_rejected(self):
        for arguments in (["update", "--beta", "--stable"], ["update", "--check", "--dry-run"], ["repair", "--beta"], ["repair", "--stable"]):
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                cli._args(arguments)

    def test_updater_bootstrap_restart_precedes_lifecycle_recovery(self):
        class Restarted(Exception):
            pass

        with patch("scripts.deploy_common.current_channel", return_value="beta"), \
             patch("scripts.updater_bootstrap.bootstrap", return_value="d" * 40), \
             patch("scripts.updater_bootstrap.restart_for_bootstrap", side_effect=Restarted) as restart, \
             patch("scripts.lifecycle_legacy.recover_legacy_beta_pin") as recovery:
            with self.assertRaises(Restarted):
                cli._dispatch_locked(["update"])
        restart.assert_called_once()
        recovery.assert_not_called()

    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    def test_beta_refuses_unpinned_local_compose(self):
        self.assertEqual(cli.main(["install", "--beta", "--disposable-rehearsal"]), 4)

    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    def test_stable_requires_eligibility(self):
        with patch("scripts.release_target.latest_release", side_effect=ValueError("not eligible")):
            self.assertEqual(cli.main(["install"]), 4)

    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    def test_cross_channel_blocked(self, reader):
        self.assertEqual(cli.main(["update", "--stable"]), 4)
        self.assertEqual(cli.main(["update"]), 4)

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", side_effect=[None, fixture("beta")])
    @patch.object(cli, "_adopt_verified_existing_installation")
    @patch("scripts.lifecycle_legacy.inspect_legacy", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_update_verified_beta", return_value=0)
    @patch.object(cli, "_offer_cleanup_after_cutover")
    def test_existing_beta_without_metadata_is_verified_and_adopted_before_update(
            self, cleanup, update, verify, inspect, adopt, reader):
        self.assertEqual(cli.main(["update"]), 0)
        adopt.assert_called_once_with("beta")
        verify.assert_called_once_with(fixture("beta"))
        update.assert_called_once_with(fixture("beta"), unittest.mock.ANY)

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", side_effect=[None, fixture("beta")])
    @patch.object(cli, "_adopt_verified_existing_installation")
    @patch("scripts.lifecycle_legacy.inspect_legacy", return_value=fixture("beta"))
    def test_legacy_migration_preserves_channel_and_rejects_explicit_change(
            self, inspect, adopt, reader):
        self.assertEqual(cli.main(["update", "--stable"]), 4)
        adopt.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_repair_verified_beta", return_value=0)
    @patch.object(cli, "_offer_cleanup_after_cutover")
    def test_repair_cleanup_only_after_verified_success(self, cleanup_action, repair, reader):
        self.assertEqual(cli.main(["repair", "--cleanup-old-image"]), 0)
        cleanup_action.assert_called_once_with(fixture("beta"), explicit=True)
        repair.assert_called_once()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_repair_verified_beta", side_effect=cli.LifecycleBlocked("failure"))
    @patch.object(cli, "_offer_cleanup_after_cutover")
    def test_failed_repair_never_offers_cleanup(self, cleanup_action, repair, reader):
        self.assertEqual(cli.main(["repair", "--cleanup-old-image"]), 4)
        cleanup_action.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_update_verified_beta", return_value=0)
    @patch.object(cli, "_offer_cleanup_after_cutover")
    def test_beta_update_cleanup_requires_separate_opt_in(self, cleanup_action, update, verify, reader):
        self.assertEqual(cli.main(["update", "--yes"]), 0)
        cleanup_action.assert_called_once_with(fixture("beta"), explicit=False)
        cleanup_action.reset_mock()
        self.assertEqual(cli.main(["update", "--cleanup-old-image"]), 0)
        cleanup_action.assert_called_once_with(fixture("beta"), explicit=True)

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute")
    def test_read_only_planning_rejects_cleanup_option(self, execute, verify, reader):
        for args in (["update", "--check", "--cleanup-old-image"],
                     ["update", "--dry-run", "--cleanup-old-image"],
                     ["update", "--prefetch", "--cleanup-old-image"]):
            with self.subTest(args=args):
                self.assertEqual(cli.main(args), 4)
        execute.assert_not_called()

    def test_cleanup_rejected_during_recovery_resume(self):
        with tempfile.TemporaryDirectory() as work:
            journal = Path(work) / "pending.json"
            journal.write_text("pending", encoding="utf-8")
            with patch.object(cli, "JOURNAL", journal), patch.object(cli, "read") as read_state:
                self.assertEqual(cli.main(["update", "--resume", "--cleanup-old-image"]), 4)
                self.assertEqual(cli.main(["repair", "--resume", "--cleanup-old-image"]), 4)
                read_state.assert_not_called()

    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch("scripts.lifecycle_cleanup.offer_cleanup", side_effect=RuntimeError("test failure"))
    def test_optional_cleanup_failure_is_nonfatal_after_commit(self, offer, read_state):
        cli._offer_cleanup_after_cutover(fixture("beta"), explicit=True)
        offer.assert_called_once()

    def test_persisted_channel_requires_matching_live_deployment(self):
        record = fixture("beta")
        installed = {**record, "image_id": "sha256:" + "d" * 64}
        with patch("scripts.lifecycle_legacy.inspect_legacy", return_value=installed):
            with self.assertRaises(cli.LifecycleBlocked):
                cli._verify_recorded_deployment(record)
        with patch("scripts.lifecycle_legacy.inspect_legacy", return_value=record):
            self.assertIsNone(cli._verify_recorded_deployment(record))

    def test_persisted_compose_project_is_immutable(self):
        record = {**fixture("beta"), "compose_project": "osw-1"}
        with patch("scripts.lifecycle_legacy.inspect_legacy", return_value={**record, "compose_project": "osw-2"}):
            with self.assertRaises(cli.LifecycleBlocked):
                cli._verify_recorded_deployment(record)

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute", return_value=0)
    def test_read_only_beta_check_delegates_to_existing_manager(
            self, execute, verify, read_metadata):
        self.assertEqual(cli.main(["update", "--check"]), 0)
        verify.assert_called_once()
        execute.assert_called_once_with("update_manager.py", "--check", "--beta")

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("stable"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute", return_value=0)
    def test_stable_check_only_accepts_release_bundle(
            self, execute, verify, read_metadata):
        with patch("scripts.deploy_common.bundle_mode", return_value=False):
            self.assertEqual(cli.main(["update", "--check"]), 4)
        execute.assert_not_called()
        with patch("scripts.deploy_common.bundle_mode", return_value=True):
            self.assertEqual(cli.main(["update", "--check"]), 0)
        execute.assert_called_once_with("update_manager.py", "--check")

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute")
    def test_check_refuses_mutating_flags(self, execute, verify, read_metadata):
        self.assertEqual(cli.main(["update", "--check", "--skip-start"]), 4)
        with self.assertRaises(SystemExit) as caught:
            cli.main(["update", "--check", "--prefetch"])
        self.assertEqual(caught.exception.code, 2)
        execute.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute", return_value=0)
    def test_read_only_beta_dry_run_delegates_to_existing_preflight(
            self, execute, verify, read_metadata):
        self.assertEqual(cli.main(["update", "--dry-run"]), 0)
        execute.assert_called_once_with("update_manager.py", "--dry-run", "--beta")

    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    def test_existing_install_requires_explicit_verified_adoption(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / ".env").write_text("APP_PORT=8085\\n", encoding="utf-8")
            with patch.object(cli, "ROOT", root), patch.object(
                    cli, "_adopt_verified_existing_installation") as adopt:
                self.assertEqual(cli.main(["install", "--beta"]), 0)
                adopt.assert_called_once_with("beta")

    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    def test_adoption_refuses_channel_mismatch(self):
        with patch("scripts.deploy_common.exclusive_lock") as lock, patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.lifecycle_legacy.inspect_legacy",
                return_value={**fixture("beta"), "compose_project": "osw-existing"}), patch(
                "pathlib.Path.exists", return_value=False), patch(
                "scripts.lifecycle_metadata.atomic_write") as write:
            lock.return_value.__enter__ = lambda *a: None
            lock.return_value.__exit__ = lambda *a: None
            with self.assertRaises(cli.LifecycleBlocked):
                cli._adopt_verified_existing_installation("stable")
            write.assert_not_called()

    def test_legacy_beta_migration_precedes_metadata_commit(self):
        legacy_record = {**fixture("beta"), "compose_project": "existing",
                         "legacy_compose": True}
        migrated = {**legacy_record, "legacy_compose": False}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work); (root / ".env").write_text("ENGINE_API_KEY=x\n")
            metadata = root / ".opensigweave" / "lifecycle.json"
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            events = []
            with patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", metadata), \
                 patch.object(cli, "JOURNAL", journal), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.inspect_legacy",
                       side_effect=[legacy_record, migrated]), \
                 patch("scripts.lifecycle_legacy.migrate_legacy_beta_pin",
                       side_effect=lambda *a: (events.append("migration"), migrated)[1]), \
                 patch("scripts.lifecycle_metadata.atomic_write",
                       side_effect=lambda *a: events.append("metadata")), \
                 patch("scripts.lifecycle_legacy.recover_legacy_beta_pin",
                       side_effect=lambda *a: events.append("recovery")):
                cli._adopt_verified_existing_installation("beta")
            self.assertEqual(events, ["migration", "metadata", "recovery"])

    def test_failed_legacy_migration_never_writes_lifecycle_metadata(self):
        legacy_record = {**fixture("beta"), "compose_project": "existing",
                         "legacy_compose": True}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work); (root / ".env").write_text("ENGINE_API_KEY=x\n")
            with patch.object(cli, "ROOT", root), \
                 patch.object(cli, "METADATA", root / ".opensigweave/lifecycle.json"), \
                 patch.object(cli, "JOURNAL", root / ".opensigweave/lifecycle-transaction.json"), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.inspect_legacy", return_value=legacy_record), \
                 patch("scripts.lifecycle_legacy.migrate_legacy_beta_pin",
                       side_effect=m.MetadataError("migration verification failed")), \
                 patch("scripts.lifecycle_metadata.atomic_write") as write:
                with self.assertRaises(m.MetadataError):
                    cli._adopt_verified_existing_installation("beta")
                write.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute", return_value=0)
    def test_verified_prefetch_uses_existing_authorized_source_fetch(
            self, execute, verify, read_metadata):
        self.assertEqual(cli.main(["update", "--prefetch"]), 0)
        execute.assert_called_once_with("update_manager.py", "--prefetch", "--beta")

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "read", return_value=fixture("beta"))
    @patch.object(cli, "_verify_recorded_deployment")
    @patch.object(cli, "_execute")
    def test_prefetch_does_not_accept_unsafe_shortcuts(
            self, execute, verify, read_metadata):
        self.assertEqual(cli.main(["update", "--prefetch", "--continue-without-backup"]), 4)
        execute.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "_execute", return_value=0)
    def test_fresh_beta_requires_approved_source_and_records_verified_install(self, execute):
        record = fixture("beta")
        with tempfile.TemporaryDirectory() as work, patch.dict("os.environ", {}, clear=True), patch.object(cli, "ROOT", Path(work)), patch("scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.current_sha", return_value="a" * 40), patch(
                "scripts.deploy_common.remote_sha", return_value="a" * 40), patch(
                "scripts.lifecycle_journal.begin") as begin, patch(
                "scripts.lifecycle_journal.advance") as advance, patch(
                "scripts.lifecycle_journal.finalize") as finalize, patch(
                "scripts.lifecycle_legacy.inspect_legacy", return_value=record), patch(
                "scripts.osw_lifecycle.sys.stdin.isatty", return_value=True), redirect_stdout(StringIO()) as output:
            cli._install_verified_beta()
            self.assertEqual(output.getvalue().splitlines(), [
                f"[ OK ] OpenSigWeave Beta installation complete: version={record['version']} commit={'a' * 40}"])
            execute.assert_called_once_with("install_manager.py", "--channel", "beta",
                                            "--disposable-rehearsal", "--native-https")
            begin.assert_called_once()
            self.assertEqual(advance.call_count, 5)
            self.assertEqual(finalize.call_args.args[2]["last_successful_operation"], "install")
            self.assertNotIn("OSW_MANAGED_LIFECYCLE", __import__("os").environ)

    def test_successful_manager_findings_are_not_repeated_by_the_parent(self):
        from scripts import deploy_common as host
        env = {"APP_WEB_MODE": "native", "LOCAL_ADMIN_PASSWORD_HASH": ""}
        for result, repeated in ((0, False), (7, True)):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as work, \
                 patch.dict("os.environ", {}, clear=True), patch.object(cli, "ROOT", Path(work)), \
                 patch.object(host, "parse_env", return_value=env), patch.object(host, "_verify_health") as verify, \
                 patch.object(cli, "_execute", return_value=result), redirect_stdout(StringIO()) as output:
                (Path(work) / ".env").touch()
                self.assertEqual(cli._execute_managed("install_manager.py"), result)
                host.healthcheck(env)
                verify.assert_called_once()
                self.assertEqual("checks passed" in output.getvalue(), repeated)

    def test_invalid_proxy_preflight_clears_empty_journal_and_corrected_retry_succeeds(self):
        record = fixture("beta")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            calls = []

            def execute(script, *args):
                calls.append((script, args))
                if len(calls) == 1:
                    with self.assertRaises(config.DeploymentError):
                        config.create_values(
                            hostname="example.com", allowed_hosts="example.com",
                            trusted_proxy_cidrs="0.0.0.0/0", web_setup=True,
                        )
                    return 4
                self.assertEqual(config._trusted_proxies("10.20.0.0/16"), "10.20.0.0/16")
                return 0

            with patch.dict("os.environ", {}, clear=True), \
                 patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", metadata), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "_execute", side_effect=execute), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.deploy_common.current_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.remote_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.docker", return_value=""), \
                 patch("scripts.lifecycle_legacy.inspect_legacy", return_value=record), \
                 patch("scripts.osw_lifecycle.sys.stdin.isatty", return_value=True):
                with self.assertRaisesRegex(cli.LifecycleBlocked, "empty install journal was cleared"):
                    cli._install_verified_beta()
                self.assertFalse(journal.exists())
                self.assertEqual(cli._install_verified_beta(), None)

            self.assertEqual(len(calls), 2)
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), record)

    def test_failed_install_keeps_journal_when_configuration_was_written(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            env_file = root / ".env"

            def failed_after_config(script, *args):
                env_file.write_text("synthetic config marker\n", encoding="utf-8")
                return 4

            with patch.dict("os.environ", {}, clear=True), \
                 patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", root / ".opensigweave/lifecycle.json"), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "_execute", side_effect=failed_after_config), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.deploy_common.current_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.remote_sha", return_value="a" * 40), \
                 patch("scripts.lifecycle_legacy.inspect_legacy", return_value=fixture("beta")), \
                 patch("scripts.osw_lifecycle.sys.stdin.isatty", return_value=True):
                with self.assertRaisesRegex(cli.LifecycleBlocked, "recovery journal retained"):
                    cli._install_verified_beta()
            self.assertTrue(journal.is_file())
            self.assertTrue(env_file.is_file())

    def test_failed_install_keeps_journal_when_osw_container_exists(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"

            def docker(*args):
                if args[:4] == ("container", "ls", "--all", "--quiet"):
                    return "a" * 64
                if args[:2] == ("container", "inspect"):
                    return (
                        "/osw-beta-abcdef123456-opensigweave-1|opensigweave-beta:local|"
                        '{"com.docker.compose.project":"osw-beta-abcdef123456"}'
                    )
                self.fail("inventory must stop after finding an OSW container")

            with patch.dict("os.environ", {}, clear=True), \
                 patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", root / ".opensigweave/lifecycle.json"), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "_execute", return_value=4), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.deploy_common.current_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.remote_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.docker", side_effect=docker), \
                 patch("scripts.osw_lifecycle.sys.stdin.isatty", return_value=True):
                with self.assertRaisesRegex(cli.LifecycleBlocked, "recovery journal retained"):
                    cli._install_verified_beta()
            self.assertTrue(journal.is_file())

    def test_failed_install_keeps_journal_when_osw_volume_exists(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"

            def docker(*args):
                if args[:4] == ("container", "ls", "--all", "--quiet"):
                    return ""
                if args[:3] == ("volume", "ls", "--quiet"):
                    return "osw-beta-abcdef123456_postgres_data"
                if args[:2] == ("volume", "inspect"):
                    return (
                        "osw-beta-abcdef123456_postgres_data|"
                        '{"com.docker.compose.project":"osw-beta-abcdef123456"}'
                    )
                self.fail("inventory must stop after finding an OSW volume")

            with patch.dict("os.environ", {}, clear=True), \
                 patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", root / ".opensigweave/lifecycle.json"), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "_execute", return_value=4), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.deploy_common.current_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.remote_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.docker", side_effect=docker), \
                 patch("scripts.osw_lifecycle.sys.stdin.isatty", return_value=True):
                with self.assertRaisesRegex(cli.LifecycleBlocked, "recovery journal retained"):
                    cli._install_verified_beta()
            self.assertTrue(journal.is_file())

    def test_insecure_proxy_flags_are_not_supported_on_unified_installer(self):
        for command in (["install", "--beta", "--proxy-mode"],
                        ["install", "--beta", "--native-https"]):
            with self.subTest(command=command), self.assertRaises(SystemExit):
                cli._args(command)

    def test_external_docker_or_compose_context_is_rejected_before_journaling(self):
        for key in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT"):
            with self.subTest(key=key), patch.dict("os.environ", {key: "synthetic-override"}, clear=True), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_journal.begin") as begin, \
                 patch.object(cli, "_execute") as execute:
                with self.assertRaisesRegex(cli.LifecycleBlocked, "external Docker/Compose override"):
                    cli._install_verified_beta()
                begin.assert_not_called()
                execute.assert_not_called()

    def test_existing_empty_preflight_journal_is_cleared_before_corrected_install(self):
        record = fixture("beta")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            from scripts.lifecycle_journal import begin
            begin(journal, operation="install", target_channel="beta", target_commit="a" * 40)

            with patch.dict("os.environ", {}, clear=True), \
                 patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", metadata), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "_execute", return_value=0), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.deploy_common.current_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.remote_sha", return_value="a" * 40), \
                 patch("scripts.deploy_common.docker", return_value=""), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.lifecycle_legacy.recover_legacy_beta_pin"), \
                 patch("scripts.lifecycle_legacy.inspect_legacy", return_value=record), \
                 patch("scripts.osw_lifecycle.sys.stdin.isatty", return_value=True):
                self.assertEqual(cli._dispatch_locked(["install", "--beta"]), 0)

            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), record)

    def test_existing_preflight_journal_with_config_remains_blocked(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            env_file = root / ".env"
            from scripts.lifecycle_journal import begin
            begin(journal, operation="install", target_channel="beta", target_commit="a" * 40)
            env_file.write_text("synthetic config marker\n", encoding="utf-8")

            with patch.dict("os.environ", {}, clear=True), \
                 patch.object(cli, "ROOT", root), patch.object(cli, "METADATA", metadata), \
                 patch.object(cli, "JOURNAL", journal), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.lifecycle_legacy.recover_legacy_beta_pin"):
                with self.assertRaisesRegex(cli.LifecycleBlocked, "Unresolved lifecycle transaction"):
                    cli._dispatch_locked(["install", "--beta"])

            self.assertTrue(journal.is_file())
            self.assertTrue(env_file.is_file())

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "_execute")
    def test_noninteractive_default_https_refuses_before_creating_journal(self, execute):
        with tempfile.TemporaryDirectory() as work, patch.dict("os.environ", {}, clear=True), patch.object(cli, "ROOT", Path(work)), patch(
                "scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.current_sha", return_value="a" * 40), patch(
                "scripts.deploy_common.remote_sha", return_value="a" * 40), patch(
                "scripts.osw_lifecycle.sys.stdin.isatty", return_value=False), patch(
                "scripts.lifecycle_journal.begin") as begin:
            with self.assertRaises(cli.LifecycleBlocked):
                cli._install_verified_beta()
            begin.assert_not_called()
            execute.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "_execute")
    def test_fresh_beta_refuses_outdated_source_before_issuing_install(self, execute):
        with patch("scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.current_sha", return_value="a" * 40), patch(
                "scripts.deploy_common.remote_sha", return_value="b" * 40):
            with self.assertRaises(cli.LifecycleBlocked):
                cli._install_verified_beta()
        execute.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "_execute")
    def test_beta_refuses_host_environment_image_overrides_before_install(self, execute):
        with patch("scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch.dict(
                "os.environ", {"OSW_IMAGE_REF": "ghcr.io/untrusted/image:latest"}):
            with self.assertRaises(cli.LifecycleBlocked):
                cli._install_verified_beta()
        execute.assert_not_called()

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "_execute", return_value=0)
    def test_same_channel_beta_update_commits_only_after_verified_result(self, execute):
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        verified = dict(record)
        output = StringIO()

        def run_manager(*_args):
            self.assertEqual(os.environ.get("OSW_MANAGED_LIFECYCLE"), "1")
            return 0

        execute.side_effect = run_manager
        with patch("scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.parse_env", return_value={}), patch(
                "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                "scripts.deploy_common.remote_sha", return_value="d" * 40), patch(
                "scripts.lifecycle_journal.begin") as begin, patch(
                "scripts.lifecycle_journal.advance") as advance, patch(
                "scripts.lifecycle_journal.finalize") as finalize, patch(
                "scripts.lifecycle_legacy.inspect_legacy",
                return_value={**verified, "git_commit": "d" * 40}), redirect_stdout(output):
            self.assertEqual(cli._update_verified_beta(record, cli._args(["update"])), 0)
            execute.assert_called_once_with("update_manager.py", "--beta")
            begin.assert_called_once()
            self.assertEqual(advance.call_count, 5)
            self.assertEqual(finalize.call_args.args[2]["git_commit"], "d" * 40)
        self.assertEqual(output.getvalue().splitlines(), [
            f"[ OK ] OpenSigWeave Beta update complete: version={record['version']} commit={'d' * 40}",
        ])

    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    @patch.object(cli, "_execute", return_value=7)
    def test_failed_beta_updater_does_not_commit_new_metadata(self, execute):
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with patch("scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.parse_env", return_value={}), patch(
                "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                "scripts.deploy_common.remote_sha", return_value="d" * 40), patch(
                "scripts.lifecycle_journal.begin") as begin, patch(
                "scripts.lifecycle_journal.advance") as advance, patch(
                "scripts.lifecycle_journal.finalize") as finalize:
            with self.assertRaises(cli.LifecycleBlocked):
                cli._update_verified_beta(record, cli._args(["update"]))
            begin.assert_called_once()
            advance.assert_not_called()
            finalize.assert_not_called()

    def test_beta_update_rejects_stop_before_health(self):
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with patch("scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"):
            with self.assertRaises(cli.LifecycleBlocked):
                cli._update_verified_beta(record, cli._args(["update", "--skip-start"]))

    def test_real_transaction_files_commit_only_after_verified_beta_update(self):
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        target = {**record, "git_commit": "d" * 40, "last_successful_operation": "update"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            with patch.object(cli, "ROOT", root), patch.object(cli, "JOURNAL", journal), patch.object(
                    cli, "METADATA", metadata), patch.object(cli, "_execute", return_value=0), patch(
                    "scripts.deploy_common.bundle_mode", return_value=False), patch(
                    "scripts.deploy_common.current_channel", return_value="beta"), patch(
                    "scripts.deploy_common.pristine"), patch(
                    "scripts.deploy_common.parse_env", return_value={}), patch(
                    "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                    "scripts.deploy_common.remote_sha", return_value="d" * 40), patch(
                    "scripts.lifecycle_legacy.inspect_legacy", return_value=target):
                self.assertEqual(cli._update_verified_beta(record, cli._args(["update"])), 0)
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), target)
            self.assertEqual(metadata.stat().st_mode & 0o777, 0o600)

    def test_real_transaction_persists_on_failed_beta_update(self):
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            with patch.object(cli, "ROOT", root), patch.object(cli, "JOURNAL", journal), patch.object(
                    cli, "METADATA", metadata), patch.object(cli, "_execute", return_value=7), patch(
                    "scripts.deploy_common.bundle_mode", return_value=False), patch(
                    "scripts.deploy_common.current_channel", return_value="beta"), patch(
                    "scripts.deploy_common.pristine"), patch(
                    "scripts.deploy_common.current_sha", return_value=record["git_commit"]), patch(
                    "scripts.deploy_common.parse_env", return_value={}), patch(
                    "scripts.deploy_common.exclusive_lock", return_value=nullcontext()), patch(
                    "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                    "scripts.deploy_common.remote_sha", return_value="d" * 40), patch(
                    "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch.object(
                    cli, "_verify_recorded_deployment", side_effect=cli.LifecycleBlocked("runtime changed")):
                with self.assertRaisesRegex(cli.LifecycleBlocked, "recovery journal retained"):
                    cli._update_verified_beta(record, cli._args(["update"]))
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)
            self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
            from scripts.lifecycle_journal import read_transaction
            self.assertEqual(read_transaction(journal)["stage"], "preflight")

    def test_failed_unchanged_beta_preflight_clears_its_own_journal(self):
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "ROOT", root), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), \
                 patch.object(cli, "_execute", return_value=4), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=record["git_commit"]), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.parse_env", return_value={}), \
                 patch("scripts.deploy_common.remote_sha", return_value="d" * 40), \
                 patch("scripts.lifecycle_compose.assert_beta_pinned"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment"):
                result = cli._update_verified_beta(record, cli._args(["update"]))
            self.assertEqual(result, 4)
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_unchanged_beta_preflight_is_recoverable_with_resume(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=record["git_commit"]), \
                 patch("scripts.deploy_common.remote_sha", return_value="d" * 40), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment") as verify:
                self.assertEqual(cli.main(["update", "--resume"]), 0)
                verify.assert_called_once_with(record)
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_preflight_clears_after_verified_forward_beta_promotion(self):
        from scripts.lifecycle_journal import begin
        installed = "930ddc0b65325174db59ca203e9ef3b7248eb82a"
        recorded_target = "0cc173d3f72927e7cdcab2a1ced18e4a5e12ba25"
        promoted_beta = "4ef435f74200a6297ca5391725fa871d95fd9e0d"
        record = {**fixture("beta"), "compose_project": "osw-existing",
                  "git_commit": installed}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta",
                  target_commit=recorded_target)
            git_calls = []

            def git(*args):
                git_calls.append(args)
                if args == ("fetch", "--no-tags", "origin", "refs/heads/beta"):
                    return ""
                if args == ("merge-base", recorded_target, promoted_beta):
                    return recorded_target
                self.fail(f"unexpected Git verification command: {args!r}")

            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=installed), \
                 patch("scripts.deploy_common.remote_sha",
                       side_effect=[promoted_beta, promoted_beta, promoted_beta]), \
                 patch("scripts.deploy_common.git", side_effect=git), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment") as verify:
                self.assertEqual(cli.main(["update", "--resume"]), 0)
                verify.assert_called_once_with(record)
            self.assertEqual(git_calls, [
                ("fetch", "--no-tags", "origin", "refs/heads/beta"),
                ("merge-base", recorded_target, promoted_beta),
            ])
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), record)

    def test_divergent_preflight_target_stays_blocked_with_sanitized_condition(self):
        from scripts.lifecycle_journal import begin
        installed = "930ddc0b65325174db59ca203e9ef3b7248eb82a"
        recorded_target = "0cc173d3f72927e7cdcab2a1ced18e4a5e12ba25"
        divergent_beta = "d" * 40
        record = {**fixture("beta"), "compose_project": "osw-existing",
                  "git_commit": installed}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta",
                  target_commit=recorded_target)

            def git(*args):
                if args == ("fetch", "--no-tags", "origin", "refs/heads/beta"):
                    return ""
                if args == ("merge-base", recorded_target, divergent_beta):
                    return "e" * 40
                self.fail(f"unexpected Git verification command: {args!r}")

            output = StringIO()
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=installed), \
                 patch("scripts.deploy_common.remote_sha", side_effect=[divergent_beta, divergent_beta]), \
                 patch("scripts.deploy_common.git", side_effect=git), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment"), redirect_stderr(output):
                self.assertEqual(cli.main(["update", "--resume"]), 4)
            self.assertIn("condition=beta_target_not_verified_forward", output.getvalue())
            self.assertNotIn(recorded_target, output.getvalue())
            self.assertNotIn(divergent_beta, output.getvalue())
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_preflight_with_legacy_update_journal_stays_blocked(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            legacy = {"stage": "migration", "channel": "beta"}
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=record["git_commit"]), \
                 patch("scripts.deploy_common.remote_sha", return_value="d" * 40), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=legacy), \
                 patch.object(cli, "_verify_recorded_deployment"):
                self.assertEqual(cli.main(["update", "--resume"]), 4)
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_preflight_with_moved_beta_target_stays_blocked(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=record["git_commit"]), \
                 patch("scripts.deploy_common.remote_sha", return_value="e" * 40), \
                 patch("scripts.deploy_common.git", side_effect=lambda *args: "a" * 40), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment"):
                self.assertEqual(cli.main(["update", "--resume"]), 4)
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_preflight_keeps_journal_when_forward_history_is_unverified(self):
        from scripts.lifecycle_journal import begin
        installed = "930ddc0b65325174db59ca203e9ef3b7248eb82a"
        recorded_target = "0cc173d3f72927e7cdcab2a1ced18e4a5e12ba25"
        promoted_beta = "4ef435f74200a6297ca5391725fa871d95fd9e0d"
        record = {**fixture("beta"), "compose_project": "osw-existing",
                  "git_commit": installed}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta",
                  target_commit=recorded_target)
            output = StringIO()
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=installed), \
                 patch("scripts.deploy_common.remote_sha", return_value=promoted_beta), \
                 patch("scripts.deploy_common.git", side_effect=RuntimeError("private fetch detail")), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment"), redirect_stderr(output):
                self.assertEqual(cli.main(["update", "--resume"]), 4)
            self.assertIn("condition=beta_target_not_verified_forward", output.getvalue())
            self.assertNotIn("private fetch detail", output.getvalue())
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_preflight_reports_host_override_without_echoing_value(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        override_value = "ghcr.io/private-registry/private-image:tag"
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            output = StringIO()
            with patch.dict("os.environ", {"OSW_IMAGE_REF": override_value}, clear=True), \
                 patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=record["git_commit"]), \
                 patch("scripts.deploy_common.remote_sha") as remote_sha, \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 redirect_stderr(output):
                self.assertEqual(cli.main(["update", "--resume"]), 4)
            self.assertIn("condition=host_override_present", output.getvalue())
            self.assertNotIn(override_value, output.getvalue())
            remote_sha.assert_not_called()
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)

    def test_interrupted_preflight_keeps_journal_if_beta_advances_during_checks(self):
        from scripts.lifecycle_journal import begin
        installed = "930ddc0b65325174db59ca203e9ef3b7248eb82a"
        recorded_target = "0cc173d3f72927e7cdcab2a1ced18e4a5e12ba25"
        promoted_beta = "4ef435f74200a6297ca5391725fa871d95fd9e0d"
        later_beta = "f" * 40
        record = {**fixture("beta"), "compose_project": "osw-existing",
                  "git_commit": installed}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            journal = root / ".opensigweave" / "lifecycle-transaction.json"
            metadata = root / ".opensigweave" / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta",
                  target_commit=recorded_target)

            def git(*args):
                if args == ("fetch", "--no-tags", "origin", "refs/heads/beta"):
                    return ""
                if args == ("merge-base", recorded_target, promoted_beta):
                    return recorded_target
                self.fail(f"unexpected Git verification command: {args!r}")

            output = StringIO()
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), \
                 patch.object(cli, "METADATA", metadata), \
                 patch("scripts.deploy_common.exclusive_lock", return_value=nullcontext()), \
                 patch("scripts.deploy_common.bundle_mode", return_value=False), \
                 patch("scripts.deploy_common.current_channel", return_value="beta"), \
                 patch("scripts.deploy_common.current_sha", return_value=installed), \
                 patch("scripts.deploy_common.remote_sha",
                       side_effect=[promoted_beta, promoted_beta, later_beta]), \
                 patch("scripts.deploy_common.git", side_effect=git), \
                 patch("scripts.deploy_common.pristine"), \
                 patch("scripts.lifecycle_legacy.read_update_journal", return_value=None), \
                 patch.object(cli, "_verify_recorded_deployment"), redirect_stderr(output):
                self.assertEqual(cli.main(["update", "--resume"]), 4)
            self.assertIn("condition=beta_target_changed_during_recovery", output.getvalue())
            self.assertNotIn(recorded_target, output.getvalue())
            self.assertTrue(journal.is_file())
            self.assertEqual(m.read(metadata), record)

    def test_beta_repair_refuses_replaced_local_image_before_compose_up(self):
        import hashlib
        import json
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        effective = json.dumps({
            "name": "osw-existing",
            "services": {"opensigweave": {
                "image": "opensigweave-beta:local", "pull_policy": "never"
            }}
        })
        record["effective_compose_sha256"] = hashlib.sha256(effective.encode()).hexdigest()
        with patch.dict("os.environ", {}, clear=True), patch("scripts.deploy_common.exclusive_lock") as lock, patch(
                "scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.current_sha", return_value=record["git_commit"]), patch(
                "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch(
                "scripts.deploy_common.parse_env", return_value={}), patch(
                "scripts.deploy_common.validate_config"), patch(
                "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                "scripts.deploy_common.compose", return_value=effective) as compose, patch(
                "scripts.deploy_common.docker", return_value="sha256:" + "d" * 64):
            lock.return_value.__enter__ = lambda *a: None
            lock.return_value.__exit__ = lambda *a: None
            with self.assertRaises(cli.LifecycleBlocked):
                cli._repair_verified_beta(record)
            self.assertEqual(compose.call_count, 1)
            self.assertEqual(compose.call_args.args, ("config", "--format", "json"))

    def test_beta_repair_recreates_only_exact_local_image_after_preflight(self):
        import hashlib
        import json
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        effective = json.dumps({
            "name": "osw-existing",
            "services": {"opensigweave": {
                "image": "opensigweave-beta:local", "pull_policy": "never"
            }}
        })
        record["effective_compose_sha256"] = hashlib.sha256(effective.encode()).hexdigest()
        def docker(*args):
            if "Config.Env" in str(args):
                return ("OSW_RELEASE_SHA=" + record["git_commit"] + "\n"
                        "OSW_RELEASE_TAG=2026.12-beta")
            if "Config.Labels" in str(args):
                return record["git_commit"]
            return record["image_id"]
        with patch.dict("os.environ", {}, clear=True), patch("scripts.deploy_common.exclusive_lock") as lock, patch(
                "scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.current_sha", return_value=record["git_commit"]), patch(
                "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch(
                "scripts.deploy_common.parse_env", return_value={}), patch(
                "scripts.deploy_common.validate_config"), patch(
                "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                "scripts.deploy_common.compose") as compose, patch(
                "scripts.deploy_common.docker", side_effect=docker), patch(
                "scripts.deploy_common.healthcheck"), patch(
                "scripts.lifecycle_legacy.inspect_legacy", return_value=record), patch(
                "scripts.lifecycle_journal.begin") as begin, patch(
                "scripts.lifecycle_journal.advance") as advance, patch(
                "scripts.lifecycle_journal.finalize") as finalize:
            lock.return_value.__enter__ = lambda *a: None
            lock.return_value.__exit__ = lambda *a: None
            compose.side_effect = lambda *args, **kwargs: effective if args[0] == "config" else ""
            self.assertEqual(cli._repair_verified_beta(record), 0)
            self.assertEqual(compose.call_count, 4)
            self.assertEqual(compose.call_args_list[1].args[0], "ps")
            build = compose.call_args_list[2]
            self.assertEqual(build.args[0], "build")
            self.assertIn("--no-cache", build.args)
            self.assertEqual(build.args[-1], "opensigweave")
            service = compose.call_args_list[3]
            self.assertEqual(service.args[0], "up")
            self.assertIn("--no-build", service.args)
            self.assertIn("--no-deps", service.args)
            self.assertEqual(service.args[service.args.index("--pull") + 1], "never")
            self.assertEqual(advance.call_count, 5)
            begin.assert_called_once()
            finalize.assert_called_once()
            self.assertEqual(finalize.call_args.args[2]["last_successful_operation"], "repair")

    def test_beta_repair_commits_new_image_id_after_verified_uncached_rebuild(self):
        import hashlib
        import json
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        effective = json.dumps({
            "name": "osw-existing",
            "services": {"opensigweave": {
                "image": "opensigweave-beta:local", "pull_policy": "never"
            }}
        })
        record["effective_compose_sha256"] = hashlib.sha256(effective.encode()).hexdigest()
        new_id = "sha256:" + "d" * 64
        rebuilt = {"done": False}
        def docker(*args):
            if "Config.Env" in str(args):
                return ("OSW_RELEASE_SHA=" + record["git_commit"] + "\n"
                        "OSW_RELEASE_TAG=2026.12-beta")
            if "Config.Labels" in str(args):
                return record["git_commit"]
            return new_id if rebuilt["done"] else record["image_id"]
        def compose(*args, **kwargs):
            if args[0] == "config":
                return effective
            if args[0] == "build":
                self.assertEqual(os.environ["OSW_BUILD_REVISION"], record["git_commit"])
                self.assertEqual(os.environ["OSW_BUILD_TAG"], record["version"])
                rebuilt["done"] = True
            if args[0] == "up":
                self.assertNotIn("OSW_BUILD_REVISION", os.environ)
                self.assertNotIn("OSW_BUILD_TAG", os.environ)
            return ""
        inspected = {**record, "image_id": new_id}
        with patch.dict("os.environ", {}, clear=True), patch(
                "scripts.deploy_common.exclusive_lock") as lock, patch(
                "scripts.deploy_common.bundle_mode", return_value=False), patch(
                "scripts.deploy_common.current_channel", return_value="beta"), patch(
                "scripts.deploy_common.pristine"), patch(
                "scripts.deploy_common.current_sha", return_value=record["git_commit"]), patch(
                "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch(
                "scripts.deploy_common.parse_env", return_value={}), patch(
                "scripts.deploy_common.validate_config"), patch(
                "scripts.lifecycle_compose.assert_beta_pinned"), patch(
                "scripts.deploy_common.compose", side_effect=compose), patch(
                "scripts.deploy_common.docker", side_effect=docker), patch(
                "scripts.deploy_common.healthcheck"), patch(
                "scripts.lifecycle_legacy.inspect_legacy", return_value=inspected), patch(
                "scripts.lifecycle_journal.begin"), patch(
                "scripts.lifecycle_journal.advance"), patch(
                "scripts.lifecycle_journal.finalize") as finalize:
            lock.return_value.__enter__ = lambda *a: None
            lock.return_value.__exit__ = lambda *a: None
            with self.assertRaises(cli.LifecycleBlocked):
                cli._repair_verified_beta({**record, "version": "2026.11-beta"})
            self.assertFalse(rebuilt["done"])
            finalize.assert_not_called()
            self.assertEqual(cli._repair_verified_beta(record), 0)
            self.assertTrue(rebuilt["done"])
            self.assertEqual(finalize.call_args.args[2]["version"], record["version"])
            self.assertEqual(finalize.call_args.args[2]["image_id"], new_id)
            self.assertEqual(finalize.call_args.args[2]["git_commit"], record["git_commit"])

    @patch.object(cli, "METADATA", Path("/nonexistent-osw-lifecycle-test.json"))
    @patch.object(cli, "JOURNAL", Path("/nonexistent-osw-lifecycle-journal-test.json"))
    def test_repair_resume_without_journal_is_rejected(self):
        self.assertEqual(cli.main(["repair", "--resume"]), 4)

    def test_resume_repair_requires_healthy_same_image_and_never_restarts(self):
        import json
        from scripts.lifecycle_journal import begin, read_transaction
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / ".opensigweave"
            journal = folder / "lifecycle-transaction.json"
            metadata = folder / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="repair", target_channel="beta",
                  target_commit=record["git_commit"])
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), patch(
                    "scripts.deploy_common.exclusive_lock") as lock, patch(
                    "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch(
                    "scripts.deploy_common.bundle_mode", return_value=False), patch(
                    "scripts.deploy_common.current_channel", return_value="beta"), patch(
                    "scripts.deploy_common.pristine"), patch(
                    "scripts.deploy_common.current_sha", return_value=record["git_commit"]), patch(
                    "scripts.lifecycle_legacy.inspect_legacy", return_value=record), patch(
                    "scripts.deploy_common.compose") as compose:
                lock.return_value.__enter__ = lambda *a: None
                lock.return_value.__exit__ = lambda *a: None
                self.assertEqual(cli.main(["repair", "--resume"]), 0)
                compose.assert_not_called()
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata)["last_successful_operation"], "repair")

    def test_resume_repair_refuses_mismatched_runtime_without_clearing_journal(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / ".opensigweave"
            journal = folder / "lifecycle-transaction.json"
            metadata = folder / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="repair", target_channel="beta",
                  target_commit=record["git_commit"])
            with patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), patch(
                    "scripts.deploy_common.exclusive_lock") as lock, patch(
                    "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch(
                    "scripts.deploy_common.bundle_mode", return_value=False), patch(
                    "scripts.deploy_common.current_channel", return_value="beta"), patch(
                    "scripts.deploy_common.pristine"), patch(
                    "scripts.deploy_common.current_sha", return_value=record["git_commit"]), patch(
                    "scripts.lifecycle_legacy.inspect_legacy",
                    return_value={**record, "image_id": "sha256:" + "d" * 64}):
                lock.return_value.__enter__ = lambda *a: None
                lock.return_value.__exit__ = lambda *a: None
                self.assertEqual(cli.main(["repair", "--resume"]), 4)
            self.assertTrue(journal.exists())
            self.assertEqual(m.read(metadata)["last_successful_operation"], "install")

    def test_beta_update_resume_finalizes_only_healthy_previously_committed_target(self):
        from scripts.lifecycle_journal import advance, begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        target = {**record, "git_commit": "d" * 40, "last_successful_operation": "update"}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / ".opensigweave"
            journal = folder / "lifecycle-transaction.json"
            metadata = folder / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            for previous, following in (("preflight", "backup-verified"),
                                        ("backup-verified", "artifact-verified"),
                                        ("artifact-verified", "migration"),
                                        ("migration", "restart-verify")):
                advance(journal, expected_stage=previous, next_stage=following)
            with patch.dict("os.environ", {}, clear=True), patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), patch(
                    "scripts.deploy_common.exclusive_lock") as lock, patch(
                    "scripts.lifecycle_legacy.read_update_journal", return_value=None), patch(
                    "scripts.deploy_common.bundle_mode", return_value=False), patch(
                    "scripts.deploy_common.current_channel", return_value="beta"), patch(
                    "scripts.deploy_common.pristine"), patch(
                    "scripts.deploy_common.current_sha", return_value="d" * 40), patch(
                    "scripts.lifecycle_legacy.inspect_legacy", return_value=target), patch.object(
                    cli, "_execute") as execute:
                lock.return_value.__enter__ = lambda *a: None
                lock.return_value.__exit__ = lambda *a: None
                self.assertEqual(cli.main(["update", "--resume"]), 0)
                execute.assert_not_called()
            self.assertFalse(journal.exists())
            self.assertEqual(m.read(metadata), target)

    def test_beta_update_resume_does_not_override_legacy_incomplete_migration(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / ".opensigweave"
            journal = folder / "lifecycle-transaction.json"
            metadata = folder / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            with patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), patch(
                    "scripts.deploy_common.exclusive_lock") as lock, patch(
                    "scripts.lifecycle_legacy.read_update_journal",
                    return_value={"stage": "migration-snapshot"}), patch.object(
                    cli, "_execute") as execute:
                lock.return_value.__enter__ = lambda *a: None
                lock.return_value.__exit__ = lambda *a: None
                self.assertEqual(cli.main(["update", "--resume"]), 4)
                execute.assert_not_called()
            self.assertTrue(journal.exists())
            self.assertEqual(m.read(metadata), record)

    def test_beta_update_resume_rejects_channel_switch_options(self):
        from scripts.lifecycle_journal import begin
        record = {**fixture("beta"), "compose_project": "osw-existing"}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / ".opensigweave"
            journal = folder / "lifecycle-transaction.json"
            metadata = folder / "lifecycle.json"
            m.atomic_write(metadata, record)
            begin(journal, operation="update", target_channel="beta", target_commit="d" * 40)
            with patch.object(cli, "JOURNAL", journal), patch.object(cli, "METADATA", metadata), patch.object(
                    cli, "_resume_verified_beta_update") as resume:
                self.assertEqual(cli.main(["update", "--resume", "--stable"]), 4)
                resume.assert_not_called()
            self.assertTrue(journal.exists())

    def test_metadata_rejects_bad_schema_and_channel(self):
        for name, value in [("schema", 2), ("channel", "main"), ("git_commit", "invalid")]:
            item = fixture()
            item[name] = value
            with self.subTest(name=name), self.assertRaises(m.MetadataError):
                m.validate(item)


if __name__ == "__main__":
    unittest.main()
