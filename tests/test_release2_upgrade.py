"""Release 2 upgrade/resume safety: offline fixtures, never a production server."""
from __future__ import annotations

from contextlib import nullcontext
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
import deploy_common as common
import update_manager as update


OLD, NEW = "a" * 40, "b" * 40
SNAPSHOT = {
    "format": "opensigweave-migration-integrity-v1",
    "source_revision": "0017_backup_rule_management",
    "target_revision": "0023_mail_failure_policy",
    "tables": {"domains": {"count": 1, "sha256": "c" * 64, "columns": ["id"]}},
}
ENV = {
    "POSTGRES_PASSWORD": "p" * 45, "SECRET_KEY": "s" * 45,
    "ENGINE_API_KEY": "e" * 45, "APP_ALLOWED_HOSTS": "lab.example.test",
    "APP_PORT": "8085", "APP_BIND_ADDRESS": "127.0.0.1",
}


class UpgradeProjectTests(unittest.TestCase):
    def test_isolated_compose_project_and_volume_sources(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            first, second = root / "app", root / "db"
            first.mkdir()
            second.mkdir()
            mounts = [{"Type": "volume", "Name": "osw-lab_signatures", "Source": str(first)}]
            db_mounts = [{"Type": "volume", "Name": "osw-lab_database", "Source": str(second)}]
            def docker(*args):
                if args[0] == "info":
                    return str(root)
                return json.dumps({"com.docker.compose.project": "osw-lab"})
            with patch.object(common, "compose", return_value='{"name":"osw-lab"}'), \
                 patch.object(common, "docker", side_effect=docker), \
                 patch.object(common.shutil, "disk_usage",
                              return_value=SimpleNamespace(free=8 * 1024**3)):
                common.verify_upgrade_storage_and_project(
                    env={"COMPOSE_PROJECT_NAME": "osw-lab"}, app_id="app", db_id="db",
                    mounts=mounts, db_mounts=db_mounts)
                with self.assertRaisesRegex(common.DeploymentError, "foreign Docker named volume"):
                    common.verify_upgrade_storage_and_project(
                        env={"COMPOSE_PROJECT_NAME": "osw-lab"}, app_id="app", db_id="db",
                        mounts=[{**mounts[0], "Name": "production_signatures"}],
                        db_mounts=db_mounts)
                with self.assertRaisesRegex(common.DeploymentError, "differs from protected"):
                    common.verify_upgrade_storage_and_project(
                        env={"COMPOSE_PROJECT_NAME": "production"}, app_id="app", db_id="db",
                        mounts=mounts, db_mounts=db_mounts)

    def test_insufficient_docker_volume_space_aborts_before_modifications(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            def docker(*args):
                if args[0] == "info":
                    return str(root)
                return json.dumps({"com.docker.compose.project": "osw-lab"})
            with patch.object(common, "compose", return_value='{"name":"osw-lab"}'), \
                 patch.object(common, "docker", side_effect=docker), \
                 patch.object(common.shutil, "disk_usage",
                              return_value=SimpleNamespace(free=1024**3)):
                with self.assertRaisesRegex(common.DeploymentError, "Insufficient free disk"):
                    common.verify_upgrade_storage_and_project(
                        env={"COMPOSE_PROJECT_NAME": "osw-lab"}, app_id="a", db_id="p",
                        mounts=[], db_mounts=[])


class UpgradeJournalTests(unittest.TestCase):
    def test_sigterm_leaves_private_journal_for_manual_assessment(self):
        with tempfile.TemporaryDirectory() as work:
            journal = Path(work) / "transaction.json"
            code = (
                "import sys, signal; from pathlib import Path;"
                f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); import update_manager as u;"
                f"u.UPDATE_JOURNAL=Path({str(journal)!r});"
                f"u.write_update_journal(channel='dev',installed={OLD!r},"
                f"target={NEW!r},backup={{'status':'not_configured'}});"
                "print('READY',flush=True);signal.pause()"
            )
            process = subprocess.Popen(
                [sys.executable, "-c", code], stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(process.stdout.readline().strip(), "READY")
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=10)
                self.assertEqual(process.returncode, -signal.SIGTERM)
                self.assertEqual(json.loads(journal.read_text())["stage"], "source-switch")
                self.assertEqual(stat.S_IMODE(journal.stat().st_mode), 0o600)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)

    def test_untrusted_or_partial_journals_never_allow_retry(self):
        with tempfile.TemporaryDirectory() as work:
            journal = Path(work) / "transaction.json"
            with patch.object(update, "UPDATE_JOURNAL", journal):
                update.write_update_journal(
                    channel="dev", installed=OLD, target=NEW,
                    backup={"status": "not_configured"}, stage="migration-snapshot",
                    migration_integrity=SNAPSHOT)
                with self.assertRaisesRegex(common.DeploymentError, "Migration completion is not proven"):
                    with patch.object(update, "exclusive_lock", return_value=nullcontext()):
                        update.resume_verified_update()
                journal.chmod(0o644)
                with self.assertRaisesRegex(common.DeploymentError, "mode"):
                    update.read_update_journal()
                journal.unlink()
                journal.symlink_to(Path(work) / "foreign")
                with self.assertRaises(common.DeploymentError):
                    update.read_update_journal()

    def test_crash_after_migration_resumes_only_target_image_and_health(self):
        with tempfile.TemporaryDirectory() as work:
            journal = Path(work) / "journal.json"
            env_path = Path(work) / ".env"
            env_path.write_text('APP_ALLOWED_HOSTS="lab.example.test"\n')
            env_path.chmod(0o600)
            def compose(*args, **kwargs):
                if "alembic" in args:
                    return SNAPSHOT["target_revision"]
                return ""
            with patch.object(update, "UPDATE_JOURNAL", journal), \
                 patch.object(update, "ENV", env_path), \
                 patch.object(update, "exclusive_lock", return_value=nullcontext()), \
                 patch.object(update, "bundle_mode", return_value=False), \
                 patch.object(update, "pristine"), \
                 patch.object(update, "current_sha", return_value=NEW), \
                 patch.object(update, "current_channel", return_value="beta"), \
                 patch.object(update, "parse_env", return_value=ENV), \
                 patch.object(update, "validate_config"), \
                 patch.object(update, "docker", return_value=NEW), \
                 patch.object(update, "compose", side_effect=compose) as calls, \
                 patch.object(update, "service_state"), \
                 patch.object(update, "verify_migration_integrity") as evidence, \
                 patch.object(update, "assert_pinned_running_image") as runtime, \
                 patch.object(update, "healthcheck") as health:
                update.write_update_journal(
                    channel="beta", installed=OLD, target=NEW,
                    backup={"status": "verified", "file_key": "safe.age",
                            "location_name": "isolated"},
                    stage="migration-complete", migration_integrity=SNAPSHOT,
                    config_sha256=update._env_sha256())
                with patch.object(update, "compose", side_effect=common.DeploymentError("power interruption", 3)):
                    with self.assertRaises(common.DeploymentError):
                        update.resume_verified_update()
                self.assertEqual(json.loads(journal.read_text())["stage"], "migration-complete")
                with patch.object(update, "compose", side_effect=[
                    "", SNAPSHOT["target_revision"], SNAPSHOT["target_revision"],
                    "",  # restart-verify, up
                ]) as resumed_compose:
                    update.resume_verified_update()
                self.assertFalse(journal.exists())
                evidence.assert_called_once_with(SNAPSHOT)
                health.assert_called_once_with(ENV)
                runtime.assert_called_once_with("beta", NEW, ENV)
                self.assertFalse(any("upgrade" in c.args for c in resumed_compose.call_args_list))
                self.assertEqual(len(resumed_compose.call_args_list), 4)

    def test_resume_rejects_source_or_config_mismatch_without_touching_services(self):
        with tempfile.TemporaryDirectory() as work:
            journal = Path(work) / "journal.json"
            env_path = Path(work) / ".env"
            env_path.write_text('PROTECTED="value"\n')
            env_path.chmod(0o600)
            with patch.object(update, "UPDATE_JOURNAL", journal), \
                 patch.object(update, "ENV", env_path), \
                 patch.object(update, "exclusive_lock", return_value=nullcontext()), \
                 patch.object(update, "pristine"), \
                 patch.object(update, "current_sha", return_value=OLD), \
                 patch.object(update, "compose") as compose:
                update.write_update_journal(
                    channel="dev", installed=OLD, target=NEW,
                    backup={"status": "not_configured"},
                    stage="migration-complete", migration_integrity=SNAPSHOT,
                    config_sha256=update._env_sha256())
                with self.assertRaisesRegex(common.DeploymentError, "differs from journal target"):
                    update.resume_verified_update()
                compose.assert_not_called()


class UpdateCommandTests(unittest.TestCase):
    def test_prefetch_main_uses_pinned_tag_not_moving_branch_head(self):
        commands = []
        def git(*args):
            commands.append(args)
            if args[:2] == ("rev-parse", "refs/tags/2026.11^{commit}"):
                return NEW
            if args[:2] == ("rev-parse", "refs/remotes/origin/main"):
                return "c" * 40
            if args[:1] == ("merge-base",):
                return NEW
            return ""
        with patch.object(update, "bundle_mode", return_value=False), \
             patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "current_channel", return_value="main"), \
             patch.object(update, "current_sha", return_value=OLD), \
             patch.object(update, "latest_release", return_value="2026.11"), \
             patch.object(update, "release_tag_sha", return_value=NEW), \
             patch.object(update, "ensure_no_incomplete_update"), \
             patch.object(update, "pristine"), \
             patch.object(update, "preflight"), \
             patch.object(update, "git", side_effect=git), \
             patch.object(update, "validate_target", return_value=[]), \
             patch.object(update, "show_plan"):
            self.assertEqual(update.main(["--prefetch"]), 0)
        self.assertIn(("fetch", "--no-tags", "origin",
                       "refs/tags/2026.11:refs/tags/2026.11"), commands)
        self.assertIn(("rev-parse", "refs/remotes/origin/main"), commands)
        self.assertIn(("merge-base", NEW, "c" * 40), commands)

    def test_dry_run_does_not_claim_compatibility_for_missing_target(self):
        with patch.object(update, "bundle_mode", return_value=False), \
             patch.object(update, "current_channel", return_value="dev"), \
             patch.object(update, "current_sha", return_value=OLD), \
             patch.object(update, "remote_sha", return_value=NEW), \
             patch.object(update, "ensure_no_incomplete_update"), \
             patch.object(update, "pristine"), \
             patch.object(update, "preflight"), \
             patch.object(update, "validate_target", side_effect=common.DeploymentError(
                 "Git object not available", 4)):
            self.assertEqual(update.main(["--dry-run"]), 4)


if __name__ == "__main__":
    unittest.main()
