"""Offline, non-SMTP tests for managed Mailcow installation safety."""
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from scripts import mailcow_setup as setup


class MailcowSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "mailcow"
        self.conf = self.root / "data/conf/rspamd"
        (self.conf / "plugins.d").mkdir(parents=True)
        (self.conf / "lua").mkdir()
        (self.conf / "local.d").mkdir()
        self.config_path = self.conf / "rspamd.conf.local"
        self.config_path.write_text('foo { enabled = true; }\n', encoding="utf-8")
        self.source = base / "source"
        for name in (*setup.FILES, "scripts/sync_domain_policy.py",
                     "scripts/mailcow_setup.py"):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("-- pinned asset: " + name)
        self.patches = [
            patch.object(setup, "RUNTIME", base / "runtime"),
            patch.object(setup, "SECRET", base / "etc/engine.key"),
            patch.object(setup, "STATE", base / "etc/install-state.json"),
            patch.object(setup, "LEGACY_BACKUP", base / "etc/legacy-backup.json"),
            patch.object(setup, "TIMER", base / "etc/opensigweave-mailcow-policy.timer"),
            patch.object(setup, "_key", return_value="k" * 40),
            patch.object(setup, "sync_policy"),
            patch.object(setup, "run"),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def test_prepare_preserves_unrelated_configuration_and_is_repeatable(self):
        setup.prepare(self.root, self.source, "a" * 40,
                      "https://sig.example.test/api/v1/engine/signatures/")
        saved = self.config_path.read_text()
        self.assertIn("foo { enabled = true; }", saved)
        self.assertIn(setup.BEGIN, saved)
        self.assertIn('failure_policy = "enabled"', saved)
        self.assertIn("domain_policy_file", saved)
        self.assertIn('inline_images = "external"', saved)
        self.assertIn("/etc/rspamd/local.d/opensigweave-policy/policy.json", saved)
        self.assertEqual(setup.POLICY_REL, "local.d/opensigweave-policy/policy.json")
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o600)
        state = setup.load_state()
        self.assertEqual(len(state["files"]), 4)
        self.assertEqual(len(state["sync_hash"]), 64)
        setup.prepare(self.root, self.source, "a" * 40,
                      "https://sig.example.test/api/v1/engine/signatures/")
        self.assertEqual(saved, self.config_path.read_text())
        for rel in setup.FILES.values():
            self.assertTrue((self.conf / rel).exists())

    def test_refuse_unmanaged_or_edited_settings(self):
        self.config_path.write_text('opensigweave { engine_api_key = "private"; }\n')
        with self.assertRaisesRegex(ValueError, "Unmanaged"):
            setup.prepare(self.root, self.source, "a" * 40,
                          "https://sig.example.test/api/v1/engine/signatures/")
        self.config_path.write_text("unrelated { yes = true; }\n")
        setup.prepare(self.root, self.source, "a" * 40,
                      "https://sig.example.test/api/v1/engine/signatures/")
        self.config_path.write_text(self.config_path.read_text() + "# user change\n")
        setup.prepare(self.root, self.source, "a" * 40,
                      "https://sig.example.test/api/v1/engine/signatures/")
        self.config_path.write_text(self.config_path.read_text().replace(
            'failure_policy = "enabled"', 'failure_policy = "disabled"'))
        with self.assertRaisesRegex(ValueError, "changed"):
            setup.prepare(self.root, self.source, "a" * 40,
                          "https://sig.example.test/api/v1/engine/signatures/")

    def test_failure_policy_is_explicit_and_preserved_on_reprepare(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url, "disabled")
        self.assertIn('failure_policy = "disabled"', self.config_path.read_text())
        self.assertEqual(setup.load_state()["failure_policy"], "disabled")
        # A caller that omits the option must not silently revert Disabled.
        setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertIn('failure_policy = "disabled"', self.config_path.read_text())
        setup.prepare(self.root, self.source, "a" * 40, url, "enabled")
        self.assertIn('failure_policy = "enabled"', self.config_path.read_text())
        self.assertEqual(setup.load_state()["failure_policy"], "enabled")
        # Prior managed state had no policy field; its generated block was Enabled.
        state = setup.load_state()
        state.pop("failure_policy")
        setup.atomic(setup.STATE, (setup.json.dumps(state) + "\n").encode(), 0o600)
        self.assertEqual(setup.load_state().get("failure_policy", "enabled"), "enabled")
        setup.status(self.root)

    def test_proof_receipt_settings_are_validated_and_split_checked(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        state = setup.load_state()
        receipt_url = "http://172.22.1.1:10044/receipt"
        secret = secrets.token_urlsafe(48)
        raw = self.config_path.read_text()
        base, _ = setup.split_config(raw, state)
        updated = (base + "\n\n" if base else "") + setup.managed_block(
            url, "k" * 40, "enabled", None, receipt_url, secret) + "\n"
        self.assertIn("submission_receipt_key", updated)
        state["submission_receipt_url"] = receipt_url
        setup.atomic(self.config_path, updated.encode("utf-8"), 0o600)
        with patch.object(setup, "_receipt_key", return_value=secret):
            rest, old = setup.split_config(updated, state)
        self.assertIsNotNone(old)
        self.assertIn("foo", rest)
        with patch.object(setup, "_receipt_key", return_value="wrong" * 10):
            with self.assertRaisesRegex(ValueError, "changed"):
                setup.split_config(updated, state)
        for bad in ("http://127.0.0.1:10044/receipt",
                    "http://8.8.8.8:10044/receipt",
                    "http://172.22.1.1:10045/receipt",
                    "https://172.22.1.1:10044/receipt"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    setup.managed_block(url, "k" * 40, submission_receipt_url=bad,
                                        submission_receipt_key=secret)

    def test_invalid_policy_rejected_without_overwriting_configuration(self):
        with self.assertRaisesRegex(ValueError, "Failure Policy"):
            setup.prepare(self.root, self.source, "a" * 40,
                          "https://sig.example.test/api/v1/engine/signatures/", "strict")
        self.assertNotIn(setup.BEGIN, self.config_path.read_text())

    def test_no_overwrite_of_unmanaged_module(self):
        (self.conf / "lua/opensigweave_cid.lua").write_text("-- administrator customization")
        with self.assertRaisesRegex(ValueError, "Unmanaged"):
            setup.prepare(self.root, self.source, "a" * 40,
                          "https://sig.example.test/api/v1/engine/signatures/")

    def test_reject_unsafe_endpoint_and_revisions(self):
        for url in ("http://sig.example.test/api/v1/engine/signatures/",
                    "https://sig.example.test/other",
                    'https://host.example/" evil = true;'):
            with self.assertRaises(ValueError):
                setup.engine_url(url)
        with self.assertRaisesRegex(ValueError, "pinned"):
            setup.prepare(self.root, self.source, "main",
                          "https://sig.example.test/api/v1/engine/signatures/")

    def test_configtest_failure_restores_old_files_and_state(self):
        original = self.config_path.read_bytes()
        with patch.object(setup, "run", side_effect=RuntimeError("configtest failed")):
            with self.assertRaisesRegex(RuntimeError, "configtest"):
                setup.prepare(self.root, self.source, "a" * 40,
                              "https://sig.example.test/api/v1/engine/signatures/")
        self.assertEqual(self.config_path.read_bytes(), original)
        self.assertIsNone(setup.load_state())
        for rel in setup.FILES.values():
            self.assertFalse((self.conf / rel).exists())


    def _legacy_config(self, **overrides):
        opts = {
            "api_url": "https://sig.example.test/api/v1/engine/signatures/",
            "engine_api_key": "k" * 40,
            "failure_policy": "enabled",
            "inline_images": "cid",
            "max_response_size": 6291456,
            "timeout": 4.5,
        }
        opts.update(overrides)
        lines = ["unrelated { flag = true; }", "opensigweave {"]
        for k, v in opts.items():
            lines.append(f"  {k} = {setup.json.dumps(v)};")
        lines.extend(["}", ""])
        return "\n".join(lines)

    def test_explicit_legacy_adoption_preserves_policy_settings_and_backup(self):
        old = self._legacy_config()
        self.config_path.write_text(old)
        old_module = self.conf / "plugins.d/opensigweave.lua"
        old_module.write_text("-- legacy custom version")
        url = "https://sig.example.test/api/v1/engine/signatures/"
        with self.assertRaisesRegex(ValueError, "Unmanaged"):
            setup.prepare(self.root, self.source, "a" * 40, url)
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertIn("unrelated { flag = true; }", self.config_path.read_text())
        self.assertNotIn("old-placeholder", self.config_path.read_text())
        self.assertIn('inline_images = "cid"', self.config_path.read_text())
        self.assertIn("max_response_size = 6291456;", self.config_path.read_text())
        self.assertIn("timeout = 4.5;", self.config_path.read_text())
        state = setup.load_state()
        self.assertEqual(state["failure_policy"], "enabled")
        self.assertEqual(state["adapter_settings"]["inline_images"], "cid")
        self.assertEqual(setup.digest(setup.LEGACY_BACKUP.read_bytes()),
                         state["legacy_backup_sha256"])
        self.assertEqual(setup.SECRET.read_text(), "k" * 40 + "\n")
        setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertEqual(state, setup.load_state())
        # A later release must keep the original unmanaged restoration data.
        setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertEqual(setup.load_state()["legacy_backup_sha256"],
                         state["legacy_backup_sha256"])
        setup.rollback(self.root)
        self.assertEqual(self.config_path.read_text(), old)
        self.assertEqual(old_module.read_text(), "-- legacy custom version")
        self.assertIsNone(setup.load_state())
        self.assertFalse((self.conf / "lua/opensigweave_domain_policy.lua").exists())

    def test_legacy_adoption_requires_explicit_mode_and_preserves_live_policy(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        original = self._legacy_config(failure_policy="disabled")
        self.config_path.write_text(original)
        with self.assertRaisesRegex(ValueError, "silently change"):
            setup.prepare(self.root, self.source, "a" * 40, url, "enabled",
                          adopt_unmanaged=True)
        self.assertEqual(self.config_path.read_text(), original)
        self.assertFalse(setup.LEGACY_BACKUP.exists())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertIn('failure_policy = "disabled"', self.config_path.read_text())

    def test_legacy_rollback_refuses_to_discard_new_unrelated_settings(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        changed = self.config_path.read_text() + "\nunrelated_new { enabled = true; }\n"
        self.config_path.write_text(changed)
        with self.assertRaisesRegex(ValueError, "Unrelated Rspamd configuration changed"):
            setup.rollback(self.root)
        self.assertEqual(self.config_path.read_text(), changed)
        self.assertTrue(setup.STATE.exists())
        self.assertTrue(setup.LEGACY_BACKUP.exists())

    def test_legacy_rollback_configtest_failure_keeps_managed_adapter(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        managed = self.config_path.read_text()
        with patch.object(setup, "run", side_effect=RuntimeError("configtest failed")):
            with self.assertRaisesRegex(RuntimeError, "configtest"):
                setup.rollback(self.root)
        self.assertEqual(self.config_path.read_text(), managed)
        self.assertTrue(setup.STATE.exists())
        self.assertTrue((self.conf / "lua/opensigweave_domain_policy.lua").exists())

    def test_world_readable_root_state_or_legacy_secret_backup_refused(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        setup.STATE.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "unsafe owner/mode"):
            setup.load_state()
        setup.STATE.chmod(0o600)
        setup.LEGACY_BACKUP.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "unsafe owner/mode"):
            setup.status(self.root)
        with self.assertRaisesRegex(ValueError, "unsafe owner/mode"):
            setup.rollback(self.root)
        self.assertIn(setup.BEGIN, self.config_path.read_text())

    def test_missing_legacy_backup_blocks_updates_and_status(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        setup.LEGACY_BACKUP.unlink()
        with self.assertRaisesRegex(ValueError, "Legacy recovery backup"):
            setup.status(self.root)
        with self.assertRaisesRegex(ValueError, "Legacy recovery backup"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertIn(setup.BEGIN, self.config_path.read_text())
        self.assertEqual(setup.load_state()["revision"], "a" * 40)

    def test_cid_without_explicit_response_limit_preserves_runtime_default(self):
        old = self._legacy_config().replace("  max_response_size = 6291456;\n", "")
        self.config_path.write_text(old)
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertIn("max_response_size = 6291456;", self.config_path.read_text())
        self.assertEqual(setup.load_state()["adapter_settings"]["max_response_size"], 6291456)

    def test_legacy_adoption_rejects_unexpected_values_and_urls(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        for content in (
            self._legacy_config().replace('failure_policy = "enabled";',
                                          'failure_policy = "strict";'),
            self._legacy_config().replace('timeout = 4.5;',
                                          'custom_remote_hook = "unsafe";'),
            self._legacy_config().replace('signature', 'signature_wrong'),
            self._legacy_config() + "opensigweave {\n}\n",
            self._legacy_config().replace("engine_api_key", "some_other_key"),
            self._legacy_config().replace('timeout = 4.5;', 'timeout = -5;'),
        ):
            self.config_path.write_text(content)
            with self.assertRaises(ValueError):
                setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
            self.assertFalse(setup.LEGACY_BACKUP.exists())
            self.assertFalse(setup.SECRET.exists())

    def test_legacy_adoption_configtest_failure_restores_all_legacy_files(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        original = self._legacy_config()
        self.config_path.write_text(original)
        legacy_module = self.conf / "plugins.d/opensigweave.lua"
        legacy_module.write_text("-- legacy")
        with patch.object(setup, "run", side_effect=RuntimeError("configtest failed")):
            with self.assertRaisesRegex(RuntimeError, "configtest"):
                setup.prepare(self.root, self.source, "a" * 40, url,
                              adopt_unmanaged=True)
        self.assertEqual(self.config_path.read_text(), original)
        self.assertEqual(legacy_module.read_text(), "-- legacy")
        self.assertFalse(setup.LEGACY_BACKUP.exists())
        self.assertFalse(setup.SECRET.exists())
        self.assertFalse(setup.STATE.exists())
        self.assertFalse((self.conf / "lua/opensigweave_domain_policy.lua").exists())

    def test_legacy_adoption_policy_sync_failure_has_no_live_config_change(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        original = self._legacy_config()
        self.config_path.write_text(original)
        with patch.object(setup, "sync_policy", side_effect=RuntimeError("sync failed")):
            with self.assertRaisesRegex(RuntimeError, "sync failed"):
                setup.prepare(self.root, self.source, "a" * 40, url,
                              adopt_unmanaged=True)
        self.assertEqual(self.config_path.read_text(), original)
        self.assertFalse(setup.LEGACY_BACKUP.exists())
        self.assertFalse(setup.SECRET.exists())



if __name__ == "__main__":
    unittest.main()
