"""Offline, non-SMTP tests for managed Mailcow installation safety."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import mailcow_setup as setup


class MailcowSetupTests(unittest.TestCase):


    def test_protected_key_config_never_inlines_secret(self):
        secret = "a-provisioned-key-that-must-not-leak-123456"
        block = setup.managed_block("https://engine.example.test/", secret,
                                    external=True, key_from_mount=True)
        self.assertIn('engine_api_key_file = "/etc/opensigweave-key/engine.key"', block)
        self.assertNotIn(secret, block)
        self.assertNotIn("  engine_api_key =", block)
        with self.assertRaisesRegex(ValueError, "requires the external policy mount"):
            setup.managed_block("https://engine.example.test/", secret,
                                key_from_mount=True)

    def test_rspamd_key_file_reader_is_pinned_to_a_single_mount_path(self):
        lua = (Path(__file__).resolve().parents[1] / "adapters/mailcow/rspamd/opensigweave.lua").read_text()
        self.assertIn('module_options.engine_api_key_file ~= "/etc/opensigweave-key/engine.key"', lua)
        self.assertIn("or type(io.open)", lua)
        self.assertIn("protected Engine key unavailable or invalid", lua)

    def test_protected_key_state_matches_verified_secret(self):
        key = "a-provisioned-key-that-must-not-leak-123456"
        digest = setup.mount.key_digest((key + "\n").encode())
        state = {"protected_key_sha256": digest}
        with patch.object(setup.mount, "verify_staged_engine_key",
                          return_value=Path("/sealed/engine.key")) as verify:
            setup._verify_protected_key(state, key)
            verify.assert_called_once_with(digest)
            with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_MISMATCH"):
                setup._verify_protected_key(state, "different-provisioned-key-1234567890")
        with patch.object(setup.mount, "verify_staged_engine_key",
                          side_effect=ValueError("OSW-BST-002 path=/sealed/engine.key reason=PROTECTED_KEY_INTEGRITY_FAILED")):
            with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_INTEGRITY_FAILED"):
                setup._verify_protected_key(state, key)

    def test_protected_key_managed_block_never_embeds_secret(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        block = setup.managed_block(url, "", "enabled", None, external=True, key_from_mount=True)
        self.assertIn('engine_api_key_file = "/etc/opensigweave-key/engine.key"', block)
        self.assertNotIn("  engine_api_key =", block)
        self.assertEqual(
            setup.digest(block.encode("utf-8")),
            setup.digest(
                setup.managed_block(url, "unused-secret-must-not-appear", "enabled", None,
                                    external=True, key_from_mount=True).encode("utf-8")
            ),
        )

    def test_protected_key_config_reconstruction_omits_inline_secret(self):
        key = "a-provisioned-key-that-must-not-leak-123456"
        state = {"engine_url": "https://engine.example.test/api/v1/engine/signatures/",
                 "failure_policy": "enabled",
                 "protected_key_sha256": setup.digest((key + "\n").encode()),
                 "override_hash": "b" * 64}
        block = setup.managed_block(state["engine_url"], key, external=True,
                                    key_from_mount=True)
        with patch.object(setup, "_key", return_value=key):
            rest, old = setup.split_config("before\n" + block + "\nafter", state)
        self.assertEqual(old, block)
        self.assertNotIn(key, old)
        self.assertIn("before", rest)
        with patch.object(setup, "_key", return_value=key):
            with self.assertRaisesRegex(ValueError, "changed"):
                setup.split_config("before\n" + block.replace("engine_api_key_file", "engine_api_key") + "\nafter", state)

    def test_mailcow_root_blocks_untrusted_acl_before_docker(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "docker-compose.yml").write_text("services: {}")
            (root / "data/conf/rspamd").mkdir(parents=True)
            with patch.object(setup.mount, "_trusted_directory",
                              side_effect=ValueError("OSW-BST-002 path=/opt/mailcow-dockerized reason=ACCESS_ACL_UID_1000_WRITABLE")), patch.object(
                    setup.subprocess, "run") as docker:
                with self.assertRaisesRegex(ValueError, "OSW-BST-002"):
                    setup.mailcow_root(str(root))
                docker.assert_not_called()

    def test_mailcow_root_checks_project_file_before_docker(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "docker-compose.yml").write_text("services: {}")
            (root / "data/conf/rspamd").mkdir(parents=True)
            with patch.object(setup.mount, "_trusted_directory"), patch.object(
                    setup.mount, "_protected_regular", side_effect=ValueError("unsafe compose")), patch.object(
                    setup.subprocess, "run") as docker:
                with self.assertRaisesRegex(ValueError, "unsafe compose"):
                    setup.mailcow_root(str(root))
                docker.assert_not_called()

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
        (self.root / "docker-compose.yml").write_text("services: {}\n")
        (base / "bin").mkdir()
        self.source = base / "source"
        logical_files = (*setup.FILES, "scripts/sync_domain_policy.py",
                         "scripts/mailcow_setup.py", setup.MOUNT_HELPER, setup.LOCK_HELPER,
                         setup.MANAGER_HELPER, setup.LIFECYCLE_HELPER, setup.PACKAGE_HELPER,
                         setup.DISTRIBUTION_HELPER, setup.TRUST_HELPER,
                         setup.COMPOSE_SNAPSHOT_HELPER, setup.ACL_TRUST_HELPER,
                         setup.RSPAMD_RUNTIME_HELPER)
        for name in logical_files:
            source_name = setup.SOURCE_PATHS.get(name, name)
            target = self.source / source_name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("-- pinned asset: " + name)
        manifest = {
            "revision": "a" * 40,
            "files": {setup.SOURCE_PATHS.get(name, name):
                      setup.digest((self.source / setup.SOURCE_PATHS.get(name, name)).read_bytes())
                      for name in logical_files},
        }
        (self.source / ".opensigweave-mailcow-source.json").write_text(
            setup.json.dumps(manifest), encoding="utf-8")
        self.patches = [
            patch.object(setup, "RUNTIME", base / "runtime"),
            patch.object(setup, "LAUNCHER", base / "bin/osw-adapter"),
            patch.object(setup, "UPDATE_BACKUP", base / "etc/previous-managed.json"),
            patch.object(setup, "JOURNAL", base / "etc/transaction-pending.json"),
            patch.object(setup, "SERVICE", base / "etc/opensigweave-mailcow-policy.service"),
            patch.object(setup, "SECRET", base / "etc/engine.key"),
            patch.object(setup, "STATE", base / "etc/install-state.json"),
            patch.object(setup, "LEGACY_BACKUP", base / "etc/legacy-backup.json"),
            patch.object(setup, "TIMER", base / "etc/opensigweave-mailcow-policy.timer"),
            patch.object(setup, "_key", return_value="k" * 40),
            patch.object(setup, "sync_policy", side_effect=self._sync_fixture),
            patch.object(setup, "run"),
            patch.object(setup.mount, "POLICY_DIRECTORY", base / "external-policy"),
            patch.object(setup.mount, "KEY_MOUNT_ENABLED", False),
            patch.object(setup.mount, "_trusted_directory"),
            patch.object(setup.mount, "_protected_regular",
                         side_effect=lambda path, **kwargs: setup.checked_regular(path)),
            patch.object(setup.mount, "effective_config", side_effect=self._effective_config),
            patch.object(setup.mount, "ensure_policy_directory", side_effect=self._ensure_policy_directory),
            patch.object(setup.mount, "verify_running"),
            patch.object(setup, "_timer_runtime", side_effect=lambda: {
                "timer_enabled": setup.TIMER.exists(), "timer_active": setup.TIMER.exists(),
                "recreate": False}),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _sync_fixture(self, root, url, *, dry_run=False, external=None):
        if not dry_run:
            if external is None:
                external = bool((setup.load_state() or {}).get("override_hash"))
            path = (setup.mount.POLICY_DIRECTORY / "policy.json" if external
                    else self.conf / setup.POLICY_REL)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"verified-policy-fixture")

    def _effective_config(self, root):
        volumes = []
        if (root / setup.mount.OVERRIDE_NAME).exists():
            volumes = [{"type": "bind", "source": str(setup.mount.POLICY_DIRECTORY),
                        "target": setup.mount.POLICY_TARGET, "read_only": True}]
            if setup.mount.KEY_MOUNT_ENABLED:
                volumes.append({"type": "bind", "source": str(setup.mount.KEY_DIRECTORY),
                                "target": setup.mount.KEY_TARGET, "read_only": True})
        return {"name": "mailcow", "services": {"rspamd-mailcow": {"volumes": volumes}}}

    def _ensure_policy_directory(self):
        setup.mount.POLICY_DIRECTORY.mkdir(parents=True, exist_ok=True)
        return setup.mount.POLICY_DIRECTORY / "policy.json"

    def _set_revision(self, revision, *, change_files=False):
        if change_files:
            (self.source / setup.SOURCE_PATHS["rspamd/opensigweave.lua"]).write_text(
                "-- revised pinned adapter code", encoding="utf-8")
        files = (*setup.FILES, "scripts/sync_domain_policy.py",
                 "scripts/mailcow_setup.py", setup.MOUNT_HELPER, setup.LOCK_HELPER,
                 setup.MANAGER_HELPER, setup.LIFECYCLE_HELPER, setup.PACKAGE_HELPER,
                 setup.DISTRIBUTION_HELPER, setup.TRUST_HELPER,
                 setup.COMPOSE_SNAPSHOT_HELPER, setup.ACL_TRUST_HELPER,
                 setup.RSPAMD_RUNTIME_HELPER)
        source_files = {setup.SOURCE_PATHS.get(name, name) for name in files}
        (self.source / ".opensigweave-mailcow-source.json").write_text(
            setup.json.dumps({"revision": revision,
                              "files": {name: setup.digest((self.source / setup.SOURCE_PATHS.get(name, name)).read_bytes())
                                        for name in source_files}}),
            encoding="utf-8")


    def test_protected_fresh_install_stages_and_activates_separate_key_mount(self):
        key = "k" * 40
        url = "https://sig.example.test/api/v1/engine/signatures/"
        private = Path(self.temp.name) / "key-parent"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        keydir.mkdir(mode=0o755)
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir), patch.object(
                setup, "_systemd_available", return_value=True):
            setup.prepare(self.root, self.source, "a" * 40, url,
                          engine_key=key, protected_engine_key=True)
            state = setup.load_state()
            self.assertEqual(state["protected_key_sha256"], setup.mount.key_digest((key + "\n").encode()))
            self.assertEqual((keydir / "engine.key").read_text(), key + "\n")
            self.assertIn('engine_api_key_file = "/etc/opensigweave-key/engine.key"',
                          self.config_path.read_text())
            self.assertNotIn("  engine_api_key =", self.config_path.read_text())
            self.assertNotIn(key, self.config_path.read_text())
            setup.activate(self.root)
            conf = self.config_path.read_text()
            self.assertIn('engine_api_key_file = "/etc/opensigweave-key/engine.key"', conf)
            self.assertNotIn("  engine_api_key =", conf)
            self.assertNotIn(key, conf)
            self.assertTrue(setup.load_state()["override_hash"])
            self.assertTrue(setup.mount.KEY_MOUNT_ENABLED)
            self.assertFalse(setup.JOURNAL.exists())

    def test_protected_key_stage_is_rolled_back_if_prepare_fails(self):
        key = "k" * 40
        url = "https://sig.example.test/api/v1/engine/signatures/"
        private = Path(self.temp.name) / "key-parent"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        keydir.mkdir(mode=0o755)
        def fail_sync(*args, **kwargs):
            self.assertTrue(setup.JOURNAL.exists())
            self.assertEqual((keydir / "engine.key").read_text(), key + "\n")
            raise RuntimeError("controlled sync failure")
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir), patch.object(
                setup, "sync_policy", side_effect=fail_sync):
            with self.assertRaisesRegex(RuntimeError, "controlled"):
                setup.prepare(self.root, self.source, "a" * 40, url,
                              engine_key=key, protected_engine_key=True)
            self.assertFalse((keydir / "engine.key").exists())
            self.assertFalse(setup.SECRET.exists())
            self.assertFalse(setup.JOURNAL.exists())
            self.assertIsNone(setup.load_state())

    def test_existing_inline_key_migration_cutover_and_repeated_preflight_refusal(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        original_state = setup.load_state()
        original_override = setup.mount.read_override(self.root)
        private = Path(self.temp.name) / "migration-private"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir), patch.object(
                setup.mount, "_trusted_directory", side_effect=lambda path, create=False, **_kw:
                                 path.mkdir(parents=True, exist_ok=True) if create else None), patch.object(
                setup, "_systemd_available", return_value=True):
            setup.migrate_protected_engine_key(self.root)
            state = setup.load_state()
            self.assertNotEqual(state["override_hash"], original_state["override_hash"])
            self.assertEqual(state["protected_key_sha256"], setup.mount.key_digest(("k" * 40 + "\n").encode()))
            self.assertTrue(setup.mount.KEY_MOUNT_ENABLED)
            self.assertNotEqual(setup.mount.read_override(self.root), original_override)
            config = self.config_path.read_text()
            self.assertIn('engine_api_key_file = "/etc/opensigweave-key/engine.key"', config)
            self.assertNotIn("  engine_api_key =", config)
            self.assertNotIn("k" * 40, config)
            self.assertTrue((keydir / "engine.key").exists())
            self.assertFalse(setup.JOURNAL.exists())
            with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_ALREADY_CONFIGURED"):
                setup.plan_protected_key_migration(self.root)

    def test_existing_inline_key_migration_recovery_after_uncertain_recreate(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        old_state = setup.load_state()
        old_conf = self.config_path.read_bytes()
        old_override = setup.mount.read_override(self.root)
        private = Path(self.temp.name) / "migration-private"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        def fail_recreate(args, cwd=None):
            if args[:3] == ["docker", "compose", "up"]:
                raise RuntimeError("controlled recreate failure")
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir), patch.object(
                setup.mount, "_trusted_directory", side_effect=lambda path, create=False, **_kw:
                                 path.mkdir(parents=True, exist_ok=True) if create else None), patch.object(
                setup, "_systemd_available", return_value=True):
            with patch.object(setup, "run", side_effect=fail_recreate):
                with self.assertRaisesRegex(RuntimeError, "controlled recreate failure"):
                    setup.migrate_protected_engine_key(self.root)
            self.assertTrue(setup.JOURNAL.exists())
            self.assertEqual(setup.load_state()["activation_status"], "uncertain")
            setup.recover(self.root)
            self.assertFalse(setup.JOURNAL.exists())
            self.assertEqual(setup.load_state(), old_state)
            self.assertEqual(self.config_path.read_bytes(), old_conf)
            self.assertEqual(setup.mount.read_override(self.root), old_override)
            self.assertFalse((keydir / "engine.key").exists())

    def test_existing_inline_key_migration_stage_failure_keeps_original_runtime(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        old_state = setup.load_state()
        old_config = self.config_path.read_bytes()
        old_override = setup.mount.read_override(self.root)
        private = Path(self.temp.name) / "migration-private"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir), patch.object(
                setup, "_systemd_available", return_value=True), patch.object(
                setup.mount, "stage_protected_engine_key",
                side_effect=RuntimeError("controlled stage failure")):
            with self.assertRaisesRegex(RuntimeError, "controlled stage failure"):
                setup.migrate_protected_engine_key(self.root)
            self.assertFalse(setup.JOURNAL.exists())
            self.assertEqual(setup.load_state(), old_state)
            self.assertEqual(self.config_path.read_bytes(), old_config)
            self.assertEqual(setup.mount.read_override(self.root), old_override)
            self.assertFalse(keydir.exists())

    def test_existing_install_migration_preflight_only_reviews_existing_state(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        prior = {label: setup.checked_regular(path)
                 for label, path in setup._transaction_paths(self.root).items()}
        private = Path(self.temp.name) / "migration-private"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir):
            result = setup.plan_protected_key_migration(self.root)
            self.assertTrue(result["eligible"])
            self.assertFalse(result["changes_applied"])
            self.assertTrue(result["requires_protected_compose_cutover"])
            self.assertFalse(keydir.exists())
        self.assertEqual(prior, {label: setup.checked_regular(path)
                                 for label, path in setup._transaction_paths(self.root).items()})

    def test_existing_install_migration_preflight_refuses_missing_or_foreign_key(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with self.assertRaisesRegex(ValueError, "ACTIVE_EXTERNAL_MOUNT_REQUIRED"):
            setup.plan_protected_key_migration(self.root)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        private = Path(self.temp.name) / "migration-private"
        private.mkdir(mode=0o700)
        keydir = private / "keys"
        keydir.mkdir()
        with patch.object(setup.mount, "KEY_DIRECTORY", keydir):
            with self.assertRaisesRegex(ValueError, "FOREIGN_KEY_PATH"):
                setup.plan_protected_key_migration(self.root)
        self.assertFalse((keydir / "engine.key").exists())

    def test_signed_key_is_written_only_inside_recoverable_transaction(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        key = "fresh-signed-install-key-" + "x" * 24
        def fail_sync(*args, **kwargs):
            self.assertTrue(setup.JOURNAL.exists())
            self.assertEqual(setup.SECRET.read_text(), key + "\n")
            self.assertEqual(setup.SECRET.stat().st_mode & 0o777, 0o600)
            raise RuntimeError("controlled sync failure")
        with patch.object(setup, "sync_policy", side_effect=fail_sync):
            with self.assertRaisesRegex(RuntimeError, "controlled"):
                setup.prepare(self.root, self.source, "a" * 40, url, engine_key=key)
        self.assertFalse(setup.SECRET.exists())
        self.assertFalse(setup.JOURNAL.exists())
        self.assertIsNone(setup.load_state())
        setup.prepare(self.root, self.source, "a" * 40, url, engine_key=key)
        self.assertEqual(setup.SECRET.read_text(), key + "\n")
        self.assertEqual(setup.SECRET.stat().st_mode & 0o777, 0o600)

    def test_generic_backend_rejects_unprotected_candidate(self):
        from scripts.mailcow_lifecycle import MailcowLifecycle
        from scripts.osw_adapter import Candidate, LifecycleError, Exit
        backend = MailcowLifecycle()
        candidate = Candidate(self.source, "a" * 40)
        backend.verify_source(candidate)
        with patch.object(setup.mount, "_trusted_directory",
                          side_effect=ValueError("unsafe nested directory")):
            with self.assertRaises(LifecycleError) as ctx:
                backend.verify_source(candidate)
        self.assertEqual(ctx.exception.code, Exit.INTEGRITY)
        with patch.object(setup.mount, "_protected_regular", return_value=None):
            with self.assertRaises(LifecycleError):
                backend.verify_source(candidate)

    def test_global_launcher_installed_and_foreign_launcher_refused(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.LAUNCHER.write_bytes(b"foreign program")
        with self.assertRaisesRegex(ValueError, "Foreign"):
            setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertEqual(setup.LAUNCHER.read_bytes(), b"foreign program")
        self.assertIsNone(setup.load_state())
        setup.LAUNCHER.unlink()
        setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertEqual(setup.LAUNCHER.read_bytes(), setup.launcher_bytes())
        self.assertEqual(setup.LAUNCHER.stat().st_mode & 0o777, 0o755)
        self.assertEqual(setup.load_state()["launcher_hash"], setup.digest(setup.launcher_bytes()))
        self.assertIn(b"#!/usr/bin/python3 -IB", setup.LAUNCHER.read_bytes())
        for path, name, label, mode in setup._manager_assets():
            self.assertEqual(path.read_bytes(), (self.source / setup.SOURCE_PATHS.get(name, name)).read_bytes())
            self.assertEqual(setup.load_state()[label], setup.digest(path.read_bytes()))

    def test_legacy_timer_is_quiesced_before_replacing_runtime(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
            state = setup.load_state()
            for name in ("lock_hash", "manager_hash", "lifecycle_hash", "launcher_hash",
                         "package_hash", "distribution_hash", "trust_hash"):
                state.pop(name)
            setup.atomic(setup.STATE, (setup.json.dumps(state) + "\n").encode(), 0o600)
            self._set_revision("b" * 40, change_files=True)
            setup.run.reset_mock()
            setup.prepare(self.root, self.source, "b" * 40, url)
        calls = [x.args[0] for x in setup.run.call_args_list]
        self.assertIn(["systemctl", "disable", "--now", setup.TIMER.name], calls)
        self.assertIn(["systemctl", "stop", setup.SERVICE.name], calls)
        self.assertIn(["systemctl", "enable", "--now", setup.TIMER.name], calls)
        self.assertFalse(setup.JOURNAL.exists())
        self.assertIn("lock_hash", setup.load_state())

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

    def test_invalid_policy_rejected_without_overwriting_configuration(self):
        with self.assertRaisesRegex(ValueError, "Failure Policy"):
            setup.prepare(self.root, self.source, "a" * 40,
                          "https://sig.example.test/api/v1/engine/signatures/", "strict")
        self.assertNotIn(setup.BEGIN, self.config_path.read_text())


    def test_explicit_system_mail_allowlist_is_validated_and_preserved(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url,
                      system_senders=["service@example.test"])
        config = self.config_path.read_text(encoding="utf-8")
        self.assertIn('system_mail_senders = ["service@example.test"]', config)
        self.assertEqual(setup.load_state()["adapter_settings"]["system_mail_senders"],
                         ["service@example.test"])
        setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertEqual(config, self.config_path.read_text(encoding="utf-8"))
        for bad in (["service@example.test", "service@example.test"],
                    ["Attacker@example.test"], ["bad@example.test\\nmalicious"],
                    ["other@127.0.0.1"], ["user@internal"], ["x"] * 65):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "Invalid system mail sender"):
                    setup.prepare(self.root, self.source, "a" * 40, url,
                                  system_senders=bad)
                self.assertEqual(config, self.config_path.read_text(encoding="utf-8"))
        setup.prepare(self.root, self.source, "a" * 40, url, system_senders=[])
        self.assertIn('system_mail_senders = []', self.config_path.read_text())
        self.assertEqual(setup.load_state()["adapter_settings"]["system_mail_senders"], [])

    def test_capacity_limits_are_opt_in_atomic_and_preserved_on_update(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        original = self.config_path.read_bytes()
        self.assertNotIn(b"max_message_size_mib", original)
        self.assertNotIn(b"max_output_size_mib", original)
        unsafe = (
            (100, None, True), (None, 120, True), (101, 120, True),
            (100, 126, True), (100, 99, True), (0, 50, True),
            (True, 120, True), (99.5, 120, True),
            (100, 120, False),
        )
        for incoming, outgoing, ack in unsafe:
            with self.subTest(incoming=incoming, outgoing=outgoing, ack=ack):
                with self.assertRaises(ValueError):
                    setup.prepare(
                        self.root, self.source, "a" * 40, url,
                        max_message_size_mib=incoming,
                        max_output_size_mib=outgoing,
                        confirm_isolated_capacity_test=ack,
                    )
                self.assertEqual(self.config_path.read_bytes(), original)
        setup.prepare(self.root, self.source, "a" * 40, url,
                      max_message_size_mib=100,
                      max_output_size_mib=120,
                      confirm_isolated_capacity_test=True)
        raised = self.config_path.read_text()
        self.assertIn("max_message_size_mib = 100;", raised)
        self.assertIn("max_output_size_mib = 120;", raised)
        self.assertEqual(setup.load_state()["adapter_settings"]["max_message_size_mib"], 100)
        self.assertEqual(setup.load_state()["adapter_settings"]["max_output_size_mib"], 120)
        setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertEqual(raised, self.config_path.read_text(),
                         "managed reprepare may not silently reset size policy")
        self._set_revision("b" * 40)
        setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertEqual(raised, self.config_path.read_text(),
                         "updater must preserve exact size policy")
        setup.prepare(self.root, self.source, "b" * 40, url,
                      max_message_size_mib=50, max_output_size_mib=50)
        self.assertIn("max_message_size_mib = 50;", self.config_path.read_text())
        self.assertIn("max_output_size_mib = 50;", self.config_path.read_text())

    def test_capacity_legacy_adoption_requires_staging_acknowledgment(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old = self._legacy_config(max_message_size_mib=100,
                                  max_output_size_mib=120)
        self.config_path.write_text(old)
        with self.assertRaisesRegex(ValueError, "isolated staging"):
            setup.prepare(self.root, self.source, "a" * 40, url,
                          adopt_unmanaged=True)
        self.assertEqual(self.config_path.read_text(), old)
        self.assertIsNone(setup.load_state())
        setup.prepare(self.root, self.source, "a" * 40, url,
                      adopt_unmanaged=True, confirm_isolated_capacity_test=True)
        self.assertIn("max_message_size_mib = 100;", self.config_path.read_text())
        self.assertIn("max_output_size_mib = 120;", self.config_path.read_text())
        self.assertEqual(setup.load_state()["adapter_settings"]["max_message_size_mib"], 100)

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
        self._set_revision("b" * 40)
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

    def test_adopt_matching_preexisting_engine_key_preserves_file(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.SECRET.parent.mkdir(parents=True, exist_ok=True)
        setup.SECRET.write_bytes(b"k" * 40 + b"\n")
        setup.SECRET.chmod(0o600)
        original = setup.SECRET.read_bytes()
        with patch.object(setup, "sync_policy", side_effect=RuntimeError("sync failed")):
            with self.assertRaisesRegex(RuntimeError, "sync failed"):
                setup.prepare(self.root, self.source, "a" * 40, url,
                              adopt_unmanaged=True)
        self.assertEqual(setup.SECRET.read_bytes(), original)
        self.assertFalse(setup.STATE.exists())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertEqual(setup.SECRET.read_bytes(), original)
        self.assertEqual(setup.SECRET.stat().st_mode & 0o777, 0o600)

    def test_adopt_preexisting_mismatched_engine_key_refuses_without_modification(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old = self._legacy_config()
        self.config_path.write_text(old)
        setup.SECRET.parent.mkdir(parents=True, exist_ok=True)
        setup.SECRET.write_bytes(b"z" * 40 + b"\n")
        setup.SECRET.chmod(0o600)
        original = setup.SECRET.read_bytes()
        with self.assertRaisesRegex(ValueError, "differs from unmanaged"):
            setup.prepare(self.root, self.source, "a" * 40, url,
                          adopt_unmanaged=True)
        self.assertEqual(setup.SECRET.read_bytes(), original)
        self.assertEqual(self.config_path.read_text(), old)
        self.assertFalse(setup.STATE.exists())

    def test_adopt_preexisting_engine_key_rejects_weak_permissions(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.SECRET.parent.mkdir(parents=True, exist_ok=True)
        setup.SECRET.write_bytes(b"k" * 40 + b"\n")
        setup.SECRET.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "root-owned with mode 0600"):
            setup.prepare(self.root, self.source, "a" * 40, url,
                          adopt_unmanaged=True)
        self.assertEqual(setup.SECRET.stat().st_mode & 0o777, 0o644)
        self.assertFalse(setup.STATE.exists())

    def test_adopt_existing_verified_v2_policy_and_rollback_exact_bytes(self):
        from types import SimpleNamespace
        from core.domain_failure_policy import build_snapshot
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config(failure_policy="disabled"))
        path = self.conf / setup.POLICY_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        snapshot = build_snapshot([
            SimpleNamespace(domain_name="dev.example.test", is_active=True,
                            signature_required=True)
        ])
        original = (setup.json.dumps(snapshot, sort_keys=True) + "\n").encode()
        path.write_bytes(original)

        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertEqual(path.read_bytes(), original)
        archived = setup.json.loads(setup.LEGACY_BACKUP.read_text())
        self.assertEqual(archived["version"], 2)
        self.assertEqual(setup.base64.b64decode(archived["files"][setup.POLICY_REL]), original)
        setup.rollback(self.root)
        self.assertEqual(path.read_bytes(), original)
        self.assertIsNone(setup.load_state())

    def test_adopt_invalid_existing_policy_fails_without_changes(self):
        from types import SimpleNamespace
        from core.domain_failure_policy import build_snapshot
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old = self._legacy_config()
        self.config_path.write_text(old)
        path = self.conf / setup.POLICY_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        invalid = build_snapshot([
            SimpleNamespace(domain_name="dev.example.test", is_active=True,
                            signature_required=True)
        ])
        invalid["domains"]["dev.example.test"] = False  # digest mismatch
        raw = setup.json.dumps(invalid).encode()
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "Invalid existing unmanaged policy snapshot"):
            setup.prepare(self.root, self.source, "a" * 40, url,
                          adopt_unmanaged=True)
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(self.config_path.read_text(), old)
        self.assertFalse(setup.STATE.exists())
        self.assertFalse(setup.LEGACY_BACKUP.exists())

    def test_adopt_existing_policy_sync_failure_does_not_erase_snapshot(self):
        from types import SimpleNamespace
        from core.domain_failure_policy import build_snapshot
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old = self._legacy_config()
        self.config_path.write_text(old)
        path = self.conf / setup.POLICY_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        original = (setup.json.dumps(build_snapshot([
            SimpleNamespace(domain_name="dev.example.test", is_active=True,
                            signature_required=True)
        ])) + "\n").encode()
        path.write_bytes(original)
        with patch.object(setup, "sync_policy", side_effect=RuntimeError("sync failed")):
            with self.assertRaisesRegex(RuntimeError, "sync failed"):
                setup.prepare(self.root, self.source, "a" * 40, url,
                              adopt_unmanaged=True)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(self.config_path.read_text(), old)
        self.assertFalse(setup.STATE.exists())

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

    def test_missing_legacy_backup_blocks_updates_and_status(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        self.config_path.write_text(self._legacy_config())
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        setup.LEGACY_BACKUP.unlink()
        with self.assertRaisesRegex(ValueError, "Legacy recovery backup"):
            setup.status(self.root)
        self._set_revision("b" * 40)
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

    def test_legacy_adoption_preserves_verified_domain_policy_path(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old = self._legacy_config().replace(
            '  timeout = 4.5;',
            '  timeout = 4.5;\n  domain_policy_file = "/etc/rspamd/local.d/opensigweave-policy/policy.json";'
        )
        self.assertIn("domain_policy_file", old)
        self.config_path.write_text(old)
        setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertIn(
            'domain_policy_file = "/etc/rspamd/local.d/opensigweave-policy/policy.json";',
            self.config_path.read_text())
        self.assertIn('max_response_size = 6291456;', self.config_path.read_text())
        setup.rollback(self.root)
        self.assertEqual(self.config_path.read_text(), old)

    def test_legacy_adoption_rejects_foreign_domain_policy_path(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old = self._legacy_config().replace(
            '  timeout = 4.5;',
            '  timeout = 4.5;\n  domain_policy_file = "/tmp/untrusted.json";'
        )
        self.assertIn("domain_policy_file", old)
        self.config_path.write_text(old)
        with self.assertRaisesRegex(ValueError, "domain policy path"):
            setup.prepare(self.root, self.source, "a" * 40, url, adopt_unmanaged=True)
        self.assertEqual(self.config_path.read_text(), old)
        self.assertFalse(setup.STATE.exists())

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


    def test_update_rollback_update_with_owned_files_only(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        before_config = self.config_path.read_bytes()
        before_modules = {rel: (self.conf / rel).read_bytes() for rel in setup.FILES.values()}
        self._set_revision("b" * 40, change_files=True)
        setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertEqual(setup.load_state()["revision"], "b" * 40)
        self.assertEqual(setup.load_state()["activation_status"], "prepared")
        self.assertTrue(setup.UPDATE_BACKUP.exists())
        setup.status(self.root)
        setup.rollback_update(self.root)
        self.assertEqual(setup.load_state()["revision"], "a" * 40)
        self.assertEqual(self.config_path.read_bytes(), before_config)
        self.assertEqual({rel: (self.conf / rel).read_bytes()
                          for rel in setup.FILES.values()}, before_modules)
        setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertEqual(setup.load_state()["revision"], "b" * 40)
        self.assertFalse(setup.JOURNAL.exists())

    def test_repeated_prepare_never_overwrites_rollback_checkpoint(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("b" * 40, change_files=True)
        setup.prepare(self.root, self.source, "b" * 40, url)
        saved = setup.UPDATE_BACKUP.read_bytes()
        setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertEqual(saved, setup.UPDATE_BACKUP.read_bytes())
        setup.status(self.root)

    def test_interrupted_update_blocks_status_and_recovers_exact_files(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        before = {name: setup.checked_regular(path)
                  for name, path in setup._transaction_paths(self.root).items()}
        self._set_revision("b" * 40, change_files=True)
        original_atomic = setup.atomic
        def interrupted(path, content, mode=0o644):
            if path == self.conf / "plugins.d/opensigweave.lua":
                raise KeyboardInterrupt("simulated abrupt termination")
            return original_atomic(path, content, mode)
        with patch.object(setup, "atomic", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertTrue(setup.JOURNAL.exists())
        with self.assertRaisesRegex(ValueError, "Interrupted"):
            setup.status(self.root)
        with self.assertRaisesRegex(ValueError, "Interrupted"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        setup.recover(self.root)
        self.assertFalse(setup.JOURNAL.exists())
        self.assertEqual(
            {name: setup.checked_regular(path)
             for name, path in setup._transaction_paths(self.root).items()}, before)
        setup.prepare(self.root, self.source, "b" * 40, url)

    def test_failed_policy_sync_restores_previous_policy_and_runtime(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        policy = self.conf / setup.POLICY_REL
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_bytes(b'{"trusted":"previous"}')
        before = {name: setup.checked_regular(path)
                  for name, path in setup._transaction_paths(self.root).items()}
        self._set_revision("b" * 40, change_files=True)
        def fail_sync(_root, _url, **_kwargs):
            policy.write_bytes(b'{"partial":"untrusted"}')
            raise RuntimeError("controlled sync failure")
        with patch.object(setup, "sync_policy", side_effect=fail_sync):
            with self.assertRaisesRegex(RuntimeError, "controlled sync failure"):
                setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertFalse(setup.JOURNAL.exists())
        self.assertEqual(
            {name: setup.checked_regular(path)
             for name, path in setup._transaction_paths(self.root).items()}, before)

    def test_managed_update_rejects_missing_file_and_drifted_installer(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("b" * 40)
        lua = self.conf / "plugins.d/opensigweave.lua"
        lua.unlink()
        with self.assertRaisesRegex(ValueError, "Missing or edited"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        lua.write_text("-- pinned asset: rspamd/opensigweave.lua")
        (setup.RUNTIME / "mailcow_setup.py").write_text("modified")
        with self.assertRaisesRegex(ValueError, "Locally edited managed installer"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertFalse(setup.JOURNAL.exists())

    def test_unverified_or_modified_source_manifest_is_rejected(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        marker = self.source / ".opensigweave-mailcow-source.json"
        marker.unlink()
        with self.assertRaisesRegex(ValueError, "Missing verified"):
            setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("a" * 40)
        (self.source / setup.SOURCE_PATHS["rspamd/opensigweave.lua"]).write_text("-- tampered")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertFalse(setup.STATE.exists())
        self.assertFalse(setup.JOURNAL.exists())

    def test_update_rollback_rejects_foreign_config_changes(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("b" * 40, change_files=True)
        setup.prepare(self.root, self.source, "b" * 40, url)
        custom = self.config_path.read_text() + "\nunrelated_new { enabled = true; }\n"
        self.config_path.write_text(custom)
        with self.assertRaisesRegex(ValueError, "Unrelated Rspamd configuration changed"):
            setup.rollback_update(self.root)
        self.assertEqual(self.config_path.read_text(), custom)
        self.assertTrue(setup.UPDATE_BACKUP.exists())

    def test_invalid_checkpoint_blocks_reupdate_and_rollback(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("b" * 40, change_files=True)
        setup.prepare(self.root, self.source, "b" * 40, url)
        setup.UPDATE_BACKUP.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            setup.status(self.root)
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            setup.rollback_update(self.root)

    def test_activated_state_does_not_claim_smtp_delivery(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        self.assertEqual(setup.load_state()["activation_status"], "configured-unverified")
        self.assertEqual(setup.load_state()["service_hash"],
                         setup.digest(setup.SERVICE.read_bytes()))
        self.assertEqual(setup.load_state()["timer_hash"],
                         setup.digest(setup.TIMER.read_bytes()))
        self.assertFalse(setup.JOURNAL.exists())
        self.assertTrue(setup.SERVICE.exists())
        self.assertTrue(setup.TIMER.exists())
        self.assertIn("--report-status", setup.SERVICE.read_text())

    def test_activation_failure_before_restart_restores_original_units(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        original = {name: setup.checked_regular(path)
                    for name, path in setup._transaction_paths(self.root).items()}
        def broken_run(args, cwd=None):
            if "configtest" in args:
                raise RuntimeError("controlled configtest failure")
        with patch.object(setup, "_systemd_available", return_value=True), \
             patch.object(setup, "run", side_effect=broken_run):
            with self.assertRaisesRegex(RuntimeError, "configtest"):
                setup.activate(self.root)
        self.assertEqual({name: setup.checked_regular(path)
                          for name, path in setup._transaction_paths(self.root).items()},
                         original)
        self.assertFalse(setup.JOURNAL.exists())


    def test_preparation_dry_run_does_not_replace_active_policy(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        policy = self.conf / setup.POLICY_REL
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_bytes(b"verified-existing-policy")
        self._set_revision("b" * 40)
        calls = []
        def mock_sync(_root, _url, *, dry_run=False, external=None):
            calls.append(dry_run)
            if not dry_run:
                policy.write_bytes(b"new-synced-policy")
        with patch.object(setup, "sync_policy", side_effect=mock_sync):
            setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertEqual(calls, [True])
        self.assertEqual(policy.read_bytes(), b"verified-existing-policy")
        self.assertEqual(setup.load_state()["activation_status"], "prepared")

    def test_explicit_activation_performs_first_policy_write(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        old_policy = self.conf / setup.POLICY_REL
        new_policy = setup.mount.POLICY_DIRECTORY / "policy.json"
        calls = []
        def mock_sync(root, engine, *, dry_run=False, external=None):
            calls.append((dry_run, external))
            self._sync_fixture(root, engine, dry_run=dry_run, external=external)
        with patch.object(setup, "sync_policy", side_effect=mock_sync), \
             patch.object(setup, "_systemd_available", return_value=True):
            setup.prepare(self.root, self.source, "a" * 40, url)
            self.assertFalse(old_policy.exists(), "Prepare must not alter active policy")
            self.assertFalse(new_policy.exists())
            setup.activate(self.root)
        self.assertEqual(calls, [(True, None), (False, True)])
        self.assertFalse(old_policy.exists())
        self.assertEqual(new_policy.read_bytes(), b"verified-policy-fixture")
        self.assertIn('domain_policy_file = "/etc/opensigweave-policy/policy.json";',
                      self.config_path.read_text())
        self.assertIn(str(new_policy), setup.SERVICE.read_text())
        override = self.root / setup.mount.OVERRIDE_NAME
        self.assertEqual(override.read_bytes(), setup.mount.override_bytes())
        self.assertEqual(setup.load_state()["override_hash"], setup.digest(override.read_bytes()))
        self.assertEqual(setup.load_state()["activation_status"], "configured-unverified")
        self.assertIn(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate",
                       "rspamd-mailcow"], [x.args[0] for x in setup.run.call_args_list])

    def test_migration_retains_old_policy_and_repeated_activation_is_noop(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        legacy = self.conf / setup.POLICY_REL
        legacy.write_bytes(b"original-legacy-policy")
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
            self.assertEqual(legacy.read_bytes(), b"original-legacy-policy")
            setup.run.reset_mock()
            setup.activate(self.root)
        self.assertEqual(legacy.read_bytes(), b"original-legacy-policy")
        self.assertNotIn("--force-recreate", " ".join(
            " ".join(x.args[0]) for x in setup.run.call_args_list))
        self.assertFalse(setup.JOURNAL.exists())

    def test_external_fetch_failure_retains_original_legacy_policy(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        old = self.config_path.read_bytes()
        legacy = self.conf / setup.POLICY_REL
        legacy.write_bytes(b"original-legacy-policy")
        with patch.object(setup, "_systemd_available", return_value=True), \
             patch.object(setup, "sync_policy", side_effect=RuntimeError("controlled API failure")):
            with self.assertRaisesRegex(RuntimeError, "API failure"):
                setup.activate(self.root)
        self.assertEqual(legacy.read_bytes(), b"original-legacy-policy")
        self.assertEqual(self.config_path.read_bytes(), old)
        self.assertFalse((self.root / setup.mount.OVERRIDE_NAME).exists())
        self.assertFalse(setup.JOURNAL.exists())

    def test_failed_activation_after_restart_is_unknown_until_recovery(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        def run_then_fail(args, cwd=None):
            if "daemon-reload" in args:
                raise RuntimeError("controlled systemd activation failure")
        with patch.object(setup, "_systemd_available", return_value=True), \
             patch.object(setup, "run", side_effect=run_then_fail):
            with self.assertRaisesRegex(RuntimeError, "activation failure"):
                setup.activate(self.root)
        self.assertEqual(setup.load_state()["activation_status"], "uncertain")
        self.assertTrue(setup.JOURNAL.exists())
        with self.assertRaisesRegex(ValueError, "Interrupted"):
            setup.status(self.root)
        setup.recover(self.root)
        self.assertEqual(setup.load_state()["activation_status"], "prepared")
        self.assertFalse((self.root / setup.mount.OVERRIDE_NAME).exists())
        self.assertFalse(setup.JOURNAL.exists())

    def test_failed_managed_rollback_after_restart_can_recover_new_revision(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("b" * 40, change_files=True)
        setup.prepare(self.root, self.source, "b" * 40, url)
        def fail_restart(args, cwd=None):
            if "restart" in args:
                raise RuntimeError("controlled Rspamd restart failure")
        with patch.object(setup, "run", side_effect=fail_restart):
            with self.assertRaisesRegex(RuntimeError, "restart failure"):
                setup.rollback_update(self.root)
        self.assertTrue(setup.JOURNAL.exists())
        setup.recover(self.root)
        self.assertEqual(setup.load_state()["revision"], "b" * 40)
        self.assertFalse(setup.JOURNAL.exists())


    def test_first_install_refuses_unmanaged_policy_snapshot(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        policy = self.conf / setup.POLICY_REL
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_bytes(b"untracked-policy")
        with self.assertRaisesRegex(ValueError, "Unmanaged policy snapshot"):
            setup.prepare(self.root, self.source, "a" * 40, url)
        self.assertEqual(policy.read_bytes(), b"untracked-policy")
        self.assertFalse(setup.STATE.exists())

    def test_existing_managed_policy_and_sync_helper_must_be_present(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        self._set_revision("b" * 40)
        helper = setup.RUNTIME / "sync_domain_policy.py"
        previous = helper.read_bytes()
        helper.unlink()
        with self.assertRaisesRegex(ValueError, "synchronization helper"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        helper.write_bytes(previous)
        state = setup.load_state()
        state["activation_status"] = "configured-unverified"
        setup.atomic(setup.STATE, (setup.json.dumps(state) + "\n").encode(), 0o600)
        with self.assertRaisesRegex(ValueError, "policy snapshot is missing"):
            setup.prepare(self.root, self.source, "b" * 40, url)

    def test_rollback_update_reloads_systemd_timer_definition(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        policy = self.conf / setup.POLICY_REL
        def mock_sync(_root, _url, *, dry_run=False, external=None):
            if not dry_run:
                self._sync_fixture(_root, _url, dry_run=dry_run, external=external)
        with patch.object(setup, "sync_policy", side_effect=mock_sync), \
             patch.object(setup, "_systemd_available", return_value=True):
            setup.prepare(self.root, self.source, "a" * 40, url)
            setup.activate(self.root)
            self._set_revision("b" * 40, change_files=True)
            setup.prepare(self.root, self.source, "b" * 40, url)
            setup.activate(self.root)
            setup.rollback_update(self.root)
        invoked = [x.args[0] for x in setup.run.call_args_list]
        self.assertIn(["systemctl", "daemon-reload"], invoked)
        self.assertIn(["systemctl", "enable", "--now", setup.TIMER.name], invoked)
        self.assertTrue(setup.TIMER.exists())
        self.assertEqual(setup.load_state()["revision"], "a" * 40)


    def test_external_rollback_retains_latest_policy_and_recovers_runtime(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.prepare(self.root, self.source, "a" * 40, url)
            setup.activate(self.root)
            self._set_revision("b" * 40, change_files=True)
            setup.prepare(self.root, self.source, "b" * 40, url)
            setup.activate(self.root)
            target = setup.mount.POLICY_DIRECTORY / "policy.json"
            target.write_bytes(b"latest-authenticated-policy")
            def fail_recreate(args, cwd=None):
                if "--force-recreate" in args:
                    raise RuntimeError("controlled recreate failure")
            with patch.object(setup, "run", side_effect=fail_recreate):
                with self.assertRaisesRegex(RuntimeError, "recreate failure"):
                    setup.rollback_update(self.root)
            self.assertTrue(setup.JOURNAL.exists())
            setup.recover(self.root)
            self.assertEqual(setup.load_state()["revision"], "b" * 40)
            self.assertEqual(target.read_bytes(), b"latest-authenticated-policy")
            self.assertFalse(setup.JOURNAL.exists())
            setup.rollback_update(self.root)
            self.assertEqual(setup.load_state()["revision"], "a" * 40)
            self.assertEqual(target.read_bytes(), b"latest-authenticated-policy")

    def test_external_uninstall_removes_only_owned_override_and_preserves_legacy_bytes(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        base = (self.root / "docker-compose.yml").read_bytes()
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.prepare(self.root, self.source, "a" * 40, url)
            old_policy = self.conf / setup.POLICY_REL
            old_policy.write_bytes(b"prior-policy")
            setup.activate(self.root)
            setup.rollback(self.root)
        self.assertIsNone(setup.load_state())
        self.assertFalse(setup.JOURNAL.exists())
        self.assertFalse((self.root / setup.mount.OVERRIDE_NAME).exists())
        self.assertFalse(setup.TIMER.exists())
        self.assertFalse(setup.SERVICE.exists())
        self.assertFalse((setup.mount.POLICY_DIRECTORY / "policy.json").exists())
        self.assertEqual(old_policy.read_bytes(), b"prior-policy")
        self.assertEqual((self.root / "docker-compose.yml").read_bytes(), base)
        self.assertIn("foo { enabled = true; }", self.config_path.read_text())
        self.assertNotIn(setup.BEGIN, self.config_path.read_text())

    def test_external_uninstall_recreate_failure_is_recoverable(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.prepare(self.root, self.source, "a" * 40, url)
            setup.activate(self.root)
            def fail_recreate(args, cwd=None):
                if "--force-recreate" in args:
                    raise RuntimeError("controlled uninstall failure")
            with patch.object(setup, "run", side_effect=fail_recreate):
                with self.assertRaisesRegex(RuntimeError, "uninstall failure"):
                    setup.rollback(self.root)
            self.assertTrue(setup.JOURNAL.exists())
            setup.recover(self.root)
        self.assertTrue(setup.load_state()["override_hash"])
        self.assertTrue((self.root / setup.mount.OVERRIDE_NAME).exists())
        self.assertTrue(setup.TIMER.exists())
        self.assertFalse(setup.JOURNAL.exists())
        self.assertIn(setup.BEGIN, self.config_path.read_text())

    def test_legacy_rollback_policy_must_be_equivalent_and_trusted(self):
        from core.domain_failure_policy import build_snapshot
        from types import SimpleNamespace
        legacy = self.conf / setup.POLICY_REL
        legacy.parent.mkdir()
        target = self._ensure_policy_directory()
        rows = [SimpleNamespace(domain_name="example.test", is_active=True,
                                signature_required=True)]
        snapshot = build_snapshot(rows)
        raw = setup.json.dumps(snapshot).encode()
        legacy.write_bytes(raw)
        target.write_bytes(raw)
        setup._require_equivalent_legacy_policy(self.root)
        with patch.object(setup, "_legacy_policy_untrusted", return_value=True):
            with self.assertRaisesRegex(ValueError, "not trusted"):
                setup._require_equivalent_legacy_policy(self.root)
        rows[0].signature_required = False
        legacy.write_bytes(setup.json.dumps(build_snapshot(rows)).encode())
        with self.assertRaisesRegex(ValueError, "differs"):
            setup._require_equivalent_legacy_policy(self.root)

    def test_managed_unit_drift_blocks_status_activation_and_update(self):
        url = "https://sig.example.test/api/v1/engine/signatures/"
        setup.prepare(self.root, self.source, "a" * 40, url)
        with patch.object(setup, "_systemd_available", return_value=True):
            setup.activate(self.root)
        setup.TIMER.write_text(setup.TIMER.read_text() + "# administrator edit\n")
        with self.assertRaisesRegex(ValueError, "Managed systemd unit"):
            setup.status(self.root)
        with self.assertRaisesRegex(ValueError, "Managed systemd unit"):
            setup.activate(self.root)
        self._set_revision("b" * 40)
        with self.assertRaisesRegex(ValueError, "Managed systemd unit"):
            setup.prepare(self.root, self.source, "b" * 40, url)
        self.assertFalse(setup.JOURNAL.exists())


if __name__ == "__main__":
    unittest.main()
