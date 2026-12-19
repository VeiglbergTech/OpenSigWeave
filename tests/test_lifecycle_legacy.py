"""Read-only legacy deployment inspection never guesses the channel."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import lifecycle_legacy as legacy
from scripts.lifecycle_metadata import MetadataError

SHA = "a" * 40
IMAGE = "sha256:" + "b" * 64
CID = "c" * 64


def compose(image: str, pull=None):
    service = {"image": image}
    if pull is not None:
        service["pull_policy"] = pull
    return json.dumps({"name": "osw-existing", "services": {"opensigweave": service}})


class LegacyInspectionTests(unittest.TestCase):
    def setUp(self):
        stack = unittest.mock.patch.multiple(
            legacy.host,
            current_channel=unittest.mock.DEFAULT,
            current_sha=unittest.mock.DEFAULT,
            parse_env=unittest.mock.DEFAULT,
            validate_config=unittest.mock.DEFAULT,
            healthcheck=unittest.mock.DEFAULT,
            compose=unittest.mock.DEFAULT,
            docker=unittest.mock.DEFAULT,
            check_migration=unittest.mock.DEFAULT,
            verify_release_image=unittest.mock.DEFAULT,
            verify_running_release_container=unittest.mock.DEFAULT,
        )
        self.addCleanup(stack.stop)
        mocks = stack.start()
        self.m = mocks
        mocks["current_channel"].return_value = "beta"
        mocks["current_sha"].return_value = SHA
        mocks["parse_env"].return_value = {"OSW_IMAGE_TAG": "2026.12"}
        mocks["compose"].side_effect = lambda *a: (compose("opensigweave-beta:local", "never")
                                                    if a[:1] == ("config",) else CID)
        def inspect(*args):
            if "Config.Env" in str(args):
                return f"OSW_RELEASE_SHA={SHA}\nOSW_RELEASE_TAG=2026.12-beta"
            return IMAGE if ".Id" in str(args) or ".Image" in str(args) else SHA
        mocks["docker"].side_effect = inspect
        mocks["check_migration"].return_value = "abc123"
        self.journal = patch.object(legacy, "read_update_journal", return_value=None)
        self.journal.start()
        self.addCleanup(self.journal.stop)

    def test_beta_pinned_identity_succeeds_without_writes(self):
        data = legacy.inspect_legacy()
        self.assertEqual(data["channel"], "beta")
        self.assertEqual(data["image_id"], IMAGE)
        self.assertEqual(data["compose_project"], "osw-existing")
        self.assertEqual(data["database_schema_version"], "abc123")

    def test_beta_wrong_image_version_rejected_even_with_matching_revision(self):
        inspect = self.m["docker"].side_effect
        self.m["docker"].side_effect = lambda *args: inspect(*args).replace("2026.12-beta", "2026.11-beta")
        with self.assertRaises(MetadataError):
            legacy.inspect_legacy()

    def test_legacy_beta_configuration_requires_matching_image_provenance(self):
        self.m["compose"].side_effect = lambda *a: (compose("ghcr.io/veiglbergtech/opensigweave:alpha")
                                                     if a[:1] == ("config",) else CID)
        with self.assertRaises(MetadataError):
            legacy.inspect_legacy()

    def test_old_beta_compose_is_accepted_only_with_verified_running_image(self):
        self.m["compose"].side_effect = lambda *a: (compose("opensigweave-source-test:local")
                                                     if a[:1] == ("config",) else CID)
        data = legacy.inspect_legacy()
        self.assertEqual(data["channel"], "beta")
        self.assertEqual(data["image_id"], IMAGE)

    def test_migrated_beta_remains_strict_about_pull_policy(self):
        self.m["compose"].side_effect = lambda *a: (compose("opensigweave-beta:local", "always")
                                                     if a[:1] == ("config",) else CID)
        with self.assertRaises(MetadataError):
            legacy.inspect_legacy()

    def test_dev_source_is_ambiguous(self):
        self.m["current_channel"].return_value = "dev"
        with self.assertRaises(MetadataError):
            legacy.inspect_legacy()

    def test_stable_rejects_alpha_release(self):
        self.m["current_channel"].return_value = "main"
        self.m["parse_env"].return_value = {"OSW_IMAGE_TAG": "2026.11-alpha"}
        with self.assertRaises(MetadataError):
            legacy.inspect_legacy()

    def test_beta_mismatched_runtime_image_rejected(self):
        self.m["docker"].side_effect = lambda *a: (("sha256:" + "d"*64) if ".Id" in a else
                                                     (IMAGE if ".Image" in a else SHA))
        with self.assertRaises(MetadataError):
            legacy.inspect_legacy()

    def test_existing_update_journal_blocks_adoption(self):
        with patch.object(legacy, "read_update_journal", return_value={"stage": "migration"}):
            with self.assertRaises(MetadataError):
                legacy.inspect_legacy()

    def test_compose_failure_automatically_restores_env_and_original_deployment(self):
        record = {"channel": "beta", "image_id": IMAGE, "git_commit": SHA,
                  "legacy_compose": True}
        self.m["compose"].side_effect = lambda *a: (compose("opensigweave-source-test:local")
                                                     if a[:1] == ("config",) else CID)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".opensigweave").mkdir(mode=0o700)
            env = root / ".env"
            original = b"ENGINE_API_KEY=keep-me\nOSW_CHANNEL=beta\n"
            env.write_bytes(original)
            env.chmod(0o600)

            def mutate_then_fail(path):
                path.write_bytes(b"changed\n")
                raise RuntimeError("injected compose migration failure")

            with patch.object(legacy, "inspect_legacy", side_effect=[record, record]), \
                 patch("scripts.lifecycle_compose.pin_fresh_beta_env", side_effect=mutate_then_fail), \
                 patch.object(legacy.host, "docker") as docker:
                pin_inspects = iter((RuntimeError("tag absent"), IMAGE))
                def docker_call(*args):
                    if args[1:2] == ("tag",) or args[1:2] == ("rm",):
                        return ""
                    if args[1:2] == ("inspect",) and args[-1:] == (legacy.PINNED_REF,):
                        value = next(pin_inspects)
                        if isinstance(value, Exception):
                            raise value
                        return value
                    return ""
                docker.side_effect = docker_call
                with self.assertRaisesRegex(RuntimeError, "injected compose"):
                    legacy.migrate_legacy_beta_pin(root)
                docker.assert_any_call("image", "tag", IMAGE, legacy.PINNED_REF)
                docker.assert_any_call("image", "rm", legacy.PINNED_REF)
            self.assertEqual(env.read_bytes(), original)
            self.assertFalse((root / ".opensigweave" / "beta-pin-migration.json").exists())
            self.assertFalse((root / ".opensigweave" / "beta-pin-migration.env.backup").exists())

    def test_interrupted_tag_and_compose_states_recover_idempotently(self):
        original = b"ENGINE_API_KEY=untouched\n"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / ".opensigweave"
            state.mkdir(mode=0o700)
            env = root / ".env"
            env.write_bytes(original); env.chmod(0o600)
            backup = state / "beta-pin-migration.env.backup"
            backup.write_bytes(original); backup.chmod(0o600)
            journal = state / "beta-pin-migration.json"
            record = {"format": "osw-beta-pin-migration-v1", "stage": "config-pinned",
                      "image_id": IMAGE, "revision": SHA,
                      "backup": backup.name,
                      "backup_sha256": __import__("hashlib").sha256(original).hexdigest(),
                      "previous_pin": None}
            legacy_state = {"channel": "beta", "image_id": IMAGE, "legacy_compose": True}
            self.m["compose"].side_effect = lambda *a: (compose("opensigweave-source-test:local")
                                                         if a[:1] == ("config",) else CID)
            with patch.object(legacy, "inspect_legacy", return_value=legacy_state), \
                 patch.object(legacy.host, "docker", return_value="") as docker:
                for stage in ("image-tagged", "config-pinned"):
                    backup.write_bytes(original); backup.chmod(0o600)
                    record["stage"] = stage
                    legacy._write_migration_journal(journal, record)
                    env.write_bytes(b"modified config\n")
                    legacy.recover_legacy_beta_pin(root)
                    self.assertEqual(env.read_bytes(), original)
                    self.assertFalse(journal.exists())
                    self.assertFalse(backup.exists())
                    # Repeating recovery after successful resolution is a no-op.
                    legacy.recover_legacy_beta_pin(root)
                self.assertEqual(docker.call_count, 2)


if __name__ == "__main__":
    unittest.main()
