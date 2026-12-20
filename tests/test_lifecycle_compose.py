"""Security regression coverage for durable local Beta Compose selectors."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from scripts import lifecycle_compose
from scripts.deploy_common import DeploymentError, parse_env


class ManagedBetaComposeTests(unittest.TestCase):
    def test_pins_without_modifying_secrets_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as work:
            env = Path(work) / ".env"
            env.write_text('POSTGRES_PASSWORD="private"\nSECRET_KEY="secret"\n')
            env.chmod(0o600)
            lifecycle_compose.pin_fresh_beta_env(env)
            first = env.read_bytes()
            lifecycle_compose.pin_fresh_beta_env(env)
            self.assertEqual(env.read_bytes(), first)
            self.assertEqual(env.stat().st_mode & 0o777, 0o600)
            config = parse_env(env)
            self.assertEqual(config["POSTGRES_PASSWORD"], "private")
            self.assertEqual(config["SECRET_KEY"], "secret")
            lifecycle_compose.assert_beta_pinned(config)

    def test_rejects_conflicting_image_and_policy_without_writing(self):
        for key, value in (("OSW_IMAGE_REF", "ghcr.io/test:alpha"),
                           ("OSW_LOCAL_IMAGE", "other:local"),
                           ("OSW_PULL_POLICY", "always")):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as work:
                env = Path(work) / ".env"
                original = f'{key}="{value}"\n'
                env.write_text(original)
                env.chmod(0o600)
                with self.assertRaises(DeploymentError):
                    lifecycle_compose.pin_fresh_beta_env(env)
                self.assertEqual(env.read_text(), original)

    def test_symlink_and_insecure_mode_fail_closed(self):
        with tempfile.TemporaryDirectory() as work:
            original = Path(work) / "original"
            original.write_text('SECRET_KEY="private"\n')
            original.chmod(0o600)
            link = Path(work) / ".env"
            link.symlink_to(original)
            with self.assertRaises(DeploymentError):
                lifecycle_compose.pin_fresh_beta_env(link)
            link.unlink()
            link.write_text('SECRET_KEY="private"\n')
            link.chmod(0o644)
            with self.assertRaises(DeploymentError):
                lifecycle_compose.pin_fresh_beta_env(link)

    def test_missing_selector_is_not_pinned(self):
        with self.assertRaises(DeploymentError):
            lifecycle_compose.assert_beta_pinned({"OSW_IMAGE_REF": "opensigweave-beta:local"})


if __name__ == "__main__":
    unittest.main()
