"""Regression tests for update_manager channel preservation and divergent/transition handling."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import update_manager as um


class UpdateChannelTransitionTests(unittest.TestCase):
    def test_update_without_channel_flag_preserves_installed_beta_channel(self):
        fake_sha = "a" * 40
        remote_sha = "b" * 40
        with patch.object(um, "bundle_mode", return_value=False), \
             patch.object(um, "current_channel", return_value="beta"), \
             patch.object(um, "current_sha", return_value=fake_sha), \
             patch.object(um, "ensure_no_incomplete_update"), \
             patch.object(um, "pristine"), \
             patch.object(um, "remote_sha", return_value=remote_sha) as mock_remote, \
             patch.object(um, "apply_update") as mock_apply:
            rc = um.main(["--yes"])
            self.assertEqual(rc, 0)
            mock_remote.assert_called_once_with("beta")
            mock_apply.assert_called_once()
            self.assertEqual(mock_apply.call_args.args[0], "beta")

    def test_managed_expected_beta_target_refuses_a_moved_branch_head(self):
        expected = "b" * 40
        with patch.object(um, "bundle_mode", return_value=False), \
             patch.object(um, "current_channel", return_value="beta"), \
             patch.object(um, "current_sha", return_value="a" * 40), \
             patch.object(um, "ensure_no_incomplete_update"), \
             patch.object(um, "pristine"), \
             patch.object(um, "remote_sha", return_value="c" * 40), \
             patch.object(um, "apply_update") as mock_apply:
            self.assertEqual(um.main(["--beta", "--expected-target", expected, "--yes"]), 4)
            mock_apply.assert_not_called()

    def test_managed_expected_beta_target_is_passed_as_exact_update_revision(self):
        expected = "b" * 40
        with patch.object(um, "bundle_mode", return_value=False), \
             patch.object(um, "current_channel", return_value="beta"), \
             patch.object(um, "current_sha", return_value="a" * 40), \
             patch.object(um, "ensure_no_incomplete_update"), \
             patch.object(um, "pristine"), \
             patch.object(um, "remote_sha", return_value=expected), \
             patch.object(um, "apply_update") as mock_apply:
            self.assertEqual(um.main(["--beta", "--expected-target", expected, "--yes"]), 0)
            mock_apply.assert_called_once()
            self.assertEqual(mock_apply.call_args.args[:2], ("beta", expected))

    def test_explicit_stable_switches_beta_to_main_and_rejects_conflicting_flags(self):
        self.assertEqual(um.main(["--beta", "--stable"]), 4)
        fake_sha = "a" * 40
        tag_sha = "c" * 40
        with patch.object(um, "bundle_mode", return_value=False), \
             patch.object(um, "current_channel", return_value="beta"), \
             patch.object(um, "current_sha", return_value=fake_sha), \
             patch.object(um, "ensure_no_incomplete_update"), \
             patch.object(um, "pristine"), \
             patch.object(um, "latest_release", return_value="2026.05"), \
             patch.object(um, "release_tag_sha", return_value=tag_sha), \
             patch.object(um, "apply_update") as mock_apply:
            rc = um.main(["--stable", "--yes"])
            self.assertEqual(rc, 0)
            mock_apply.assert_called_once()
            self.assertEqual(mock_apply.call_args.args[0], "main")

    def test_validate_target_enforces_fast_forward_by_default_and_allows_divergent_when_authorized(self):
        installed = "a" * 40
        target = "b" * 40
        ancestor = "0" * 40

        def fake_git(*args):
            if args[:2] == ("cat-file", "-e"):
                return ""
            if args[0] == "merge-base":
                return ancestor
            if args[:2] == ("diff", "--name-only"):
                return "migrations/versions/0034.py\nREADME.md"
            raise AssertionError(f"Unexpected git call: {args}")

        with patch.object(um, "git", side_effect=fake_git), \
             patch.object(um, "current_sha", return_value=installed):
            with self.assertRaises(um.DeploymentError) as ctx:
                um.validate_target(target, allow_divergent=False)
            self.assertIn("not a fast-forward", str(ctx.exception))
            critical = um.validate_target(target, allow_divergent=True)
            self.assertEqual(critical, ["migrations/versions/0034.py"])


if __name__ == "__main__":
    unittest.main()
