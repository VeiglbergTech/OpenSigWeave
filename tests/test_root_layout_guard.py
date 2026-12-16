"""Regression coverage for the tracked-root guard before enforcing it in CI."""
from __future__ import annotations

from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from scripts.check_root_layout import check_root_layout, tracked_root_files


class TrackedRootLimitTests(unittest.TestCase):
    @patch("scripts.check_root_layout.subprocess.run")
    def test_includes_hidden_files_and_symlinks_but_not_subdirectory_entries(self, run):
        run.return_value.stdout = b".gitignore\0README.md\0osw.sh\0link\0src/main.py\0docs/README.md\0"
        self.assertEqual(
            tracked_root_files(Path("/fake")),
            [".gitignore", "README.md", "link", "osw.sh"],
        )
        self.assertEqual(run.call_args.kwargs["cwd"], Path("/fake"))
        self.assertIn("--cached", run.call_args.args[0])
        self.assertIn("-z", run.call_args.args[0])

    @patch("scripts.check_root_layout.tracked_root_files", return_value=["a", "b", "c"])
    def test_at_and_above_boundary(self, files):
        self.assertEqual(check_root_layout(maximum=3), (True, ["a", "b", "c"]))
        self.assertEqual(check_root_layout(maximum=2), (False, ["a", "b", "c"]))
        with self.assertRaises(ValueError):
            check_root_layout(maximum=-1)

    @patch("scripts.check_root_layout.subprocess.run")
    def test_unusual_names_and_empty_index(self, run):
        run.return_value.stdout = b""
        self.assertEqual(tracked_root_files(), [])
        run.return_value.stdout = b"a b\0hidden/.file\0name\nline\0"
        self.assertEqual(tracked_root_files(), ["a b", "name\nline"])

    @patch("scripts.check_root_layout.subprocess.run", side_effect=subprocess.CalledProcessError(1, ["git"]))
    def test_git_failures_are_not_mistaken_for_empty_repository(self, run):
        with self.assertRaises(subprocess.CalledProcessError):
            tracked_root_files()


if __name__ == "__main__":
    unittest.main()
