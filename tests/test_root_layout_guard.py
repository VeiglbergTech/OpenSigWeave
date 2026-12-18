"""Regression coverage for the tracked-root guard in CI."""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.check_root_layout import check_root_layout, tracked_root_files


class TrackedRootLimitTests(unittest.TestCase):
    def test_real_index_boundary(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            for i in range(11):
                (root / str(i)).touch()
            (root / ".hidden").touch()
            (root / "nested").mkdir()
            (root / "nested/file").touch()
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            self.assertTrue(check_root_layout(root)[0])
            (root / "link").symlink_to("nested/file")
            subprocess.run(["git", "add", "link"], cwd=root, check=True)
            valid, files = check_root_layout(root)
            self.assertFalse(valid)
            self.assertEqual(len(files), 13)
            self.assertIn(".hidden", files)
            self.assertIn("link", files)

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
