"""Regression tests for the publication privacy guard; synthetic data only."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import privacy_check as guard

ROOT = Path(__file__).resolve().parents[1]


class PrivacyCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.old = Path.cwd()
        os.chdir(self.temp.name)
        self.addCleanup(os.chdir, self.old)
        self.git("init", "-q")
        self.git("config", "user.name", "Example")
        self.git("config", "user.email", "developer@example.test")
        self.git("commit", "--allow-empty", "-qm", "Initial")
        self.base = self.git("rev-parse", "HEAD").strip()
        self.inventory = "-".join(("LAB", "NODE", "42"))
        self.address = ".".join(("10", "41", "7", "9"))
        self.fqdn = ".".join(("mail", "department", "internal"))
        self.account = "sample" + "operator"

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True,
                                       stderr=subprocess.DEVNULL)

    def commit(self, msg):
        self.git("add", ".")
        self.git("commit", "-qm", msg)
        return self.git("rev-parse", "HEAD").strip()

    def run_guard(self, args, stdin=""):
        out = io.StringIO()
        with patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out):
            rc = guard.main(args)
        result = out.getvalue()
        for value in (self.inventory, self.address, self.fqdn, self.account):
            self.assertNotIn(value.casefold(), result.casefold())
        return rc, result

    def test_text_identifiers_and_neutral_examples(self):
        sensitive = "\n".join((self.inventory, self.inventory.lower(),
                                "root@" + self.inventory + ":~#",
                                "https://" + self.fqdn, self.address,
                                "user=" + self.account + " /home/" + self.account))
        rc, output = self.run_guard(["--text"], sensitive)
        self.assertEqual(rc, 1)
        for rule in ("inventory-host", "shell-prompt", "internal-dns", "ip-address", "home-account"):
            self.assertIn(rule, output)
        self.assertEqual(self.run_guard(["--text"], """
test-host example.com example.test localhost example-node-42
root@test-host:~# user@example.test
OSW-ADP-033 rspamd.conf.local 127.0.0.1 0.0.0.0
192.0.2.1 198.51.100.5 203.0.113.1 2001:db8::1 ::1
""")[0], 0)

    def test_local_denylist_is_literal_case_insensitive_and_never_echoed(self):
        Path(".git/osw-privacy-denylist").write_text(self.account + "\n")
        self.assertEqual(self.run_guard(["--text"], self.account.upper())[0], 1)
        self.assertEqual(self.run_guard(["--text"], "unrelated")[0], 0)

    def test_staged_changes_only_and_names(self):
        Path("existing.txt").write_text(self.inventory + "\n")
        self.commit("Existing historical text")
        Path("existing.txt").write_text(self.inventory + "\nnew safe text\n")
        self.git("add", ".")
        self.assertEqual(self.run_guard(["--staged"])[0], 0)
        Path(self.inventory + ".txt").write_text("safe")
        self.git("add", ".")
        self.assertEqual(self.run_guard(["--staged"])[0], 1)

    def test_range_scans_each_commit_even_if_later_removed(self):
        Path("notes.txt").write_text(self.inventory + "\n")
        self.commit("First change")
        Path("notes.txt").write_text("redacted\n")
        head = self.commit("Second change")
        self.assertEqual(self.run_guard(["--range", self.base, head])[0], 1)

    def test_commit_message_and_pr_metadata(self):
        Path("notes.txt").write_text("safe\n")
        head = self.commit("Safe change " + self.inventory)
        self.assertEqual(self.run_guard(["--range", self.base, head])[0], 1)
        event = {"pull_request": {"base": {"sha": head},
                 "head": {"sha": head, "ref": "fix/sanitized"},
                 "title": "Safe", "body": "Evidence: " + self.fqdn}}
        Path("event.json").write_text(json.dumps(event))
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request",
                                    "GITHUB_EVENT_PATH": str(Path("event.json").resolve())}):
            self.assertEqual(self.run_guard(["--event"])[0], 1)

    def test_pre_push_blocks_branch_and_commit_text(self):
        Path("notes.txt").write_text("safe")
        head = self.commit("Safe")
        self.git("update-ref", "refs/remotes/origin/dev", self.base)
        line = f"refs/heads/fix {head} refs/heads/{self.inventory} {'0' * 40}\n"
        self.assertEqual(self.run_guard(["--pre-push", "origin"], line)[0], 1)
        line = f"refs/heads/fix {head} refs/heads/fix {'0' * 40}\n"
        self.assertEqual(self.run_guard(["--pre-push", "origin"], line)[0], 0)

    def test_push_event_and_missing_new_branch_base(self):
        Path("notes.txt").write_text(self.address + "\n")
        head = self.commit("Sample evidence")
        event = {"ref": "refs/heads/dev", "before": self.base, "after": head}
        Path("event.json").write_text(json.dumps(event))
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push",
                                    "GITHUB_EVENT_PATH": str(Path("event.json").resolve())}):
            self.assertEqual(self.run_guard(["--event"])[0], 1)
        line = f"refs/heads/fix {head} refs/heads/fix {'0' * 40}\n"
        self.assertEqual(self.run_guard(["--pre-push", "origin"], line)[0], 2)

    def test_workflow_guard_is_a_prerequisite_without_secrets(self):
        workflow = (ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8")
        gate = workflow.split("  privacy:\n", 1)[1].split("  unit:\n", 1)[0]
        self.assertIn("privacy_check --event", gate)
        self.assertIn("persist-credentials: false", gate)
        self.assertNotIn("secrets.", gate)
        for job in ("unit", "browser_e2e", "release_backup", "native_https", "promotion-policy"):
            self.assertIn(f"  {job}:\n    needs: privacy", workflow)
        self.assertIn("types: [opened, synchronize, reopened, edited]", workflow)

    def test_invalid_range_fails_closed(self):
        self.assertEqual(self.run_guard(["--range", "missing", "HEAD"])[0], 2)


if __name__ == "__main__":
    unittest.main()
