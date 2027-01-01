"""Regression tests for the publication privacy guard; synthetic data only."""
import base64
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
        Path(".git/osw-privacy-denylist").chmod(0o600)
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
        self.assertTrue(os.access(ROOT / "scripts/git-hooks/pre-push", os.X_OK))
        self.assertNotIn("secrets.", gate)
        for job in ("unit", "browser_e2e", "release_backup", "native_https", "promotion-policy"):
            self.assertIn(f"  {job}:\n    needs: privacy", workflow)
        self.assertIn("types: [opened, synchronize, reopened, edited]", workflow)


    def test_contextual_custom_fqdn_usernames_and_addresses(self):
        domain = ".".join(("edge", "division", "customzone", "test"))
        for candidate in (
            "hostname=" + domain,
            "fqdn: " + domain,
            "server: " + domain,
            "username=" + self.account,
            "ssh_user=" + self.account,
            "ip_address=" + ".".join(("8", "8", "4", "4")),
            "host=[" + ":".join(("fd42", "", "9")) + "]",
            "https://[" + ":".join(("fe80", "", "abcd")) + "]/status",
        ):
            with self.subTest(kind=candidate.split("=", 1)[0].split(":", 1)[0]):
                self.assertEqual(self.run_guard(["--text"], candidate)[0], 1)
        for example in ("host=example.com", "username=runner",
                        "host=example.test", "ip_address=192.0.2.10"):
            with self.subTest(allowed=example):
                self.assertEqual(self.run_guard(["--text"], example)[0], 0)

    def test_wrapped_and_encoded_evidence(self):
        for candidate in (
            "hostname:\n  " + self.fqdn,
            "host=" + self.fqdn[:5] + "\n" + self.fqdn[5:],
            "url=https://mail.\n" + self.fqdn.split(".", 1)[1],
            self.fqdn.replace(".", "%2e"),
            self.fqdn.replace(".", "&#46;"),
            self.fqdn[0].replace("m", r"\u006d") + self.fqdn[1:],
            "base64:" + base64.b64encode(self.fqdn.encode()).decode(),
            "data:text/plain;base64," + base64.b64encode(self.address.encode()).decode(),
        ):
            with self.subTest(encoding=type(candidate).__name__):
                self.assertEqual(self.run_guard(["--text"], candidate)[0], 1)

    def test_denylist_requires_private_regular_file(self):
        path = Path(".git/osw-privacy-denylist")
        path.write_text(self.account)
        path.chmod(0o644)
        if os.name == "posix":
            self.assertEqual(self.run_guard(["--text"], "safe")[0], 2)
        path.chmod(0o600)
        self.assertEqual(self.run_guard(["--text"], self.account)[0], 1)
        path.unlink()
        path.symlink_to(Path(self.temp.name) / "missing-target")
        self.assertEqual(self.run_guard(["--text"], "safe")[0], 2)

    def test_renamed_files_and_binary_content_are_not_silent(self):
        Path("before.txt").write_text(self.inventory + "\n")
        self.commit("Historic fixture")
        Path("before.txt").rename("after.txt")
        self.git("add", "-A")
        self.assertEqual(self.run_guard(["--staged"])[0], 1)
        self.git("reset", "--hard", "-q")
        Path("attachment.bin").write_bytes(bytes((0, 1, 2, 255)))
        self.git("add", "attachment.bin")
        rc, output = self.run_guard(["--staged"])
        self.assertEqual(rc, 1)
        self.assertIn("unscannable-binary", output)

    def test_merge_commit_includes_side_branch_history(self):
        self.git("checkout", "-qb", "side-test", self.base)
        Path("side.txt").write_text(self.inventory)
        self.commit("Side change")
        self.git("checkout", "-qb", "review-test", self.base)
        Path("review.txt").write_text("safe")
        self.commit("Review change")
        self.git("merge", "-q", "--no-ff", "-m", "Merge side", "side-test")
        head = self.git("rev-parse", "HEAD").strip()
        self.assertEqual(self.run_guard(["--range", self.base, head])[0], 1)

    def test_actual_rebased_dev_history_and_push_event(self):
        # The original PR commit IDs changed on rebase into dev.
        before = "6d3eb15eee5626330a99afda2b8a2ed447fa1448"
        after = "d3173621fb79d4f2bf440bd9be86faf74fe57bde"
        for sha in (before, after):
            if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e",
                               sha + "^{commit}"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode:
                self.skipTest("The historical dev commits are not in this checkout")

        event_path = Path("post_merge_event.json").resolve()
        event_path.write_text(json.dumps({
            "ref": "refs/heads/dev", "before": before, "after": after,
        }))
        workdir = Path.cwd()
        try:
            os.chdir(ROOT)
            self.assertEqual(self.run_guard(["--range", before, after])[0], 0)
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push",
                                        "GITHUB_EVENT_PATH": str(event_path)}):
                self.assertEqual(self.run_guard(["--event"])[0], 0)
        finally:
            os.chdir(workdir)

    def test_code_expressions_are_not_host_or_account_fields(self):
        for expression in (
            'host = host.casefold().rstrip(".")',
            'self.account = "sample" + "operator"',
        ):
            self.assertEqual(self.run_guard(["--text"], expression)[0], 0)

    def test_historical_fixture_exemption_is_exact_path_and_content(self):
        line = '"host=[' + "fd42" + (":" * 2) + "9]" + '",'
        path = "tests/test_privacy_check.py"
        self.assertTrue(guard.is_historical_synthetic_fixture(path, line))
        self.assertFalse(guard.is_historical_synthetic_fixture(
            "tests/other.py", line))
        self.assertFalse(guard.is_historical_synthetic_fixture(
            path, line.replace("9]", "8]")))
        # An approved Git-diff fixture never bypasses publication-text checks.
        self.assertEqual(self.run_guard(["--text"], line)[0], 1)
        fixture_path = Path(path)
        fixture_path.parent.mkdir()
        fixture_path.write_text(line + "\n")
        self.git("add", str(fixture_path))
        self.assertEqual(self.run_guard(["--staged"])[0], 1)

    def test_historical_fixture_suppresses_only_its_ip_match(self):
        line = '"ip_address=' + ".".join(("8", "8", "4", "4")) + '",'
        neighbor = '"ip_address=' + ".".join(("8", "8", "4", "5")) + '",'
        path = "tests/test_privacy_check.py"
        self.assertTrue(guard.is_historical_synthetic_fixture(path, line))
        self.assertEqual(len(guard.approved_fixture_ip_spans(path, line, True)), 1)

        scanner = guard.Guard(())
        scanner.scan(line + "\n" + neighbor, "added-line",
                     historical=True, path=path)
        self.assertEqual(scanner.findings[("added-line", "ip-address")], 1)

        fixture_ip = ".".join(("8", "8", "4", "4"))
        scanner = guard.Guard((fixture_ip,))
        scanner.scan(line, "added-line", historical=True, path=path)
        self.assertEqual(scanner.findings[("added-line", "private-denylist")], 1)
        self.assertNotIn(("added-line", "ip-address"), scanner.findings)

    def test_denylist_still_scans_joined_and_decoded_historical_views(self):
        line = '"ip_address=' + ".".join(("8", "8", "4", "4")) + '",'
        fixture_ip = ".".join(("8", "8", "4", "4"))
        path = "tests/test_privacy_check.py"
        self.assertTrue(guard.is_historical_synthetic_fixture(path, line))

        suffix = "." + "inter" + "nal"
        joined_entry = fixture_ip + '\",' + suffix
        scanner = guard.Guard((joined_entry,))
        scanner.scan(line + "\n" + suffix, "added-line",
                     historical=True, path=path)
        self.assertEqual(scanner.findings[("added-line", "private-denylist")], 1)
        self.assertNotIn(("added-line", "ip-address"), scanner.findings)

        encoded = base64.b64encode(fixture_ip.encode()).decode()
        scanner = guard.Guard((fixture_ip,))
        scanner.scan(line + "\ndata:text/plain;base64," + encoded, "added-line",
                     historical=True, path=path)
        self.assertGreaterEqual(scanner.findings[("added-line", "private-denylist")], 2)
        self.assertNotIn(("added-line", "ip-address"), scanner.findings)

    def test_real_git_rebase_and_post_merge_push_event(self):
        fixture_line = '"ip_address=' + ".".join(("8", "8", "4", "4")) + '",'
        fixture_path = Path("tests/test_privacy_check.py")
        fixture_path.parent.mkdir()
        self.git("checkout", "-qb", "fixture", self.base)
        fixture_path.write_text(fixture_line + "\n")
        original = self.commit("Introduce vetted synthetic fixture")

        self.git("checkout", "-qb", "upstream", self.base)
        Path("baseline.txt").write_text("safe baseline\n")
        before = self.commit("Upstream baseline")
        self.git("checkout", "-q", "fixture")
        self.git("rebase", "-q", "upstream")
        after = self.git("rev-parse", "HEAD").strip()
        self.assertNotEqual(original, after)
        # Both each replayed commit and the cumulative net diff must pass.
        self.assertEqual(self.run_guard(["--range", before, after])[0], 0)

        event_path = Path("event.json").resolve()
        event = {"ref": "refs/heads/dev", "before": before, "after": after}
        event_path.write_text(json.dumps(event))
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push",
                                    "GITHUB_EVENT_PATH": str(event_path)}):
            self.assertEqual(self.run_guard(["--event"])[0], 0)

        self.git("update-ref", "refs/remotes/origin/dev", before)
        pre_push = f"refs/heads/fixture {after} refs/heads/dev {before}\n"
        self.assertEqual(self.run_guard(["--pre-push", "origin"], pre_push)[0], 0)

        denylist = Path(".git/osw-privacy-denylist")
        denylist.write_text(".".join(("8", "8", "4", "4")) + "\n")
        denylist.chmod(0o600)
        rc, output = self.run_guard(["--range", before, after])
        self.assertEqual(rc, 1)
        self.assertIn("private-denylist", output)
        self.assertNotIn("ip-address", output)
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push",
                                    "GITHUB_EVENT_PATH": str(event_path)}):
            rc, output = self.run_guard(["--event"])
        self.assertEqual(rc, 1)
        self.assertIn("private-denylist", output)
        self.assertNotIn("ip-address", output)
        rc, output = self.run_guard(["--pre-push", "origin"], pre_push)
        self.assertEqual(rc, 1)
        self.assertIn("private-denylist", output)
        self.assertNotIn("ip-address", output)
        denylist.unlink()

        # A nearby but unreviewed IP must still be rejected after the rebase.
        unapproved = '"ip_address=' + ".".join(("8", "8", "4", "5")) + '",'
        fixture_path.write_text(fixture_line + "\n" + unapproved + "\n")
        changed = self.commit("Introduce different synthetic IP")
        self.assertEqual(self.run_guard(["--range", after, changed])[0], 1)
        event.update({"before": after, "after": changed})
        event_path.write_text(json.dumps(event))
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push",
                                    "GITHUB_EVENT_PATH": str(event_path)}):
            self.assertEqual(self.run_guard(["--event"])[0], 1)

        # The same known line must not be exempt outside its exact source path.
        Path("unrelated.py").write_text(fixture_line + "\n")
        changed_again = self.commit("Different file with the same line")
        self.assertEqual(self.run_guard(["--range", changed, changed_again])[0], 1)

    def test_undecodable_git_output_fails_closed_without_echo(self):
        with patch.object(guard.subprocess, "check_output", return_value=b"\xff"):
            rc, output = self.run_guard(["--text"], "safe")
        self.assertEqual(rc, 2)
        self.assertIn("publication blocked", output)

    def test_invalid_range_fails_closed(self):
        self.assertEqual(self.run_guard(["--range", "missing", "HEAD"])[0], 2)


if __name__ == "__main__":
    unittest.main()
