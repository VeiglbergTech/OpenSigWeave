"""Independent publication gate: no real release, protected credentials or SMTP."""
import copy
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import adapter_package as pkg
from scripts import adapter_release as release


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.tag = "adapter-mailcow-rspamd-0.1.0-beta"
        self.sha = "a"*40
        self.facts = {"version": "0.1.0", "channel": "beta", "branch": "beta",
                      "revision": self.sha, "tests_run_id": 123, "security_run_id": 456}
        self.now = 1800000000
        self.receipt = {"schema_version": 1, "kind": "operator-reviewed-live-mailcow",
                        "release_id": self.tag, "source_commit": self.sha,
                        "tests_run_id": 123, "security_run_id": 456,
                        "accepted_at": self.now,
                        "profiles": [{"facts": dict(zip(pkg.PROFILE_FIELDS, (
                            "ubuntu", "24.04", "x86_64", "3.12.3", "255", "2.40.0",
                            "b"*40, "4.2.3", "2026.12-beta",
                        ))), "checks": {name: "pass" for name in release.REQUIRED_LIVE_CHECKS},
                            "evidence_sha256": "c"*64}]}

    def parse(self, receipt=None, pin=None):
        data = self.receipt if receipt is None else receipt
        raw = pkg.canonical(data)
        return release.acceptance_profiles(raw.decode(), pin or pkg.digest(raw), self.tag,
                                           self.facts, now=self.now)

    def test_exact_channel_mapping_and_order(self):
        self.assertEqual(release.parse_tag(self.tag), ("0.1.0", "beta", "beta"))
        self.assertEqual(release.parse_tag("adapter-mailcow-rspamd-1.0.0-stable")[2], "main")
        self.assertLess(release.sequence_for("1.9.9"), release.sequence_for("2.0.0"))
        for tag in ("2026.12-beta", "adapter-mailcow-rspamd-01.0.0-beta",
                    "adapter-mailcow-rspamd-1.0.0-alpha"):
            with self.assertRaises((release.GateError, pkg.PackageError)):
                release.parse_tag(tag)

    def test_production_receipt_must_match_engine_channel(self):
        self.receipt["profiles"][0]["facts"]["engine_version"] = "2026.12"
        with self.assertRaisesRegex(release.GateError, "CHANNEL_MISMATCH"):
            self.parse()

    def test_exact_reviewed_receipt(self):
        profiles, digest = self.parse()
        self.assertEqual(profiles[0]["evidence_commit"], self.sha)
        self.assertEqual(profiles[0]["evidence_run_id"], 123)
        self.assertEqual(digest, pkg.digest(pkg.canonical(self.receipt)))

    def test_mismatched_pin_commit_ci_expiry_and_incomplete_checks_rejected(self):
        with self.assertRaisesRegex(release.GateError, "DIGEST"):
            self.parse(pin="d"*64)
        for changes in ({"source_commit": "b"*40}, {"tests_run_id": 124},
                        {"accepted_at": self.now - release.MAX_ACCEPTANCE_AGE - 1},
                        {"kind": "synthetic-ci"}):
            with self.subTest(changes=changes):
                with self.assertRaises(release.GateError):
                    self.parse(dict(self.receipt, **changes))
        receipt = copy.deepcopy(self.receipt)
        receipt["profiles"][0]["checks"]["recipient_dkim"] = "skipped"
        with self.assertRaisesRegex(release.GateError, "INCOMPLETE"):
            self.parse(receipt)

    def test_protected_branch_dispatch_required(self):
        for event, branch in (("push", "beta"), ("workflow_dispatch", "dev"),
                              ("workflow_dispatch", "main"), ("pull_request", "beta")):
            with patch.dict(os.environ, {"GITHUB_REPOSITORY": pkg.REPOSITORY,
                 "GITHUB_EVENT_NAME": event, "GITHUB_REF": "refs/heads/" + branch,
                 "GITHUB_SHA": self.sha}), patch.object(release, "api") as api:
                with self.assertRaisesRegex(release.GateError, "DISPATCH"):
                    release.source_gate("fixture", self.tag, self.sha)
                api.assert_not_called()

    def test_matching_ci_run_requires_success_of_latest_attempt_and_required_jobs(self):
        run = {"head_sha": self.sha, "head_branch": "beta", "event": "push",
               "path": ".github/workflows/tests.yml", "id": 123, "run_attempt": 2,
               "status": "completed", "conclusion": "success"}
        with patch.object(release, "api", side_effect=[{"workflow_runs": [run]}, {"jobs": []}]):
            with self.assertRaisesRegex(release.GateError, "TEST_JOB"):
                release.exact_push_run("fixture", "tests.yml", "beta", self.sha)
        with patch.object(release, "api", return_value={"workflow_runs": [
                run, dict(run, id=124, conclusion="failure")]}):
            with self.assertRaisesRegex(release.GateError, "NOT_SUCCESSFUL"):
                release.exact_push_run("fixture", "tests.yml", "beta", self.sha)

    def test_wrong_sha_or_pr_ci_never_counts(self):
        for row in ({"head_sha": "b"*40, "head_branch": "beta", "event": "push"},
                    {"head_sha": self.sha, "head_branch": "beta", "event": "pull_request"}):
            with patch.object(release, "api", return_value={"workflow_runs": [row]}):
                with self.assertRaisesRegex(release.GateError, "CI_MISSING"):
                    release.exact_push_run("fixture", "tests.yml", "beta", self.sha)

    def test_existing_draft_or_newer_release_blocks_publication(self):
        for row in ({"tag_name": self.tag, "draft": True},
                    {"tag_name": "adapter-mailcow-rspamd-0.2.0-beta", "draft": False}):
            with patch.object(release, "release_rows", return_value=[row]):
                with self.assertRaises(release.GateError):
                    release.require_new_release("fixture", self.tag)
        with patch.object(release, "release_rows", return_value=[
                {"tag_name": "adapter-mailcow-rspamd-9.0.0-stable", "draft": False},
                {"tag_name": "2026.12-beta", "draft": False}]):
            release.require_new_release("fixture", self.tag)

    def test_draft_requires_all_exact_asset_digests(self):
        name = self.tag + ".manifest.json"
        payloads = {name: b"fixture"}
        asset = {"name": name, "state": "uploaded", "size": 7,
                 "digest": "sha256:" + pkg.digest(b"fixture")}
        with patch.object(release, "_draft", return_value={"prerelease": True, "assets": [asset]}):
            release.verify_draft("fixture", self.tag, "beta", payloads)
        with patch.object(release, "_draft", return_value={"prerelease": True, "assets": [
                dict(asset, digest="sha256:"+"f"*64)]}):
            with self.assertRaisesRegex(release.GateError, "DIGEST"):
                release.verify_draft("fixture", self.tag, "beta", payloads)

    def test_no_signing_without_environment_and_reviewed_receipt(self):
        with patch.object(release, "source_gate", return_value=self.facts), \
             patch.object(release, "require_new_release"), \
             patch.dict(os.environ, {"OSW_ADAPTER_RELEASE_ENABLED": "false"}), \
             patch.object(release, "_gh") as gh, patch.object(pkg, "sign_manifest") as signer:
            with self.assertRaisesRegex(release.GateError, "ENVIRONMENT"):
                release.publish("fixture", self.tag, self.sha, "a"*64, "b"*64)
            signer.assert_not_called()
            gh.assert_not_called()

    def test_existing_workflow_is_manual_and_signing_job_is_separate(self):
        source = (Path(__file__).resolve().parents[1] / ".github/workflows/release.yml").read_text()
        verify = source.split("  verify_adapter:\n", 1)[1].split("  publish_adapter:\n", 1)[0]
        publish = source.split("  publish_adapter:\n", 1)[1]
        self.assertIn("github.event_name == 'workflow_dispatch'", verify)
        self.assertIn("github.event_name == 'workflow_dispatch'", publish)
        self.assertNotIn("secrets.", verify)
        self.assertIn("environment: adapter-release", publish)
        self.assertIn("needs: verify_adapter", publish)
        self.assertIn("secrets.OSW_ADAPTER_SIGNING_KEY", publish)
        self.assertIn("actions: read", publish)
        self.assertIn("contents: read", verify)


if __name__ == "__main__":
    unittest.main()
