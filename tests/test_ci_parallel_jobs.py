"""Guard the fast, parallel CI layout without weakening release gates."""

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "tests.yml"


class ParallelCIContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = CI.read_text(encoding="utf-8")
        cls.jobs = cls.workflow.split("\njobs:\n", 1)[1]

    def _job(self, name):
        key = f"  {name}:\n"
        self.assertIn(key, self.jobs)
        tail = self.jobs.split(key, 1)[1]
        import re
        next_job = re.search(r"(?m)^  [a-z][a-z0-9_-]*:\n", tail)
        return tail[:next_job.start()] if next_job else tail

    def test_tests_remain_parallel_and_exact_sha_evidence_is_barriered(self):
        unit = self._job("unit")
        browser = self._job("browser_e2e")
        backup = self._job("release_backup")
        self.assertIn("python -m unittest discover -s tests -v", unit)
        self.assertIn("Test PostgreSQL schema migrations", unit)
        self.assertIn("sudo apt-get install -y age", unit)
        self.assertIn("LOCAL_ADMIN_PASSWORD_HASH=", unit)
        self.assertIn("Test SQLite schema migrations", unit)
        self.assertIn("luac5.1 -p adapters/mailcow/rspamd/opensigweave.lua", unit)
        self.assertIn("node tests/browser_smoke.cjs", browser)
        self.assertIn("docker compose up -d --build --wait", browser)
        self.assertIn("tests/release_package_docker_smoke.py", backup)
        self.assertIn("tests/application_backup_recovery_e2e.sh", backup)
        self.assertIn("Test in-container encrypted backup and isolated staging recovery", backup)
        self.assertNotIn("tests/docker_backup_restore_e2e.sh", backup)
        self.assertNotIn("Free application ports before isolated backup/restore test", backup)
        evidence = self._job("quality_evidence")
        self.assertIn(
            "needs: [unit, browser_e2e, release_backup, native_https]",
            evidence,
        )
        self.assertIn("if: success()", evidence)
        self.assertIn("scripts.validate_release2_coverage", evidence)
        self.assertIn("Upload Release-2 test-stage quality evidence", evidence)
        self.assertNotIn("Emit exact-SHA test-stage coverage evidence", unit)

    def test_chromium_is_hosted_not_a_large_remote_container(self):
        browser = self._job("browser_e2e")
        self.assertIn("playwright@1.65.2", browser)
        self.assertIn("playwright install --with-deps --only-shell chromium", browser)
        self.assertIn('BROWSER_TEST_NORMAL_USER_SESSION="$normal_user_session"', browser)
        self.assertIn('BROWSER_TEST_RESTRICTED_USER_SESSION="$restricted_user_session"', browser)
        self.assertIn("timeout --signal=TERM --kill-after=30s 12m node tests/browser_smoke.cjs", browser)
        self.assertNotIn("mcr.microsoft.com/playwright:", self.workflow)
        self.assertNotIn("--network host", browser)
        self.assertIn("if: always()", browser)
        self.assertIn("Upload UI theme and modal screenshots", browser)

    def test_trusted_main_and_release_workflows_unchanged(self):
        gate = self._job("promotion-policy")
        self.assertIn("github.base_ref == 'main'", gate)
        self.assertIn("ref: main", gate)
        self.assertIn("python3 -m scripts.verify_promotion", gate)
        self.assertIn("contents: read", gate)
        self.assertIn("actions: read", gate)
        self.assertNotIn("secrets.", gate)
        workflows = {p.name for p in CI.parent.glob("*.yml")}
        self.assertEqual(workflows - {"documentation-screenshots.yml"}, {
            "tests.yml", "security.yml", "postfix-milter-compat.yml",
            "backend-benchmark.yml", "auto-promote-beta.yml",
            "diagnostics.yml", "release.yml",
        })
        self.assertIn("documentation-screenshots.yml", workflows)
        manual = (CI.parent / "documentation-screenshots.yml").read_text(encoding="utf-8")
        self.assertIn("on:\n  workflow_dispatch:\n", manual)
        self.assertNotRegex(manual, r"(?m)^  (push|pull_request|schedule|workflow_run):")


if __name__ == "__main__":
    unittest.main()
