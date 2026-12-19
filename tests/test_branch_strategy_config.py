"""Regression checks for repository-encoded branch strategy.

These checks validate files in git, not the GitHub-hosted rulesets.
Repository administrators still need to enable branch protection in GitHub.
"""

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
EXPECTED_BRANCHES = ["dev", "beta", "main"]


def _target_branches(path: Path, event: str) -> list[str]:
    content = path.read_text(encoding="utf-8")
    match = re.search(
        rf"(?m)^  {re.escape(event)}:\n    branches: \[([^\n]+)\]",
        content,
    )
    if match is None:
        raise AssertionError(f"{path.name} missing {event} branch trigger")
    return re.findall(r"\b(?:dev|beta|main)\b", match.group(1))


class BranchStrategyConfigurationTests(unittest.TestCase):
    def test_regular_and_security_ci_cover_all_managed_branches(self):
        for filename in ("tests.yml", "security.yml"):
            for event in ("push", "pull_request"):
                with self.subTest(filename=filename, event=event):
                    self.assertEqual(
                        _target_branches(WORKFLOWS / filename, event),
                        EXPECTED_BRANCHES,
                    )

    def test_dependabot_only_targets_dev(self):
        content = (ROOT / ".github" / "dependabot.yml").read_text(
            encoding="utf-8"
        )
        ecosystems = re.findall(r"(?m)^  - package-ecosystem:\s+(\S+)", content)
        targets = re.findall(r"(?m)^\s+target-branch:\s+(\S+)", content)
        # Keep coverage coupled to configured ecosystems, not a hardcoded
        # count; new package managers must also target dev exclusively.
        self.assertTrue(ecosystems, "Dependabot must track at least one ecosystem")
        self.assertEqual(len(targets), len(ecosystems),
                         "Every Dependabot ecosystem must declare its target branch")
        self.assertEqual(targets, ["dev"] * len(ecosystems))

    def test_promotion_gate_has_no_automated_release(self):
        content = (WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
        self.assertIn("  pull_request:", content)
        gate = content.split("  promotion-policy:\n", 1)[1]
        self.assertIn("github.event_name == 'pull_request'", gate)
        self.assertIn("github.base_ref == 'main'", gate)
        self.assertIn("      actions: read", gate)
        # Execute only the verifier from protected main, never PR/dev code.
        self.assertRegex(gate, r"(?m)^\s+ref: main\b")
        self.assertNotRegex(gate, r"(?m)^\s+ref: dev\b")
        self.assertIn("TARGET_BRANCH", gate)
        self.assertIn("SOURCE_BRANCH", gate)
        self.assertIn("SOURCE_REPOSITORY", gate)
        self.assertIn("python3 -m scripts.verify_promotion", gate)
        self.assertNotIn("secrets.", gate)
        self.assertTrue((ROOT / "scripts" / "verify_promotion.py").is_file())
        self.assertNotIn("workflow_run:", content)
        self.assertNotIn("  release:", content)

    def test_beta_promotion_is_fast_forward_not_pr_merge(self):
        script = (ROOT / "scripts" / "auto_promote_beta.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"force": False', script)
        self.assertIn('"PATCH"', script)
        self.assertNotIn('"merge_method"', script)
        self.assertNotIn('pulls/{pr', script)

    def test_beta_promotion_uses_scoped_github_app_token(self):
        workflow = (WORKFLOWS / "auto-promote-beta.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("actions/create-github-app-token@", workflow)
        self.assertIn("CI_PROMOTION_APP_ID", workflow)
        self.assertIn("CI_PROMOTION_APP_PRIVATE_KEY", workflow)
        self.assertIn('GH_TOKEN: ${{ steps.app-token.outputs.token }}', workflow)
        self.assertIn("permission-contents: write", workflow)
        self.assertIn("permission-actions: read", workflow)
        self.assertIn("permissions:\n  contents: read\n  actions: read", workflow)
        self.assertNotIn("pull-requests: write", workflow)

    def test_postfix_compatibility_checks_are_path_filtered(self):
        content = (WORKFLOWS / "postfix-milter-compat.yml").read_text(
            encoding="utf-8"
        )
        for event in ("push", "pull_request"):
            with self.subTest(event=event):
                self.assertEqual(
                    _target_branches(WORKFLOWS / "postfix-milter-compat.yml", event),
                    EXPECTED_BRANCHES,
                )
        # Dev pushes always create a cumulative-scope job, while untrusted
        # pull requests retain the narrow source-file filter.
        push = content.split("  push:", 1)[1].split("  pull_request:", 1)[0]
        self.assertNotIn("    paths:", push)
        self.assertEqual(content.count("    paths:"), 1)
        self.assertIn("scripts.ci_scope postfix", content)
        self.assertIn("needs.scope.outputs.required == 'true'", content)

    def test_untrusted_pr_workflows_cannot_receive_promotion_secrets_or_host_runners(self):
        for name in ("tests.yml", "security.yml", "postfix-milter-compat.yml"):
            with self.subTest(name=name):
                source = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertIn("  pull_request:", source)
                self.assertNotIn("pull_request_target:", source)
                self.assertNotIn("secrets.CI_PROMOTION_APP_PRIVATE_KEY", source)
                self.assertNotIn("secrets.CI_PROMOTION_APP_ID", source)
                self.assertNotIn("self-hosted", source)
        promotion = (WORKFLOWS / "auto-promote-beta.yml").read_text(
            encoding="utf-8")
        self.assertNotIn("  pull_request:", promotion)
        self.assertNotIn("pull_request_target:", promotion)
        self.assertIn("branches: [dev]", promotion)

    def test_eight_workflows_and_diagnostics_are_scoped(self):
        workflow_files = sorted(WORKFLOWS.glob("*.yml"))
        self.assertEqual(len(workflow_files), 8)
        self.assertEqual({p.name for p in workflow_files}, {
            "tests.yml", "security.yml", "postfix-milter-compat.yml",
            "backend-benchmark.yml", "auto-promote-beta.yml",
            "diagnostics.yml", "release.yml", "documentation-screenshots.yml",
        })
        screenshots = (WORKFLOWS / "documentation-screenshots.yml").read_text(encoding="utf-8")
        self.assertIn("on:\n  workflow_dispatch:\n", screenshots)
        self.assertNotRegex(screenshots, r"(?m)^  (push|pull_request|schedule|workflow_run):")
        self.assertNotIn("timeout-minutes:", screenshots)
        source = (WORKFLOWS / "diagnostics.yml").read_text(encoding="utf-8")
        self.assertIn("  workflow_dispatch:", source)
        self.assertIn("  push:\n    branches: [dev]\n    paths:", source)
        self.assertIn("if: github.event_name == 'push' ||", source)
        for task in ("rspamd-load", "engine", "web", "mime", "signature"):
            self.assertIn("inputs.task == '" + task + "'", source)
        self.assertNotIn("inputs.task == 'vue'", source)
        self.assertNotIn("experiments/vue3-admin", source)
        self.assertIn("scripts/verify_rspamd_phase06_integrity.py", source)
        self.assertIn("github.ref == 'refs/heads/dev'", source)

    def test_dev_publishing_workflow_is_not_pr_triggered_and_uses_approval_environment(self):
        source = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn("  pull_request:", source)
        self.assertNotIn("self-hosted", source)
        image = source.split("  verify:\n", 1)[1].split("  verify_installer:\n", 1)[0]
        self.assertIn("environment: ghcr-release", image)
        self.assertIn("ref: main", image)
        self.assertIn("github.event_name == 'push'", image)


if __name__ == "__main__":
    unittest.main()
