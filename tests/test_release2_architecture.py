"""Release-2 architecture and repository-policy regression checks.

Offline/source checks only: no Docker daemon, Mailcow, SMTP, or network access.
These safeguards do not claim that end-to-end mail acceptance has passed.
"""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


class Release2ArchitectureTests(unittest.TestCase):
    def test_mailcow_managed_install_does_not_deploy_second_mailflow(self):
        installer = read("adapters/mailcow/mailcow_setup.py")
        self.assertIn('parser.add_argument("action", choices=', installer)
        for action in ("prepare", "activate", "status", "sync", "rollback",
                       "rollback-update", "recover", "diff"):
            with self.subTest(action=action):
                self.assertIn('"' + action + '"', installer)
        self.assertIn("opensigweave_domain_policy.lua", installer)
        for token in ("opensigweave_submission_gate", "opensigweave_submission_milter",
                      "prepare-full", "activate-full", "rollback-all"):
            with self.subTest(token=token):
                self.assertNotIn(token, installer)
        for path in ("compose.yaml", "compose.build.yaml", "osw.sh", "deploy/legacy/install.sh", "deploy/legacy/update.sh"):
            with self.subTest(path=path):
                data = read(path)
                self.assertNotIn("opensigweave_submission_gate", data)
                self.assertNotIn("opensigweave_submission_milter", data)

    def test_experimental_research_still_exists_without_mailcow_requirement(self):
        self.assertTrue((ROOT / "scripts/opensigweave_submission_gate.py").is_file())
        self.assertTrue((ROOT / "scripts/opensigweave_submission_milter.py").is_file())
        docs = read("docs/MAIL_ADAPTER_ARCHITECTURE.md")
        self.assertIn("No mandatory second enforcement plane", docs)
        self.assertIn("Accepted residual risk", docs)
        self.assertIn("inbound port 25", docs.lower())
        self.assertNotIn("proof Milter required by issue #14",
                         read("docs/MAILCOW_RSPAMD_INTEGRATION.md"))
        mail_matrix = read("docs/MAIL_USAGE_ACCEPTANCE_MATRIX.md")
        self.assertIn("accepted residual risk", mail_matrix.lower())
        self.assertNotIn("why the second independent\nMilter is required", mail_matrix)

    def test_systemmail_scope_does_not_disable_authentication(self):
        lua = read("adapters/mailcow/rspamd/opensigweave.lua")
        self.assertIn("task:get_user()", lua)
        self.assertIn('type(user) ~= "string" or user == ""', lua)
        docs = read("docs/MAIL_ADAPTER_ARCHITECTURE.md")
        self.assertIn("system-generated emails", docs)
        self.assertIn("isolated real-Mailcow acceptance remains unproven", docs)
        policy = read("docs/MAILCOW_SYSTEM_MAILS.md")
        self.assertIn("**Not a live Mailcow acceptance.**", policy)
        self.assertIn("SMTP AUTH", policy)
        self.assertIn("DSN/bounce/MDN", policy)
        self.assertIn("Watchdog outage notice", policy)
        self.assertIn("No row above represents a verified live signing result", policy)
        self.assertIn("system_mail_skip_reason", lua)

    def test_auto_beta_manual_main_branch_policy(self):
        beta = read(".github/workflows/auto-promote-beta.yml")
        # The protected-main promotion gate was consolidated into tests.yml.
        # Keep checking its actual job rather than a removed workflow file.
        tests_workflow = read(".github/workflows/tests.yml")
        self.assertIn("  pull_request:", tests_workflow)
        self.assertIn("\n  promotion-policy:\n", tests_workflow)
        promotion = tests_workflow.split("\n  promotion-policy:\n", 1)[1]
        policy = read("docs/BRANCH_STRATEGY.md")
        self.assertIn("branches: [dev]", beta)
        self.assertIn("[no-beta-promotion]", beta)
        self.assertIn("actions/create-github-app-token@", beta)
        self.assertIn(
            "github.event_name == 'pull_request' && github.base_ref == 'main'",
            promotion,
        )
        self.assertIn("ref: main", promotion)
        self.assertIn("python3 -m scripts.verify_promotion", promotion)
        self.assertIn("permissions:\n      contents: read\n      actions: read", promotion)
        self.assertNotIn("ref: dev", promotion)
        self.assertNotIn("secrets.", promotion)
        self.assertNotIn("branches: [beta]", promotion)
        self.assertIn("Only the scoped GitHub App", policy)
        self.assertIn("Manual, explicitly approved PR", policy)
        self.assertNotIn("PR only, source at latest `dev` tip", policy)
        self.assertNotIn("PR `dev -> beta`", policy)
        self.assertIn("only by verified automatic non-forced fast-forward",
                      read("docs/CI_ARCHITECTURE.md"))

    def test_wal_live_acceptance_gates_stable_and_issue_closure_not_dev_or_beta(self):
        trust = read("docs/MAILCOW_ACL_TRUST_BOUNDARY.md")
        runbook = read("docs/MAILCOW_SETUP_ACCEPTANCE.md")
        lifecycle = read("docs/MAILCOW_SHELL_LIFECYCLE.md")

        self.assertIn(
            "required before Stable promotion and before closing Issue #66",
            trust,
        )
        self.assertIn(
            "does not gate Dev integration or normal CI-gated Beta promotion",
            trust,
        )
        self.assertIn(
            "not required before merging into `dev` or normal exact-CI-gated promotion from `dev` to `beta`",
            runbook,
        )
        self.assertIn(
            "the live acceptance does not gate merge to `dev` or normal CI-gated promotion from `dev` to `beta`",
            lifecycle,
        )

    def test_contract_is_internal_and_change_matrix_is_available(self):
        self.assertIn("internal to OpenSigWeave for Release 2", read("docs/ADAPTERS.md"))
        self.assertIn("internal contract", read("docs/MAIL_ADAPTER_ARCHITECTURE.md"))
        self.assertIn("Old assumption / gap",
                      read("docs/RELEASE_2_ARCHITECTURE_DECISIONS.md"))
        self.assertIn("RELEASE_2_ARCHITECTURE_DECISIONS.md",
                      read("docs/IMPLEMENTATION_PROGRESS.md"))


if __name__ == "__main__":
    unittest.main()
