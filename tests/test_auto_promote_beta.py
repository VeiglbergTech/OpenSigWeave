"""Regression tests for the fail-closed dev -> beta promotion gate."""
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.auto_promote_beta import (
    POSTFIX_WORKFLOW,
    BACKEND_WORKFLOW,
    api,
    SECURITY_WORKFLOW,
    TESTS_WORKFLOW,
    expected_sha,
    changed_files,
    verify_required_jobs,
    promote,
    requires_postfix,
    requires_backend_benchmark,
    wait_for_ci,
    workflow_state,
)


def ci_run(path, *, sha="a" * 40, conclusion="success", run_id=41):
    return {"path": path, "head_sha": sha, "head_branch": "dev",
            "event": "push", "status": "completed", "conclusion": conclusion,
            "id": run_id}


class AutoPromotionPolicyTests(unittest.TestCase):
    def test_both_required_workflows_must_succeed(self):
        runs = [
            {"path": TESTS_WORKFLOW, "status": "completed", "conclusion": "success"},
            {"path": SECURITY_WORKFLOW, "status": "completed", "conclusion": "success"},
        ]
        self.assertEqual(workflow_state(runs, TESTS_WORKFLOW), "success")
        self.assertEqual(workflow_state(runs, SECURITY_WORKFLOW), "success")
        self.assertEqual(workflow_state(runs, POSTFIX_WORKFLOW), "pending")

    def test_missing_or_running_checks_cannot_pass(self):
        self.assertEqual(workflow_state([], TESTS_WORKFLOW), "pending")
        runs = [{"path": TESTS_WORKFLOW, "status": "in_progress", "conclusion": None}]
        self.assertEqual(workflow_state(runs, TESTS_WORKFLOW), "pending")

    def test_failure_and_cancelled_checks_block_promotion(self):
        for conclusion in ("failure", "cancelled", "timed_out", "skipped"):
            with self.subTest(conclusion=conclusion):
                runs = [{"path": SECURITY_WORKFLOW, "status": "completed", "conclusion": conclusion}]
                self.assertEqual(workflow_state(runs, SECURITY_WORKFLOW), "failed")

    def test_mixed_attempt_results_fail_closed(self):
        runs = [
            {"path": TESTS_WORKFLOW, "status": "completed", "conclusion": "success"},
            {"path": TESTS_WORKFLOW, "status": "completed", "conclusion": "failure"},
        ]
        self.assertEqual(workflow_state(runs, TESTS_WORKFLOW), "failed")

    def test_postfix_required_only_for_relevant_files(self):
        self.assertTrue(requires_postfix(["adapters/postfix/milter.py"]))
        self.assertTrue(requires_postfix(["adapters/postfix_milter.py"]))
        self.assertTrue(requires_postfix([".github/workflows/postfix-milter-compat.yml"]))
        self.assertFalse(requires_postfix(["templates/index.html", "README.md"]))

    def test_backend_benchmark_gate_matches_workflow_paths(self):
        for path in ("main.py", "database.py", "models.py",
                     "core/group_selection_repository.py", "identity/cache.py",
                     "src/signature_catalog.py", "src/backup_engine.py",
                     "scripts/benchmark_admin_backend.py",
                     "scripts/auto_promote_beta.py", "tests/test_auto_promote_beta.py",
                     "docs/BACKEND_PERFORMANCE.md", BACKEND_WORKFLOW):
            with self.subTest(path=path):
                self.assertTrue(requires_backend_benchmark([path]))
        self.assertFalse(requires_backend_benchmark(["README.md", "templates/index.html"]))

    def test_backend_benchmark_failure_blocks_beta_promotion(self):
        sha = "a" * 40
        runs = [ci_run(TESTS_WORKFLOW), ci_run(SECURITY_WORKFLOW),
                ci_run(BACKEND_WORKFLOW, conclusion="failure")]
        with patch("scripts.auto_promote_beta.branch_sha", return_value=sha), \
             patch("scripts.auto_promote_beta.api", return_value={"workflow_runs": runs}):
            with self.assertRaisesRegex(RuntimeError, "CI failed"):
                wait_for_ci("VeiglbergTech/OpenSigWeave", sha,
                            postfix_expected=False, backend_expected=True)

    def test_backend_benchmark_success_enables_verified_promotion(self):
        sha = "a" * 40
        runs = [ci_run(path) for path in
                (TESTS_WORKFLOW, SECURITY_WORKFLOW, BACKEND_WORKFLOW)]
        def remote(method, endpoint, fields=None):
            if "/jobs?" in endpoint:
                return {"jobs": [{"name": "benchmark", "status": "completed",
                                  "conclusion": "success"}], "total_count": 1}
            return {"workflow_runs": runs}
        with patch("scripts.auto_promote_beta.branch_sha", return_value=sha), \
             patch("scripts.auto_promote_beta.api", side_effect=remote):
            self.assertTrue(wait_for_ci("VeiglbergTech/OpenSigWeave", sha,
                                        postfix_expected=False, backend_expected=True))

    def test_cumulative_beta_diff_includes_earlier_unpromoted_identity_change(self):
        old, sha = "b" * 40, "a" * 40
        compared = {"status": "ahead", "behind_by": 0, "ahead_by": 3,
                    "merge_base_commit": {"sha": old},
                    "files": [{"filename": "identity/registry.py", "status": "modified"},
                              {"filename": "docs/SECURITY.md", "status": "modified"}]}
        with patch("scripts.auto_promote_beta.api", return_value=compared) as api:
            paths = changed_files("VeiglbergTech/OpenSigWeave", old, sha)
        self.assertTrue(requires_backend_benchmark(paths))
        self.assertFalse(requires_postfix(paths))
        api.assert_called_once_with("GET",
                f"repos/VeiglbergTech/OpenSigWeave/compare/{old}...{sha}")

    def test_cumulative_rename_of_relevant_postfix_source_triggers_tests(self):
        old, sha = "b" * 40, "a" * 40
        compared = {"status": "ahead", "behind_by": 0, "ahead_by": 2,
                    "merge_base_commit": {"sha": old},
                    "files": [{"filename": "docs/archive.md",
                               "previous_filename": "adapters/postfix/milter.py",
                               "status": "renamed"}]}
        with patch("scripts.auto_promote_beta.api", return_value=compared):
            paths = changed_files("VeiglbergTech/OpenSigWeave", old, sha)
        self.assertTrue(requires_postfix(paths))

    def test_diverged_truncated_or_malformed_cumulative_delta_blocks(self):
        old, sha = "b" * 40, "a" * 40
        valid = {"status": "ahead", "behind_by": 0, "ahead_by": 5,
                 "merge_base_commit": {"sha": old},
                 "files": [{"filename": "README.md", "status": "modified"}]}
        for broken in (
            {**valid, "behind_by": 1},
            {**valid, "merge_base_commit": {"sha": sha}},
            {**valid, "status": "diverged"},
            {**valid, "ahead_by": 0},
            {**valid, "files": None},
            {**valid, "files": [{"filename": f"file-{i}.txt"} for i in range(300)]},
            {**valid, "files": [{"filename": 4}]},
            {**valid, "files": [{"filename": "new", "status": "renamed"}]},
        ):
            with self.subTest(broken=str(broken)[:70]), \
                 patch("scripts.auto_promote_beta.api", return_value=broken), \
                 self.assertRaises(RuntimeError):
                changed_files("VeiglbergTech/OpenSigWeave", old, sha)

    def test_exact_sha_and_push_provenance_required(self):
        sha = "a" * 40
        for wrong in (
            {"head_sha": "b" * 40},
            {"head_branch": "beta"},
            {"event": "workflow_dispatch"},
            {"head_branch": None},
        ):
            with self.subTest(wrong=wrong):
                row = {**ci_run(TESTS_WORKFLOW), **wrong}
                self.assertEqual(workflow_state([row], TESTS_WORKFLOW, sha), "pending")

    def test_green_workflow_with_skipped_required_job_cannot_pass(self):
        sha = "a" * 40
        runs = [ci_run(path) for path in
                (TESTS_WORKFLOW, SECURITY_WORKFLOW, BACKEND_WORKFLOW)]
        def remote(method, endpoint, fields=None):
            if "/jobs?" in endpoint:
                return {"jobs": [{"name": "benchmark", "status": "completed",
                                  "conclusion": "skipped"}], "total_count": 1}
            return {"workflow_runs": runs}
        with patch("scripts.auto_promote_beta.branch_sha", return_value=sha), \
             patch("scripts.auto_promote_beta.api", side_effect=remote):
            with self.assertRaisesRegex(RuntimeError, "missing, skipped or failed"):
                wait_for_ci("VeiglbergTech/OpenSigWeave", sha, False, True)

    def test_missing_postfix_job_blocks_even_when_workflow_successful(self):
        sha = "a" * 40
        with patch("scripts.auto_promote_beta.api", return_value={
            "jobs": [{"name": "Verify real Postfix Milter protocol exchange",
                      "status": "completed", "conclusion": "success"}],
            "total_count": 1
        }):
            with self.assertRaisesRegex(RuntimeError, "Required real CI jobs"):
                verify_required_jobs("VeiglbergTech/OpenSigWeave",
                                     [ci_run(POSTFIX_WORKFLOW)], sha, POSTFIX_WORKFLOW,
                                     frozenset({"End-to-end OpenSigWeave adapter delivery through Postfix"}))

    def test_truncated_job_or_workflow_listing_blocks(self):
        sha = "a" * 40
        with patch("scripts.auto_promote_beta.api", return_value={
            "jobs": [{"name": "benchmark", "status": "completed",
                      "conclusion": "success"}], "total_count": 2
        }):
            with self.assertRaisesRegex(RuntimeError, "truncated"):
                verify_required_jobs("VeiglbergTech/OpenSigWeave",
                                     [ci_run(BACKEND_WORKFLOW)], sha,
                                     BACKEND_WORKFLOW, frozenset({"benchmark"}))
        with patch("scripts.auto_promote_beta.branch_sha", return_value=sha), \
             patch("scripts.auto_promote_beta.api",
                   return_value={"workflow_runs": [ci_run(TESTS_WORKFLOW)] * 100}):
            with self.assertRaisesRegex(RuntimeError, "Incomplete exact-SHA"):
                wait_for_ci("VeiglbergTech/OpenSigWeave", sha, False, False)

    def test_beta_change_during_ci_invalidates_previous_cumulative_decision(self):
        sha = "a" * 40
        old, new = "b" * 40, "c" * 40
        with patch("scripts.auto_promote_beta.branch_sha",
                   side_effect=lambda repo, branch: sha if branch == "dev" else new), \
             patch("scripts.auto_promote_beta.api") as api:
            with self.assertRaisesRegex(RuntimeError, "beta advanced"):
                wait_for_ci("VeiglbergTech/OpenSigWeave", sha, False, False,
                            expected_beta=old)
        api.assert_not_called()

    def test_conditional_workflows_create_exact_sha_scope_runs_for_all_dev_pushes(self):
        for name in (BACKEND_WORKFLOW, POSTFIX_WORKFLOW):
            with self.subTest(name=name):
                source = Path(name).read_text(encoding="utf-8")
                push_block = source.split("  push:", 1)[1].split("  workflow_dispatch:", 1)[0] if name == BACKEND_WORKFLOW else source.split("  push:", 1)[1].split("  pull_request:", 1)[0]
                self.assertNotIn("    paths:", push_block)
                self.assertIn("scripts.ci_scope", source)
                self.assertIn("needs.scope.outputs.required == 'true'", source)


    def test_github_api_errors_are_actionable(self):
        denied = subprocess.CompletedProcess(
            args=["gh", "api"], returncode=1, stdout="",
            stderr="HTTP 403: Resource not accessible by integration",
        )
        with patch("scripts.auto_promote_beta.subprocess.run", return_value=denied):
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                api("POST", "repos/VeiglbergTech/OpenSigWeave/pulls")

    def test_fast_forward_moves_beta_without_merge_or_force(self):
        verified, old = "a" * 40, "b" * 40
        with patch("scripts.auto_promote_beta.branch_sha", side_effect=[verified, old, verified, old, verified]), \
             patch("scripts.auto_promote_beta.api", side_effect=[
                 {"ahead_by": 3, "behind_by": 0},
                 {"object": {"sha": verified}},
             ]) as github_api:
            promote("VeiglbergTech/OpenSigWeave", verified)
        github_api.assert_any_call(
            "PATCH", "repos/VeiglbergTech/OpenSigWeave/git/refs/heads/beta",
            {"sha": verified, "force": False}
        )

    def test_ref_read_lag_after_patch_does_not_report_false_failure(self):
        verified, old = "a" * 40, "b" * 40
        with patch("scripts.auto_promote_beta.branch_sha",
                   side_effect=[verified, old, verified, old, old, verified]), \
             patch("scripts.auto_promote_beta.api", side_effect=[
                 {"ahead_by": 1, "behind_by": 0},
                 {"object": {"sha": verified}},
             ]), \
             patch("scripts.auto_promote_beta.time.sleep") as sleep:
            promote("VeiglbergTech/OpenSigWeave", verified)
        sleep.assert_called_once_with(2)

    def test_post_patch_unrelated_ref_change_still_blocks(self):
        verified, old, unexpected = "a" * 40, "b" * 40, "c" * 40
        with patch("scripts.auto_promote_beta.branch_sha",
                   side_effect=[verified, old, verified, old, unexpected]), \
             patch("scripts.auto_promote_beta.api", side_effect=[
                 {"ahead_by": 1, "behind_by": 0},
                 {"object": {"sha": verified}},
             ]), \
             patch("scripts.auto_promote_beta.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "unexpected commit"):
                promote("VeiglbergTech/OpenSigWeave", verified)
        sleep.assert_not_called()

    def test_post_patch_unconfirmed_ref_still_blocks(self):
        verified, old = "a" * 40, "b" * 40
        with patch("scripts.auto_promote_beta.branch_sha",
                   side_effect=[verified, old, verified, old] + [old] * 8), \
             patch("scripts.auto_promote_beta.api", side_effect=[
                 {"ahead_by": 1, "behind_by": 0},
                 {"object": {"sha": verified}},
             ]), \
             patch("scripts.auto_promote_beta.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "did not confirm"):
                promote("VeiglbergTech/OpenSigWeave", verified)
        self.assertEqual(sleep.call_count, 7)

    def test_diverged_beta_is_never_rewritten_or_merged(self):
        verified, old = "a" * 40, "b" * 40
        with patch("scripts.auto_promote_beta.branch_sha", side_effect=[verified, old]), \
             patch("scripts.auto_promote_beta.api", return_value={"ahead_by": 7, "behind_by": 19}) as github_api:
            with self.assertRaisesRegex(RuntimeError, "ancestor"):
                promote("VeiglbergTech/OpenSigWeave", verified)
        self.assertEqual(github_api.call_count, 1)

    def test_noop_when_beta_is_exact_dev_head(self):
        verified = "a" * 40
        with patch("scripts.auto_promote_beta.branch_sha", side_effect=[verified, verified]), \
             patch("scripts.auto_promote_beta.api", return_value={"ahead_by": 0, "behind_by": 0}) as github_api:
            promote("VeiglbergTech/OpenSigWeave", verified)
        self.assertEqual(github_api.call_count, 1)

    def test_api_formats_explicit_false_as_json_boolean(self):
        response = subprocess.CompletedProcess(args=["gh", "api"], returncode=0,
                                               stdout='{"object":{"sha":"abc"}}', stderr="")
        with patch("scripts.auto_promote_beta.subprocess.run", return_value=response) as call:
            api("PATCH", "repos/owner/project/git/refs/heads/beta", {"sha": "a" * 40, "force": False})
        self.assertIn("-F", call.call_args.args[0])
        self.assertIn("force=false", call.call_args.args[0])

    def test_commit_sha_validation(self):
        sha = "a" * 40
        self.assertEqual(expected_sha(sha), sha)
        for invalid in ("dev", "abc", "A" * 40, "a" * 39, "a" * 40 + "x"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    expected_sha(invalid)


if __name__ == "__main__":
    unittest.main()
