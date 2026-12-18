"""Regression checks for branch promotion proofs; no live GitHub token."""
import unittest
from unittest.mock import patch
from scripts.verify_promotion import workflow_result, beta_dev_proof, source_ci_proof, verify
from scripts.auto_promote_beta import (
    TESTS_WORKFLOW, SECURITY_WORKFLOW, POSTFIX_WORKFLOW, BACKEND_WORKFLOW,
)

D = "a" * 40
B = "b" * 40
T = "c" * 40

def run(path, sha=D, conclusion="success", when="2026-11-22T00:00:00Z"):
    return dict(path=path, head_sha=sha, head_branch="dev", event="push",
                status="completed", conclusion=conclusion, created_at=when, id=1)

class PromotionProofTests(unittest.TestCase):
    def test_exact_ci_result(self):
        self.assertEqual(workflow_result([run(TESTS_WORKFLOW)], TESTS_WORKFLOW, D), "success")
        self.assertEqual(workflow_result([run(TESTS_WORKFLOW, B)], TESTS_WORKFLOW, D), "missing")
    def test_failure_and_pending_block(self):
        for outcome in ("failure", "skipped", "timed_out"):
            self.assertEqual(workflow_result([run(SECURITY_WORKFLOW, conclusion=outcome)], SECURITY_WORKFLOW, D), "failed")
        pending = run(TESTS_WORKFLOW)
        pending["status"] = "in_progress"
        self.assertEqual(workflow_result([pending], TESTS_WORKFLOW, D), "failed")
    def test_cancelled_rerun_does_not_erase_valid_success(self):
        self.assertEqual(workflow_result([run(TESTS_WORKFLOW), run(TESTS_WORKFLOW, conclusion="cancelled", when="2026-11-23T00:00:00Z")], TESTS_WORKFLOW, D), "success")
    def test_new_failure_not_ignored(self):
        self.assertEqual(workflow_result([run(TESTS_WORKFLOW), run(TESTS_WORKFLOW, conclusion="failure", when="2026-11-23T00:00:00Z")], TESTS_WORKFLOW, D), "failed")
    def test_verified_beta_is_dev_ancestor(self):
        with patch("scripts.verify_promotion.api", return_value={
            "behind_by": 0, "merge_base_commit": {"sha": B}
        }):
            self.assertEqual(beta_dev_proof("VeiglbergTech/OpenSigWeave", B), B)

    def test_diverged_beta_is_rejected(self):
        with patch("scripts.verify_promotion.api", return_value={
            "behind_by": 19, "merge_base_commit": {"sha": D}
        }):
            with self.assertRaisesRegex(ValueError, "fast-forward provenance"):
                beta_dev_proof("VeiglbergTech/OpenSigWeave", B)

    def test_missing_security_scan_blocks(self):
        with patch("scripts.verify_promotion.api", side_effect=lambda method, path: (
            {"workflow_runs": [run(TESTS_WORKFLOW)]} if "/actions/runs?" in path else
            {"parents": []})):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                source_ci_proof("VeiglbergTech/OpenSigWeave", D)
    def test_manual_beta_to_main_proof_requires_both_conditional_source_runs(self):
        for omitted in (POSTFIX_WORKFLOW, BACKEND_WORKFLOW):
            with self.subTest(omitted=omitted):
                workflows = (TESTS_WORKFLOW, SECURITY_WORKFLOW,
                             POSTFIX_WORKFLOW, BACKEND_WORKFLOW)
                runs = [run(path) for path in workflows if path != omitted]
                with patch("scripts.verify_promotion.api", return_value={"workflow_runs": runs}):
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        source_ci_proof("VeiglbergTech/OpenSigWeave", D)
        workflows = (TESTS_WORKFLOW, SECURITY_WORKFLOW, POSTFIX_WORKFLOW, BACKEND_WORKFLOW)
        with patch("scripts.verify_promotion.api",
                   return_value={"workflow_runs": [run(path) for path in workflows]}):
            self.assertEqual(len(source_ci_proof("VeiglbergTech/OpenSigWeave", D)), 4)

    def test_invalid_branches_and_forks_block(self):
        for target, source, org in (("main", "dev", "VeiglbergTech/OpenSigWeave"),
                                    ("beta", "dev", "VeiglbergTech/OpenSigWeave"),
                                    ("main", "feat/82-thing", "VeiglbergTech/OpenSigWeave"),
                                    ("main", "fix/cve-thing", "VeiglbergTech/OpenSigWeave"),
                                    ("main", "beta", "untrusted/fork")):
            with self.assertRaises(ValueError):
                verify("VeiglbergTech/OpenSigWeave", target, source, org, D, 2)
    def test_stale_sha_blocks(self):
        with patch("scripts.verify_promotion.api", return_value={"commit": {"sha": B}}):
            with self.assertRaisesRegex(ValueError, "Stale"):
                verify("VeiglbergTech/OpenSigWeave", "main", "beta", "VeiglbergTech/OpenSigWeave", D, 2)
    def test_api_403_blocks(self):
        with patch("scripts.verify_promotion.api", side_effect=RuntimeError("HTTP 403")):
            with self.assertRaisesRegex(RuntimeError, "403"):
                verify("VeiglbergTech/OpenSigWeave", "main", "beta", "VeiglbergTech/OpenSigWeave", D, 2)

    def _security_api(
        self,
        *,
        main_sha,
        beta_sha,
        source_sha,
        dev_origin_sha,
        beta_main_base,
        beta_sec_base,
        changed_files=None,
        cherry_files=None,
        dev_files=None,
        commit_message=None,
        parents=None,
        behind_by=0,
        dev_runs=None,
        source_name="security/2026.11-sec1",
        merge_tree=None,
    ):
        default_patch = "@@ -1,1 +1,1 @@\n-urllib3==2.8.0\n+urllib3==2.8.1"
        changed_files = changed_files or [{"filename": "requirements.txt", "status": "modified", "patch": default_patch}]
        cherry_files = cherry_files or [{"filename": "requirements.txt", "status": "modified", "patch": default_patch}]
        dev_files = dev_files or [{"filename": "requirements.txt", "status": "modified", "patch": default_patch}]
        if commit_message is None:
            commit_message = f"fix(security): bump dep\n\n(cherry picked from commit {dev_origin_sha})"
        parents = [{"sha": main_sha}] if parents is None else parents
        merge_sha = "f" * 40
        src_tree = "1" * 40
        merge_tree = src_tree if merge_tree is None else merge_tree
        dev_runs = (
            [run(TESTS_WORKFLOW, sha=dev_origin_sha), run(SECURITY_WORKFLOW, sha=dev_origin_sha)]
            if dev_runs is None
            else dev_runs
        )

        def handler(method, endpoint):
            if endpoint.endswith(f"/branches/{source_name}"):
                return {"commit": {"sha": source_sha}}
            if endpoint.endswith("/branches/main"):
                return {"commit": {"sha": main_sha}}
            if endpoint.endswith("/branches/beta"):
                return {"commit": {"sha": beta_sha}}
            if f"/compare/{main_sha}...{source_sha}" in endpoint:
                return {
                    "behind_by": behind_by,
                    "ahead_by": 1,
                    "merge_base_commit": {"sha": main_sha},
                    "files": changed_files,
                    "commits": [{
                        "sha": source_sha,
                        "parents": parents,
                        "commit": {"message": commit_message},
                    }],
                }
            if f"/compare/{beta_sha}...{main_sha}" in endpoint:
                return {"merge_base_commit": {"sha": beta_main_base}}
            if f"/compare/{beta_sha}...{source_sha}" in endpoint:
                return {"merge_base_commit": {"sha": beta_sec_base}}
            if f"/compare/{dev_origin_sha}...dev" in endpoint:
                return {"behind_by": 0, "merge_base_commit": {"sha": dev_origin_sha}}
            if f"/actions/runs?branch=dev&head_sha={dev_origin_sha}" in endpoint:
                return {"workflow_runs": dev_runs}
            if endpoint.endswith(f"/commits/{source_sha}"):
                return {"files": cherry_files, "commit": {"tree": {"sha": src_tree}}}
            if endpoint.endswith(f"/commits/{dev_origin_sha}"):
                return {"files": dev_files}
            if endpoint.endswith(f"/commits/{merge_sha}"):
                return {"commit": {"tree": {"sha": merge_tree}}}
            if endpoint.endswith("/pulls/99"):
                return {
                    "head": {"sha": source_sha, "ref": source_name, "repo": {"full_name": "VeiglbergTech/OpenSigWeave"}},
                    "base": {"ref": "main"},
                    "merge_commit_sha": merge_sha,
                }
            raise AssertionError(f"Unexpected endpoint: {endpoint}")

        return handler

    def test_valid_security_branch_and_consecutive_hotfix_to_main(self):
        main_0 = "0" * 40
        sec_1 = "1" * 40
        sec_2 = "2" * 40
        dev_1 = "d" * 40
        dev_2 = "e" * 40
        beta_feat = "b" * 40

        handler = self._security_api(
            main_sha=main_0,
            beta_sha=beta_feat,
            source_sha=sec_1,
            dev_origin_sha=dev_1,
            beta_main_base=main_0,
            beta_sec_base=main_0,
            # Shifted hunk line numbers on main with identical +/- lines must still pass.
            cherry_files=[{"filename": "requirements.txt", "status": "modified", "patch": "@@ -14,1 +14,1 @@\n-urllib3==2.8.0\n+urllib3==2.8.1"}],
            dev_files=[{"filename": "requirements.txt", "status": "modified", "patch": "@@ -22,1 +22,1 @@\n-urllib3==2.8.0\n+urllib3==2.8.1"}],
        )
        with patch("scripts.verify_promotion.api", side_effect=handler):
            res = verify("VeiglbergTech/OpenSigWeave", "main", "security/2026.11-sec1", "VeiglbergTech/OpenSigWeave", sec_1, 99)
        self.assertIn(dev_1, res)

        # Consecutive security release after sec_1 landed on main while beta
        # retains an earlier merge-base main_0.
        handler_2 = self._security_api(
            main_sha=sec_1,
            beta_sha=beta_feat,
            source_sha=sec_2,
            dev_origin_sha=dev_2,
            beta_main_base=main_0,
            beta_sec_base=main_0,
            source_name="security/2026.11-sec2",
        )
        with patch("scripts.verify_promotion.api", side_effect=handler_2):
            res2 = verify("VeiglbergTech/OpenSigWeave", "main", "security/2026.11-sec2", "VeiglbergTech/OpenSigWeave", sec_2, 99)
        self.assertIn(dev_2, res2)

    def test_security_branch_rejects_bad_lineage_migrations_smuggled_files_and_missing_ci(self):
        main_0 = "0" * 40
        sec_1 = "1" * 40
        dev_1 = "d" * 40
        beta_feat = "b" * 40
        valid_patch = "@@ -1,1 +1,1 @@\n-urllib3==2.8.0\n+urllib3==2.8.1"
        smuggled_patch = "@@ -1,1 +1,2 @@\n-urllib3==2.8.0\n+urllib3==2.8.1\n+beta-feature==9.9.9"

        bad_cases = [
            ("diverged from main", {"behind_by": 1}, "cleanly from current main"),
            ("missing trailer", {"commit_message": "fix: no cherry-pick trailer"}, "cherry-pick origin"),
            ("schema migration", {"changed_files": [{"filename": "migrations/versions/0020_bad.py", "status": "added"}]}, "restricted path"),
            ("extra smuggled file", {"cherry_files": [{"filename": "requirements.txt", "status": "modified", "patch": valid_patch}, {"filename": "main.py", "status": "modified", "patch": valid_patch}]}, "unexpected files"),
            ("smuggled patch content in same file", {"cherry_files": [{"filename": "requirements.txt", "status": "modified", "patch": smuggled_patch}], "dev_files": [{"filename": "requirements.txt", "status": "modified", "patch": valid_patch}]}, "patch content differs"),
            ("wrong code location with identical +/- lines", {
                "cherry_files": [{"filename": "main.py", "status": "modified", "patch": "@@ -10,4 +10,4 @@ def auth_check():\n def auth_check():\n-    return False\n+    return True\n     # end"}],
                "dev_files": [{"filename": "main.py", "status": "modified", "patch": "@@ -40,4 +40,4 @@ def helper_fn():\n def helper_fn():\n-    return False\n+    return True\n     # end"}],
            }, "patch content differs"),
            ("missing patch and blob sha", {"cherry_files": [{"filename": "requirements.txt", "status": "modified"}]}, "Missing verifiable patch content"),
            ("beta feature leak", {"beta_sec_base": beta_feat}, "unapproved commits with beta"),
            ("missing dev security ci", {"dev_runs": [run(TESTS_WORKFLOW, sha=dev_1)]}, "dev push CI for security fix"),
        ]
        for label, overrides, regex in bad_cases:
            with self.subTest(label=label):
                handler = self._security_api(
                    main_sha=main_0,
                    beta_sha=beta_feat,
                    source_sha=sec_1,
                    dev_origin_sha=dev_1,
                    beta_main_base=main_0,
                    beta_sec_base=overrides.pop("beta_sec_base", main_0),
                    **overrides,
                )
                with patch("scripts.verify_promotion.api", side_effect=handler):
                    with self.assertRaisesRegex(ValueError, regex):
                        verify("VeiglbergTech/OpenSigWeave", "main", "security/2026.11-sec1", "VeiglbergTech/OpenSigWeave", sec_1, 99)

if __name__ == "__main__":
    unittest.main()
