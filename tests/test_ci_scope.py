"""Read-only cumulative scope is required on dev, never PR/fork code."""
import os
import tempfile
import unittest
from unittest.mock import patch
from scripts.ci_scope import evaluate, main, required_for


class ScopeTests(unittest.TestCase):
    def test_profile_selection_respects_only_relevant_unpromoted_changes(self):
        self.assertTrue(required_for("postfix", ["adapters/postfix_milter.py"]))
        self.assertFalse(required_for("postfix", ["identity/registry.py"]))
        self.assertTrue(required_for("backend", ["identity/registry.py"]))
        self.assertTrue(required_for("backend", ["src/backup_engine.py"]))
        self.assertFalse(required_for("backend", ["docs/RELEASE_2_SECURITY_AUDIT.md"]))
        with self.assertRaises(ValueError):
            required_for("bad", [])

    def test_scope_uses_beta_not_last_push_parent(self):
        sha, beta = "a" * 40, "b" * 40
        def branch(repo, name):
            return sha if name == "dev" else beta
        with patch("scripts.ci_scope.branch_sha", side_effect=branch), \
             patch("scripts.ci_scope.changed_files",
                   return_value=["identity/providers/ldap.py"]) as changes:
            self.assertTrue(evaluate("VeiglbergTech/OpenSigWeave", sha, "backend"))
        changes.assert_called_once_with("VeiglbergTech/OpenSigWeave", beta, sha)

    def test_stale_dev_and_untrusted_repository_are_blocked(self):
        with self.assertRaisesRegex(ValueError, "Untrusted"):
            evaluate("untrusted/repo", "a" * 40, "postfix")
        with patch("scripts.ci_scope.branch_sha", return_value="b" * 40), \
             patch("scripts.ci_scope.changed_files") as changes, \
             self.assertRaisesRegex(RuntimeError, "changed"):
            evaluate("VeiglbergTech/OpenSigWeave", "a" * 40, "backend")
        changes.assert_not_called()

    def test_cli_writes_bounded_scope_flag_only(self):
        import sys
        with tempfile.TemporaryDirectory() as root:
            filename = os.path.join(root, "scope.txt")
            with patch.dict(os.environ, {"GH_REPO": "VeiglbergTech/OpenSigWeave",
                                         "SOURCE_SHA": "a" * 40,
                                         "GITHUB_OUTPUT": filename}), \
                 patch.object(sys, "argv", ["ci_scope", "postfix"]), \
                 patch("scripts.ci_scope.evaluate", return_value=False):
                main()
            self.assertEqual(open(filename, encoding="utf-8").read(),
                             "required=false\n")


if __name__ == "__main__":
    unittest.main()
