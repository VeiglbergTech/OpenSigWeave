"""Fail-closed Release-2 requirement coverage and exact-SHA evidence tests."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.validate_release2_coverage import (
    MATRIX, ROOT, emit_evidence, validate,
)


class QualityMatrixContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = json.loads(MATRIX.read_text(encoding="utf-8"))

    def test_p1_coverage_has_unearned_success_forbidden_and_live_pending(self):
        result = validate(self.base)
        self.assertGreaterEqual(result["p1_requirements"], 20)
        self.assertEqual(result["p1_live_pending"], result["p1_requirements"])
        self.assertGreaterEqual(result["p2_experimental"], 2)

    def test_missing_coverage_file_and_duplicate_test_id_fail_closed(self):
        for mutation in ("duplicate", "missing_path", "unearned_pass"):
            with self.subTest(mutation=mutation):
                matrix = copy.deepcopy(self.base)
                first = matrix["requirements"][0]
                if mutation == "duplicate":
                    matrix["requirements"][1]["test_id"] = first["test_id"]
                elif mutation == "missing_path":
                    first["automated_checks"][0] = "tests/never_real_p1_test.py"
                else:
                    first["automated_outcome"] = "passed"
                with self.assertRaises(ValueError):
                    validate(matrix)

    def test_fake_live_or_missing_negatives_are_rejected(self):
        for mutation in ("fake_live", "empty_remainder", "missing_negative", "unsupported_job"):
            with self.subTest(mutation=mutation):
                matrix = copy.deepcopy(self.base)
                row = matrix["requirements"][0]
                if mutation == "fake_live":
                    row["live_state"] = "passed"
                elif mutation == "empty_remainder":
                    row["live_remainder"] = []
                elif mutation == "missing_negative":
                    row["expected_failure"] = ""
                else:
                    row["ci_workflows"] = ["fantasy"]
                with self.assertRaises(ValueError):
                    validate(matrix)

    def test_artifact_tied_to_exact_sha_and_does_not_claim_security_or_smtp_pass(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "evidence.json"
            evidence = emit_evidence(MATRIX, output, sha, environment={
                "GITHUB_ACTIONS": "true", "GITHUB_SHA": sha,
                "GITHUB_REPOSITORY": "VeiglbergTech/OpenSigWeave",
            })
            self.assertEqual(json.loads(output.read_text()), evidence)
            self.assertEqual(evidence["matrix_sha256"],
                             hashlib.sha256(MATRIX.read_bytes()).hexdigest())
            self.assertFalse(evidence["release_approved"])
            self.assertEqual(evidence["live_mailcow_smtp_mime_dkim_production"],
                             "NOT_TESTED")
            self.assertEqual(evidence["other_workflows"],
                             "must_verify_separately_on_exact_candidate_sha")
            rows = evidence["requirement_evidence"]
            self.assertEqual(len(rows), len(self.base["requirements"]))
            self.assertTrue(all(row["other_workflows_result"] ==
                                "independent_exact_sha_verification_required"
                                for row in rows))
            self.assertTrue(all(row["live_result"] != "passed" for row in rows))
            self.assertTrue(any(row["tests_stage_result"] ==
                                "not_owned_by_this_tests_artifact"
                                for row in rows))

    def test_incorrect_sha_or_repository_never_emits_evidence(self):
        with tempfile.TemporaryDirectory() as work:
            file = Path(work) / "not-created.json"
            for sha, env in (
                ("too-short", {}),
                ("a" * 40, {"GITHUB_ACTIONS": "true", "GITHUB_SHA": "b" * 40,
                            "GITHUB_REPOSITORY": "VeiglbergTech/OpenSigWeave"}),
                ("a" * 40, {"GITHUB_ACTIONS": "true", "GITHUB_SHA": "a" * 40,
                            "GITHUB_REPOSITORY": "external/fork"}),
            ):
                with self.subTest(sha=sha, env=env), self.assertRaises(ValueError):
                    emit_evidence(MATRIX, file, sha, environment=env)
                self.assertFalse(file.exists())


if __name__ == "__main__":
    unittest.main()
