"""Fail closed on any new or malformed HIGH/CRITICAL Docker image finding."""
import unittest
from scripts.check_image_cve_baseline import check, REVIEWED_CVE_SOURCE


def sample(items):
    return {"schema_version": 1, "unique_cve_source_pairs": len(items),
            "findings": [{"vulnerability_id": cve, "source_package": source,
                          "severity": "HIGH", "risk_accepted": False}
                         for cve, source in items]}


class CveBaselineTests(unittest.TestCase):
    def test_existing_reviewed_and_empty_report(self):
        self.assertEqual(check(sample(REVIEWED_CVE_SOURCE))["reviewed_present"], 13)
        self.assertEqual(check(sample([]))["reviewed_present"], 0)

    def test_unreviewed_cve_blocks(self):
        with self.assertRaisesRegex(ValueError, "New unreviewed"):
            check(sample([("CVE-2099-11111", "libexample")]))

    def test_cve_in_other_source_is_new_risk(self):
        cve = "CVE-2026-54369"
        with self.assertRaisesRegex(ValueError, "New unreviewed"):
            check(sample([(cve, "unexpected-source")]))

    def test_incomplete_or_duplicate_evidence_blocks(self):
        with self.assertRaises(ValueError):
            check({})
        data = sample([("CVE-2026-54369", "acl")])
        data["unique_cve_source_pairs"] = 0
        with self.assertRaises(ValueError):
            check(data)
        data = sample([("CVE-2026-54369", "acl")] * 2)
        with self.assertRaises(ValueError):
            check(data)

    def test_automatic_risk_acceptance_prohibited(self):
        data = sample([("CVE-2026-54369", "acl")])
        data["findings"][0]["risk_accepted"] = True
        with self.assertRaises(ValueError):
            check(data)


if __name__ == "__main__":
    unittest.main()
