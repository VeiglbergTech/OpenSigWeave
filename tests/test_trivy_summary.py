"""Security-evidence grouping regression coverage."""
import unittest
from scripts.summarize_trivy_image import summarize, parse_debian_sources

IMAGE_ID = "sha256:" + "a" * 64


class TrivySummaryTests(unittest.TestCase):
    def test_duplicates_by_source_package_do_not_hide_affected_binary_packages(self):
        findings = [
            {"VulnerabilityID": "CVE-2026-1111", "PkgName": pkg, "SrcName": "util-linux",
             "Severity": "HIGH", "InstalledVersion": "1", "Status": "affected"}
            for pkg in ("mount", "libmount1")
        ]
        findings.append({"VulnerabilityID": "CVE-2026-2222", "PkgName": "libacl1",
                         "SrcName": "acl", "Severity": "CRITICAL",
                         "FixedVersion": "2.3", "Status": "fixed"})
        report = {"ArtifactName": "image:test", "Results": [{"Target": "Debian", "Type": "debian", "Vulnerabilities": findings}]}
        sources = {"mount": "util-linux", "libmount1": "util-linux", "libacl1": "acl"}
        result = summarize(report, source_sha="abc", image_id=IMAGE_ID, debian_sources=sources)
        self.assertEqual(result["finding_occurrences"], {"CRITICAL": 1, "HIGH": 2})
        self.assertEqual(result["unique_cve_source_pairs"], 2)
        self.assertEqual(result["unfixed_cve_source_pairs"], 1)
        self.assertEqual(len(next(x for x in result["findings"] if x["source_package"] == "util-linux")["affected_packages"]), 2)
        self.assertTrue(all(x["risk_accepted"] is False for x in result["findings"]))

    def test_debian_source_mapping_is_required_and_fails_closed(self):
        report = {"Results": [{"Type": "debian", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2026-1111", "PkgName": "libmount1", "Severity": "HIGH"}
        ]}]}
        with self.assertRaises(ValueError):
            summarize(report, source_sha="abc", image_id=IMAGE_ID)
        self.assertEqual(parse_debian_sources("libmount1\tutil-linux\n")["libmount1"], "util-linux")

    def test_empty_valid_report(self):
        result = summarize({"Results": []}, source_sha="sha", image_id=IMAGE_ID)
        self.assertEqual(result["unique_cve_source_pairs"], 0)

    def test_missing_evidence_fails_closed(self):
        with self.assertRaises(ValueError):
            summarize({}, source_sha="sha", image_id=IMAGE_ID)
        with self.assertRaises(ValueError):
            summarize({"Results": []}, source_sha="sha", image_id="unknown")


if __name__ == "__main__":
    unittest.main()
