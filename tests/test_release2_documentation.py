"""Prompt 21 documentation invariants; no live-test claim."""
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
DOCS=ROOT/"docs"

class DocumentationAcceptanceTests(unittest.TestCase):
    def test_matrix_has_unique_complete_p1_cases(self):
        text=(DOCS/"RELEASE_2_ACCEPTANCE_MATRIX.md").read_text(encoding="utf-8")
        rows=[line for line in text.splitlines() if line.startswith("| R2-")]
        self.assertEqual([r.split("|")[1].strip() for r in rows],
                         [f"R2-{i:02d}" for i in range(1,27)])
        self.assertTrue(all(len(r.split("|"))==9 for r in rows))
        self.assertTrue(all("NO-GO / live pending" in r for r in rows))
        self.assertNotIn(r"\\n\\n##",text)
        self.assertIn("GHCR",text)
    def test_https_is_explicit_unapproved_p1_coverage(self):
        data=json.loads((DOCS/"release2_test_coverage.json").read_text(encoding="utf-8"))
        records=[r for r in data["requirements"] if r["test_id"]=="NATIVE-HTTPS-PORTS"]
        self.assertEqual(len(records),1)
        row=records[0]
        self.assertEqual((row["priority"],row["live_state"]),("P1","pending"))
        self.assertEqual(row["automated_outcome"],"required_not_certified_by_manifest")
        self.assertTrue((ROOT/row["automated_checks"][0]).exists())
        self.assertIn("Native HTTPS certificate, redirect and Docker smoke",
                      (ROOT/".github/workflows/tests.yml").read_text(encoding="utf-8"))
    def test_status_separates_ci_real_mailcow_and_production(self):
        text=(DOCS/"RELEASE_2_DOCUMENTATION_STATUS.md").read_text(encoding="utf-8")
        for marker in ("Implemented","CI-tested","Isolated actual Mailcow tested",
                       "Production approved","NO-GO","#14","#34","#36",
                       "CROSS_HOST_RESTORE_DRILL.md","NATIVE_HTTPS.md"):
            self.assertIn(marker,text)
        self.assertIn("not a pass claim for later documentation commits",text.lower())
        self.assertIn("not automatically a release-2 gate",text.lower())
if __name__=="__main__":
    unittest.main()
