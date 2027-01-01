"""Source contracts for the optional independent SMTP acceptance proof."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ReceiptContractTests(unittest.TestCase):
    def test_proof_emitted_only_for_authenticated_result(self):
        code = (ROOT / "adapters" / "mailcow" / "rspamd" / "opensigweave.lua").read_text(encoding="utf-8")
        self.assertIn("submission_receipt(task, \"signed\")", code)
        self.assertIn("submission_receipt(task, \"policy_skip\")", code)
        self.assertIn("submission_receipt(task, \"protected_skip\")", code)
        self.assertIn("submission_receipt(task, \"already_signed\")", code)
        self.assertIn("if not processing_failed and message_processed then", code)
        self.assertIn("SUBMISSION_RECEIPT_IDENTITY_MISSING", code)
        self.assertIn("SUBMISSION_RECEIPT_DELIVERY_FAILED", code)
        self.assertIn("no_ssl_verify = false", code)

    def test_still_only_two_visible_failure_policies(self):
        setup = (ROOT / "adapters" / "mailcow" / "mailcow_setup.py").read_text(encoding="utf-8")
        self.assertIn('choices=("enabled", "disabled")', setup)


if __name__ == "__main__":
    unittest.main()
