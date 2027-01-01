import json
import unittest
from core import adapter_setup_errors as errors


class AdapterErrorCodeTests(unittest.TestCase):
    def test_public_codes_unique_and_stable(self):
        self.assertEqual(len(set(errors.PUBLIC_CODES.values())), len(errors.PUBLIC_CODES))
        self.assertEqual(errors.PUBLIC_CODES["target_changed"], "OSW-ADP-004")
        self.assertEqual(errors.PUBLIC_CODES["csrf_failed"], "OSW-AUTH-002")

    def test_safe_reference_and_compatibility(self):
        with self.assertLogs("core.adapter_setup_errors", level="WARNING") as logs:
            response = errors.error("target_changed", "Review target.", 409)
        data = json.loads(response.body)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(data["code"], "target_changed")
        self.assertEqual(data["error_code"], "OSW-ADP-004")
        self.assertEqual(data["detail"], "Review target.")
        self.assertRegex(data["correlation_id"], r"^[a-f0-9]{32}$")
        self.assertIn(data["correlation_id"], logs.output[0])
        self.assertIn("no-store", response.headers["Cache-Control"])

    def test_validation_preserves_field_errors(self):
        data = json.loads(errors.invalid([errors.field_error("bootstrap.root")]).body)
        self.assertEqual(data["error_code"], "OSW-ADP-001")
        self.assertEqual(data["errors"][0]["field"], "bootstrap.root")
