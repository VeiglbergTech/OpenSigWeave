"""The catalog is an exact append-only index of registered diagnostics."""
import re
import unittest
from pathlib import Path
from core.error_registry import ALL_CODES, DOMAIN_ERRORS, ENGINE_CODES, HTTP_CODES, PUBLIC_CODES


class ErrorCatalogTests(unittest.TestCase):
    def test_registered_catalog_complete_and_unique(self):
        path = Path(__file__).resolve().parents[1] / "docs" / "ERROR_CODES.md"
        text = path.read_text(encoding="utf-8")
        listed = re.findall(r"^\\| (OSW-[A-Z]+-\\d{3}) \\|", text, flags=re.MULTILINE)
        self.assertEqual(len(listed), len(set(listed)), "Duplicate error code row in catalog")
        self.assertEqual(set(listed), ALL_CODES, "Registry and catalog diverged")

    def test_engine_and_http_references_defined(self):
        self.assertTrue(set(ENGINE_CODES.values()) <= ALL_CODES)
        self.assertTrue(set(HTTP_CODES.values()) <= ALL_CODES)
        self.assertTrue(set(PUBLIC_CODES.values()) <= ALL_CODES)
        self.assertTrue(set(DOMAIN_ERRORS) <= ALL_CODES)

    def test_all_rows_have_required_columns(self):
        path = Path(__file__).resolve().parents[1] / "docs" / "ERROR_CODES.md"
        rows = [line for line in path.read_text().splitlines() if re.match(r"^\\| OSW-", line)]
        for row in rows:
            self.assertEqual(row.count("|"), 8, row[:35])
