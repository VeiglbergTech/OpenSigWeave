"""Verify the refactored source layout without weakening functional tests."""
from __future__ import annotations

import os
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = (
    "admin_export", "admin_import",
    "backup_archive", "backup_cli", "backup_control_client",
    "backup_docker", "backup_encryption", "backup_engine",
    "backup_locations", "backup_preupdate", "backup_recovery",
    "backup_restore", "backup_restore_proof", "backup_retention",
    "backup_rules",
    "signature_catalog", "signature_deletion", "signature_image_import",
    "signature_renderer", "signature_sanitizer", "signature_storage",
    "rate_limiter", "request_body_limit",
)


class SourceLayoutTests(unittest.TestCase):
    def test_helpers_reside_only_under_src(self):
        for module in MODULES:
            with self.subTest(module=module):
                self.assertTrue((ROOT / "src" / f"{module}.py").is_file())
                self.assertFalse((ROOT / f"{module}.py").exists())

    def test_original_import_names_still_resolve(self):
        import importlib.util
        for module in MODULES:
            with self.subTest(module=module):
                spec = importlib.util.find_spec(module)
                self.assertIsNotNone(spec)
                self.assertEqual(
                    Path(spec.origin).resolve(), (ROOT / "src" / f"{module}.py").resolve()
                )

    def test_docker_shell_and_workflow_import_paths(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("PYTHONPATH=/app:/app/src", dockerfile)
        for file in ("install.sh", "update.sh", "generate_config.sh", "export_backup_key.sh"):
            with self.subTest(shell=file):
                text = (ROOT / file).read_text(encoding="utf-8")
                self.assertIn('export PYTHONPATH="$ROOT:$ROOT/src', text)
        workflow_dir = ROOT / ".github" / "workflows"
        workflows = list(workflow_dir.glob("*.yml"))
        self.assertLessEqual(len(workflows), 7)
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                self.assertIn("PYTHONPATH:", workflow.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
