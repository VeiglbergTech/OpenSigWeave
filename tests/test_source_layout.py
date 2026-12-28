"""Verify the refactored source layout without weakening functional tests."""
from __future__ import annotations

import os
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = (
    "main", "database", "models", "auth_config",
    "admin_export", "admin_import",
    "backup_archive", "backup_cli",
    "backup_encryption", "backup_engine",
    "backup_locations", "backup_preupdate", "backup_recovery",
    
    "backup_rules",
    "signature_catalog", "signature_deletion", "signature_image_import",
    "signature_renderer", "signature_sanitizer", "signature_storage",
    "rate_limiter", "request_body_limit",
)
MAILCOW_COMPAT_IMPORTS = (
    "check_mailcow_modules", "mailcow_acl_trust", "mailcow_compose_snapshot",
    "mailcow_lifecycle", "mailcow_policy_mount", "mailcow_rspamd_runtime",
    "mailcow_setup", "phase07_mailcow_preflight", "sync_domain_policy",
)


class SourceLayoutTests(unittest.TestCase):
    def test_retired_host_backup_stack_is_absent(self):
        retired = (
            "compose.backup-control.yaml",
            "scripts/backup_control_agent.py", "scripts/backup_to_mounted_storage.sh",
            "src/backup_control_client.py", "src/backup_docker.py",
            "src/backup_restore.py", "src/backup_restore_proof.py",
            "src/backup_retention.py",
            "tests/docker_backup_restore_e2e.sh", "tests/scheduled_backup_smoke.sh",
            "experiments/vue3-admin/package.json", "tests/benchmark_vue_spike.cjs",
        )
        for path in retired:
            with self.subTest(path=path):
                self.assertFalse((ROOT / path).exists())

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

    def test_mailcow_module_imports_keep_legacy_aliases(self):
        import importlib
        for module in MAILCOW_COMPAT_IMPORTS:
            with self.subTest(module=module):
                canonical = importlib.import_module(f"adapters.mailcow.{module}")
                legacy = importlib.import_module(f"scripts.{module}")
                self.assertIs(legacy, canonical)

    def test_docker_shell_and_workflow_import_paths(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("PYTHONPATH=/app:/app/src", dockerfile)
        for file in ("osw.sh", "deploy/legacy/install.sh", "deploy/legacy/update.sh", "generate_config.sh", "scripts/export_backup_key.sh"):
            with self.subTest(shell=file):
                text = (ROOT / file).read_text(encoding="utf-8")
                self.assertIn('export PYTHONPATH="$ROOT:$ROOT/src', text)
        workflow_dir = ROOT / ".github" / "workflows"
        workflows = list(workflow_dir.glob("*.yml"))
        manual = workflow_dir / "documentation-screenshots.yml"
        self.assertTrue(manual.is_file())
        self.assertLessEqual(len([workflow for workflow in workflows if workflow != manual]), 7)
        self.assertLessEqual(len(workflows), 8)
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                self.assertIn("PYTHONPATH:", workflow.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
