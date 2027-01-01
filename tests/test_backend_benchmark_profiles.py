"""Guard disposable backend benchmark fixture and pool profiles."""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts.benchmark_admin_backend import (
    BENCHMARK_HTTP_LIMITS, percentile, validate_origin, validate_profile_shape,
)
from scripts.seed_admin_backend_benchmark import seed, validate_fixture_shape


class BackendBenchmarkProfilesTests(unittest.TestCase):
    def test_transport_keepalive_is_below_uvicorn_idle_timeout(self):
        import httpx2 as httpx
        self.assertGreaterEqual(BENCHMARK_HTTP_LIMITS["max_connections"], 24)
        self.assertLess(BENCHMARK_HTTP_LIMITS["keepalive_expiry"], 5.0)
        self.assertGreater(BENCHMARK_HTTP_LIMITS["max_keepalive_connections"], 0)
        self.assertIsNotNone(httpx.Limits(**BENCHMARK_HTTP_LIMITS))

    def test_catalog_bounds(self):
        for signatures, domains in ((1, 1), (60, 1), (240, 12), (500, 60)):
            validate_fixture_shape(signatures, domains)
        for signatures, domains in ((0, 1), (60, 0), (12, 13), (501, 1),
                                     (60, 61), (True, 1), (60, 1.5)):
            with self.subTest(signatures=signatures, domains=domains):
                with self.assertRaises(ValueError):
                    validate_fixture_shape(signatures, domains)

    def test_database_pool_profile_bounds(self):
        for values in ((1, 0, 1, 1), (3, 3, 240, 12), (50, 50, 500, 60)):
            validate_profile_shape(*values)
        for values in ((0, 1, 60, 1), (51, 0, 60, 1), (5, -1, 60, 1),
                       (5, 51, 60, 1), (5, 3, 60, 61)):
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    validate_profile_shape(*values)

    def test_cli_module_invocation_matches_benchmark_workflow(self):
        # The former bare script invocation hid the repository package root
        # and raised ModuleNotFoundError for scripts.seed_admin_backend_benchmark.
        repo = Path(__file__).resolve().parents[1]
        workflow = (repo / ".github/workflows/backend-benchmark.yml").read_text(encoding="utf-8")
        self.assertIn("python -m scripts.benchmark_admin_backend", workflow)
        self.assertNotIn("python scripts/benchmark_admin_backend.py", workflow)
        result = subprocess.run(
            [sys.executable, "-m", "scripts.benchmark_admin_backend", "--help"],
            cwd=repo, capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--catalog-signatures", result.stdout)

    def test_seed_rejects_production_before_opening_a_database_session(self):
        with patch.dict(os.environ, {"BENCHMARK_DISPOSABLE_DB": "0",
                                      "DATABASE_URL": "postgresql://disposable.invalid/db"}):
            with self.assertRaisesRegex(RuntimeError, "BENCHMARK_DISPOSABLE_DB"):
                seed(60, 1)

    def test_harness_refuses_non_loopback_and_computes_percentiles(self):
        self.assertEqual(validate_origin("http://127.0.0.1:8085"),
                         "http://127.0.0.1:8085")
        for value in ("https://example.com", "http://10.0.0.1:8085",
                      "http://user:pass@127.0.0.1:8085"):
            with self.assertRaises(ValueError):
                validate_origin(value)
        self.assertEqual(percentile([1, 2, 3, 4, 5], 0.95), 4.8)


if __name__ == "__main__":
    unittest.main()
