"""Safe, fast smoke checks for the standalone MIME memory benchmark."""
import importlib.util
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "benchmark_rspamd_mime.py"


def load_module():
    spec = importlib.util.spec_from_file_location("benchmark_rspamd_mime", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class BenchSmokeTests(unittest.TestCase):
    def test_strict_argument_parsing(self):
        module = load_module()
        self.assertEqual(module.integers("1,10,1", minimum=1, maximum=101), [1, 10])
        for bad in ("", "1,", "-1", "0", "102", "1, 2", "1;2"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                module.integers(bad, minimum=1, maximum=101)

    def test_phase06_mode_registration_and_no_implicit_expansion(self):
        module = load_module()
        self.assertIn("phase06_mime_view", module.PHASE06_REAL_MODES)
        self.assertIn("phase06_virtual_cid", module.PHASE06_VIRTUAL_MODES)
        self.assertEqual(len(module.PHASE06_REAL_MODES), 3)
        self.assertEqual(len(module.PHASE06_VIRTUAL_MODES), 2)
        self.assertTrue(set(module.MIME_MODES).isdisjoint(module.PHASE06_REAL_MODES))

    def test_percentile_and_summary(self):
        module = load_module()
        self.assertEqual(module.percentile([1, 2, 3], 0.95), 2.9)
        self.assertIsNone(module.percentile([], 0.95))
        self.assertEqual(module.summarize([]), [])

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("lua5.1"),
                         "real Lua 5.1 required; existing GitHub CI installs it")
    def test_single_mib_current_modules(self):
        module = load_module()
        # Virtual byte counters are checked separately: their synthetic
        # input size is NOT a materialized MIME body.
        cases = module.MIME_MODES + module.SIGNATURE_MODES + module.PHASE06_REAL_MODES
        for case in cases:
            with self.subTest(case=case):
                result = module.run_batch(
                    "lua5.1", case, 1, 1, 40.0, 512)
                self.assertEqual(len(result["outcomes"]), 1)
                outcome = result["outcomes"][0]
                self.assertEqual(outcome["status"], "success", outcome)
                self.assertGreater(outcome["output_bytes"], 1048576)
                self.assertGreater(outcome["peak_rss_kib"], 0)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("lua5.1"),
                         "real Lua 5.1 required; existing GitHub CI installs it")
    def test_phase06_virtual_mib_integrity(self):
        module = load_module()
        for case in module.PHASE06_VIRTUAL_MODES:
            with self.subTest(case=case):
                result = module.run_batch("lua5.1", case, 100, 1, 60.0, 512)
                item = result["outcomes"][0]
                self.assertEqual(item["status"], "success", item)
                # A virtual attachment retains its exact declared byte
                # length; the skeleton intentionally omits up to 1 KiB of
                # simulated framing, so never claim physical byte equality.
                self.assertGreater(item["output_bytes"], 100 * module.MIB - 1024)
                self.assertLessEqual(item["output_bytes"], 120 * module.MIB)
                self.assertGreaterEqual(item["changed_parts"], 1)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("lua5.1"),
                         "real Lua 5.1 required; existing GitHub CI installs it")
    def test_current_oversize_fails_safe(self):
        module = load_module()
        # 51 MiB is above the currently hardcoded 50 MiB ceiling.
        result = module.run_batch("lua5.1", "cid_chunks", 51, 1, 40.0, 1024)
        outcome = result["outcomes"][0]
        self.assertEqual(outcome["status"], "rejected", outcome)
        self.assertEqual(outcome["reason"], "outgoing_message_exceeds_MIME_limit")
        self.assertGreater(outcome["peak_rss_kib"], 0)


if __name__ == "__main__":
    unittest.main()
