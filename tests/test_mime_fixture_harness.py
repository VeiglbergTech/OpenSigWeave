"""Mutation tests for the CI Rspamd MIME fixture validators, never SMTP live."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
VERIFIERS = ("verify_rspamd_injection.py", "verify_rspamd_mime_matrix.py",
             "verify_rspamd_cid.py", "verify_rspamd_multipart.py")


def run(argv):
    return subprocess.run(argv, cwd=ROOT, capture_output=True,
                          timeout=25, check=False)


class MimeFixtureHarnessTests(unittest.TestCase):
    def test_python_optimized_mode_cannot_skip_fixture_assertions(self):
        for name in VERIFIERS:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                result = run([sys.executable, "-O", str(ROOT / "tests" / name), tmp])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"Fixture validation requires Python assertions enabled",
                              result.stderr + result.stdout)

    def test_mutated_mime_fixture_cannot_be_falsely_accepted(self):
        lua = shutil.which("lua5.1")
        if not lua:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail("CI did not install required Lua 5.1 fixture generator")
            self.skipTest("Lua 5.1 not available; fixture mutation covered in Linux CI")

        specs = [
            ("rspamd_injection_test.lua", "verify_rspamd_injection.py", "flat_html.eml"),
            ("rspamd_mime_matrix_test.lua", "verify_rspamd_mime_matrix.py", None),
            ("rspamd_cid_test.lua", "verify_rspamd_cid.py", None),
            ("rspamd_multipart_test.lua", "verify_rspamd_multipart.py", None),
        ]
        for generator, validator, member in specs:
            with self.subTest(generator=generator), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / ("fixtures" if member else "fixture.eml")
                if member:
                    dest.mkdir()
                cmd = [lua, str(ROOT / "tests" / generator)]
                if generator == "rspamd_multipart_test.lua":
                    fixture = run(cmd)
                    self.assertEqual(fixture.returncode, 0, fixture.stderr[-1500:])
                    dest.write_bytes(fixture.stdout)
                else:
                    fixture = run(cmd + [str(dest)])
                    self.assertEqual(fixture.returncode, 0, fixture.stderr[-1500:])
                verify = [sys.executable, str(ROOT / "tests" / validator), str(dest)]
                good = run(verify)
                self.assertEqual(good.returncode, 0, good.stderr[-1600:])
                victim = dest / member if member else dest
                raw = victim.read_bytes()
                self.assertIn(b"Content-Type:", raw, "fixture lacks expected MIME header")
                victim.write_bytes(raw.replace(b"Content-Type:", b"X-Tampered-Type:", 1))
                bad = run(verify)
                self.assertNotEqual(bad.returncode, 0,
                                    "MIME mutation was incorrectly accepted as valid")


if __name__ == "__main__":
    unittest.main()
