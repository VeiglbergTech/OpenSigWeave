"""Process-level tests for the deployment lifecycle flock."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import deploy_common as host


class DeploymentLockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / ".git").mkdir()
        self.root_patch = patch.object(host, "ROOT", self.root)
        self.bundle_patch = patch.object(host, "bundle_mode", return_value=False)
        self.root_patch.start(); self.bundle_patch.start()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.root_patch.stop)
        self.addCleanup(self.bundle_patch.stop)
        self.lock_path = self.root / ".git" / "opensigweave-deployment.lock"

    def child(self, code):
        return [sys.executable, "-c", code, str(self.root)]

    def test_competing_process_gets_clear_lock_error(self):
        code = """import sys
from pathlib import Path
from scripts import deploy_common as h
h.ROOT=Path(sys.argv[1]); h.bundle_mode=lambda:False
try:
 with h.exclusive_lock(): print('ACQUIRED')
except h.DeploymentError as e:
 print(str(e)); raise SystemExit(7)
"""
        with host.exclusive_lock():
            result = subprocess.run(self.child(code), capture_output=True, text=True)
        self.assertEqual(result.returncode, 7)
        self.assertIn("Another installation or update is running", result.stdout)

    def test_inherited_lock_avoids_deadlock_in_delegated_updater(self):
        code = """import sys
from pathlib import Path
from scripts import deploy_common as h
h.ROOT=Path(sys.argv[1]); h.bundle_mode=lambda:False
with h.exclusive_lock(): print('REUSED',flush=True)
"""
        with host.exclusive_lock():
            fd = host._LOCK_STATE.fd
            env = dict(__import__("os").environ,
                       OSW_DEPLOYMENT_LOCK_FD=str(fd))
            result = subprocess.run(self.child(code), capture_output=True, text=True,
                                    env=env, pass_fds=(fd,), timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REUSED", result.stdout)

    def test_lock_is_released_after_exception(self):
        with self.assertRaises(RuntimeError):
            with host.exclusive_lock():
                raise RuntimeError("injected")
        with host.exclusive_lock():
            pass

    def test_operating_system_releases_lock_after_process_abort(self):
        code = """import fcntl, os, sys, time
fd=os.open(sys.argv[1], os.O_CREAT|os.O_RDWR, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX); print('READY',flush=True); time.sleep(60)
"""
        process = subprocess.Popen([sys.executable, "-c", code, str(self.lock_path)],
                                   stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(), "READY")
            process.terminate(); process.wait(timeout=5)
            with host.exclusive_lock():
                pass
        finally:
            if process.poll() is None:
                process.kill(); process.wait()
            process.stdout.close()


if __name__ == "__main__":
    unittest.main()
