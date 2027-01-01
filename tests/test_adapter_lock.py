"""Host lock tests with isolated local files, no system lock or daemon."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import adapter_lock as lock


class LockTests(unittest.TestCase):
    def test_exclusion_and_verified_child_descriptor(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            with patch.object(lock, "LOCK_DIR", path), patch.object(lock, "_check_directory"), \
                 patch.object(lock, "_check_fd", side_effect=lambda fd, target: self.assertEqual(
                     os.fstat(fd).st_ino, target.stat().st_ino)):
                with lock.hold():
                    self.assertIsNotNone(lock._active_fd)
                    options = lock.sync_subprocess_options()
                    fd = lock._active_fd
                    script = (
                        "import fcntl, os, sys; "
                        "fd=os.open(sys.argv[1], os.O_RDWR); "
                        "fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)"
                    )
                    separate = subprocess.run([sys.executable, "-c", script,
                                  str(path / "lifecycle.lock")], capture_output=True)
                    self.assertNotEqual(separate.returncode, 0)
                    inherited = subprocess.run([sys.executable, "-c",
                        "import fcntl,os; fd=int(os.environ['OSW_ADAPTER_LOCK_FD']); "
                        "fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)"], **options, capture_output=True)
                    self.assertEqual(inherited.returncode, 0)
                    with lock.hold():
                        self.assertEqual(lock._active_fd, fd)
                self.assertIsNone(lock._active_fd)
                self.assertTrue((path / "lifecycle.lock").exists())
                with lock.hold():
                    self.assertIsNotNone(lock._active_fd)

    def test_invalid_inherited_descriptor_is_rejected(self):
        with tempfile.TemporaryDirectory() as name:
            with patch.object(lock, "LOCK_DIR", Path(name)), patch.object(lock, "_check_directory"), \
                 patch.dict(os.environ, {lock.FD_ENV: "not-an-fd"}):
                with self.assertRaises(lock.LockError):
                    with lock.hold(allow_inherited=True):
                        self.fail("unexpected inherited lock")

    def test_inactive_subprocess_does_not_forward_untrusted_env(self):
        with patch.dict(os.environ, {lock.FD_ENV: "77"}):
            self.assertNotIn(lock.FD_ENV, lock.sync_subprocess_options()["env"])
