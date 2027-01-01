import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from core import adapter_manifest as manifest


class AdapterManifestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in manifest.FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        env = patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12-beta", "OSW_RELEASE_SHA": "a" * 40})
        env.start()
        self.addCleanup(env.stop)

    def test_exact_commit_and_hashes(self):
        result = manifest.build_manifest(self.root)
        self.assertEqual(result["channel"], "beta")
        self.assertTrue(result["installable"])
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12"}):
            stable = manifest.build_manifest(self.root)
            self.assertEqual(stable["channel"], "stable")
            self.assertFalse(stable["installable"])
        for row in result["files"]:
            self.assertEqual(row["sha256"], hashlib.sha256((self.root / row["path"]).read_bytes()).hexdigest())
            self.assertEqual(row["url"], f"https://raw.githubusercontent.com/VeiglbergTech/OpenSigWeave/{'a' * 40}/{row['path']}")

    def test_content_identity_independent_of_commit(self):
        first = manifest.build_manifest(self.root)
        with patch.dict(os.environ, {"OSW_RELEASE_SHA": "b" * 40}):
            second = manifest.build_manifest(self.root)
        self.assertEqual(first["content_sha256"], second["content_sha256"])
        self.assertNotEqual(first["source_commit"], second["source_commit"])
        (self.root / manifest.FILES[0]).write_bytes(b"changed")
        self.assertNotEqual(first["content_sha256"], manifest.build_manifest(self.root)["content_sha256"])

    def test_reject_unversioned_or_moving_ref(self):
        for value in ("dev", "beta", "", "a" * 39):
            with patch.dict(os.environ, {"OSW_RELEASE_SHA": value}), self.assertRaises(ValueError):
                manifest.build_manifest(self.root)
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12-alpha"}), self.assertRaises(ValueError):
            manifest.build_manifest(self.root)

    def test_security_patch_tags_keep_stable_engine_identity(self):
        for tag in ("2026.12-sec1", "2026.12-sec10", "2026.12.1", "2026.12.12"):
            with self.subTest(tag=tag), patch.dict(os.environ, {"OSW_RELEASE_TAG": tag}):
                self.assertEqual(manifest.engine_identity(), (tag, "a" * 40, "stable"))
                result = manifest.build_manifest(self.root)
                self.assertEqual(result["engine_version"], tag)
                self.assertFalse(result["installable"])
        for tag in ("2026.12-sec0", "2026.12.0", "2026.12-sec01", "2026.12-rehearsal1", "2026.12-sec1-rehearsal1"):
            with self.subTest(tag=tag), patch.dict(os.environ, {"OSW_RELEASE_TAG": tag}):
                self.assertEqual(manifest.engine_identity(), ("", "", ""))

    def test_missing_and_symlink_fail_closed(self):
        path = self.root / manifest.FILES[0]
        path.unlink()
        with self.assertRaises(OSError):
            manifest.build_manifest(self.root)
        path.symlink_to(self.root / manifest.FILES[1])
        with self.assertRaises(OSError):
            manifest.build_manifest(self.root)

    def test_oversized_file(self):
        (self.root / manifest.FILES[0]).write_bytes(b"x" * (manifest.MAX_FILE + 1))
        with self.assertRaises(ValueError):
            manifest.build_manifest(self.root)
