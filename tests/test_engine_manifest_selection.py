import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from core import adapter_manifest as source
from core import adapter_build_manifest as build
from core import adapter_release_selection as selection


class EngineManifestSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.record = self.root / "manifest.json"
        for name in source.FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        env = patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12-beta", "OSW_RELEASE_SHA": "a" * 40,
                                     "OSW_ADAPTER_PUBLISHER_KEY_ID": "invalid"})
        env.start()
        self.addCleanup(env.stop)
        build.write_build_manifest(self.record, self.root)
        loader = patch.object(selection, "load_build_manifest", side_effect=lambda: build.load_build_manifest(
            self.record, self.root, owner=os.getuid()))
        self.loader = loader.start()
        self.addCleanup(loader.stop)

    def test_selects_only_engine_source_without_network_or_publisher(self):
        with patch("socket.create_connection", side_effect=AssertionError("network prohibited")):
            result = selection.resolve_release(detected={"engine_version": "2027.01", "channel": "stable"},
                                               allow_network=False)
        self.assertEqual(result.status, "manifest_ready")
        self.assertTrue(result.manifest_verified)
        self.assertEqual(result.engine_version, "2026.12-beta")
        self.assertEqual(result.source_commit, "a" * 40)
        self.assertEqual(result.channel, "beta")
        self.assertEqual(result.content_sha256, source.build_manifest(self.root)["content_sha256"])
        self.assertTrue(result.public()["installable"])
        for obsolete in ("signature_verified", "release_id", "version"):
            self.assertNotIn(obsolete, result.public())

    def test_stable_target_remains_verified_but_not_installable(self):
        self.record.unlink()
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12"}):
            build.write_build_manifest(self.record, self.root)
            result = selection.resolve_release()
            self.assertTrue(result.manifest_verified)
            self.assertEqual(result.channel, "stable")
            self.assertFalse(result.public()["installable"])

    def test_invalid_engine_identity_does_not_read_manifest(self):
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "dev"}):
            result = selection.resolve_release()
        self.assertEqual(result.status, "engine_identity_unavailable")
        self.loader.assert_not_called()

    def test_changed_files_or_runtime_identity_block_selection(self):
        with patch.dict(os.environ, {"OSW_RELEASE_SHA": "b" * 40}):
            self.assertEqual(selection.resolve_release().status, "manifest_unavailable")
        (self.root / source.FILES[0]).write_bytes(b"modified")
        result = selection.resolve_release()
        self.assertEqual(result.status, "manifest_unavailable")
        self.assertFalse(result.manifest_verified)
        self.assertFalse(result.public()["installable"])

    def test_missing_manifest_has_no_fallback(self):
        self.record.unlink()
        result = selection.resolve_release()
        self.assertEqual(result.status, "manifest_unavailable")
        self.assertFalse(result.manifest_verified)
        self.assertEqual(result.source_commit, "")
