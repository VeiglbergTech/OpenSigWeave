import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from core import adapter_manifest as source
from core import adapter_build_manifest as build


class AdapterBuildManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.record = self.root / "manifest.json"
        for name in source.FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        env = patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12-beta", "OSW_RELEASE_SHA": "a" * 40})
        env.start()
        self.addCleanup(env.stop)

    def load(self):
        return build.load_build_manifest(self.record, self.root, owner=os.getuid())

    def test_build_roundtrip(self):
        self.assertTrue(build.write_build_manifest(self.record, self.root))
        self.assertEqual(self.load(), source.build_manifest(self.root))
        with self.assertRaises(FileExistsError):
            build.write_build_manifest(self.record, self.root)

    def test_regular_beta_is_installable_without_opt_in(self):
        with patch.dict(os.environ, {"OSW_ADAPTER_ACCEPTANCE_BUILD": "0"}):
            build.write_build_manifest(self.record, self.root)
            self.assertTrue(self.load()["installable"])
        before = self.record.read_bytes()
        self.record.unlink()
        build.write_build_manifest(self.record, self.root, acceptance=True)
        self.assertEqual(self.record.read_bytes(), before)

    def test_stable_and_unversioned_remain_blocked(self):
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12", "OSW_ADAPTER_ACCEPTANCE_BUILD": "1"}):
            build.write_build_manifest(self.record, self.root)
            self.assertFalse(self.load()["installable"])
        self.record.unlink()
        for tag in ("2026.12", "", "2026.12-alpha"):
            with patch.dict(os.environ, {"OSW_RELEASE_TAG": tag}), self.assertRaises(ValueError):
                build.write_build_manifest(self.record, self.root, acceptance=True)
        self.assertFalse(self.record.exists())

    def test_runtime_cannot_change_stable_eligibility(self):
        import json
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12"}):
            build.write_build_manifest(self.record, self.root)
            with patch.dict(os.environ, {"OSW_ADAPTER_ACCEPTANCE_BUILD": "1"}):
                self.assertFalse(self.load()["installable"])
            original = json.loads(self.record.read_bytes())
            original["installable"] = True
            self.record.chmod(0o644)
            self.record.write_bytes(json.dumps(original, sort_keys=True, separators=(",", ":")).encode() + b"\n")
            self.record.chmod(0o444)
            with self.assertRaisesRegex(ValueError, "BUILD_MANIFEST_MISMATCH"):
                self.load()

    def test_numbered_beta_is_installable(self):
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12-beta2"}):
            build.write_build_manifest(self.record, self.root)
            self.assertTrue(self.load()["installable"])

    def test_security_patch_tags_build_non_installable_stable_manifest(self):
        for tag in ("2026.12-sec1", "2026.12.1"):
            with self.subTest(tag=tag), patch.dict(os.environ, {"OSW_RELEASE_TAG": tag}):
                self.record.unlink(missing_ok=True)
                self.assertTrue(build.write_build_manifest(self.record, self.root))
                loaded = self.load()
                self.assertEqual(loaded["channel"], "stable")
                self.assertEqual(loaded["engine_version"], tag)
                self.assertFalse(loaded["installable"])
                self.record.unlink()
                with self.assertRaises(ValueError):
                    build.write_build_manifest(self.record, self.root, acceptance=True)

    def test_source_change_rejected(self):
        build.write_build_manifest(self.record, self.root)
        (self.root / source.FILES[0]).write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "BUILD_MANIFEST_MISMATCH"):
            self.load()

    def test_runtime_identity_change_rejected(self):
        build.write_build_manifest(self.record, self.root)
        for key, value in (("OSW_RELEASE_SHA", "b" * 40), ("OSW_RELEASE_TAG", "2026.12")):
            with patch.dict(os.environ, {key: value}), self.assertRaisesRegex(ValueError, "BUILD_MANIFEST_MISMATCH"):
                self.load()

    def test_missing_or_symlink_rejected(self):
        with self.assertRaises(OSError):
            self.load()
        self.record.symlink_to(self.root / source.FILES[0])
        with self.assertRaises(OSError):
            self.load()

    def test_writable_or_modified_record_rejected(self):
        build.write_build_manifest(self.record, self.root)
        self.record.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "UNSAFE_BUILD_MANIFEST"):
            self.load()
        self.record.write_bytes(b"{}\n")
        self.record.chmod(0o444)
        with self.assertRaisesRegex(ValueError, "BUILD_MANIFEST_MISMATCH"):
            self.load()

    def test_unversioned_build_not_eligible(self):
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": ""}):
            self.assertFalse(build.write_build_manifest(self.record, self.root))
        self.assertFalse(self.record.exists())

    def test_release_build_requires_exact_revision(self):
        with patch.dict(os.environ, {"OSW_RELEASE_SHA": "beta"}), self.assertRaises(ValueError):
            build.write_build_manifest(self.record, self.root)

    def test_engine_workflow_has_no_independent_adapter_publication(self):
        workflow = (source.ROOT / ".github/workflows/release.yml").read_text()
        for removed in ("  verify_adapter:", "  publish_adapter:",
                        "OSW_ADAPTER_SIGNING_KEY", "OSW_ADAPTER_PUBLISHER_KEY_ID",
                        "adapter_acceptance_sha256", "environment: adapter-release",
                        "scripts.adapter_release", "scripts.adapter_publisher"):
            self.assertNotIn(removed, workflow)
        for retained in ("Verify exact tag, current main and completed main push CI",
                         "Reconfirm tagged commit and protected main after release approval",
                         "environment: ghcr-release",
                         '--build-arg "OSW_RELEASE_TAG=$VERSION"',
                         '--build-arg "OSW_RELEASE_SHA=$REVISION"',
                         "Reconfirm approved tag, published release and main ancestry",
                         "Run offline release packaging regression tests",
                         "!startsWith(github.event.release.tag_name || inputs.release_tag, 'adapter-')"):
            self.assertIn(retained, workflow)
