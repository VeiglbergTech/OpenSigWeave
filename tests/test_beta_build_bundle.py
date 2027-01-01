"""Offline Beta build-package security and Docker COPY coverage regression tests."""
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from scripts import beta_build_bundle as pkg


class BetaBuildBundleTests(unittest.TestCase):
    SHA = "f" * 40

    def _fixture(self, root):
        data = {}
        for file in (*pkg.ROOT_FILES, "branding/logo.svg",
                     "migrations/versions/0001.py",
                     "core/__init__.py", "scripts/runtime_entrypoint.py",
                     "static/js/ckeditor-entry.js", "templates/index.html",
                     "adapters/mailcow/rspamd/opensigweave.lua"):
            path = root / file
            path.parent.mkdir(parents=True, exist_ok=True)
            data[file] = ("content of " + file).encode()
            path.write_bytes(data[file])
        return data

    def test_build_is_deterministic_and_excludes_development_material(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "source"
            root.mkdir()
            files = self._fixture(root)
            for excluded in ("tests/test_secret.py", ".github/workflows/tests.yml",
                             "docs/SECRET.md", "scripts/adapter_bootstrap.py",
                             "scripts/check_mailcow_modules.py", "scripts/mailcow_acl_trust.py",
                             "scripts/mailcow_compose_snapshot.py", "scripts/mailcow_lifecycle.py",
                             "scripts/mailcow_policy_mount.py", "scripts/mailcow_rspamd_runtime.py",
                             "scripts/mailcow_setup.py", "scripts/phase07_mailcow_preflight.py",
                             "scripts/sync_domain_policy.py"):
                loc = root / excluded
                loc.parent.mkdir(parents=True, exist_ok=True)
                loc.write_text("do not ship")
                files[excluded] = loc.read_bytes()
            first, second = Path(work) / "a.tar.gz", Path(work) / "b.tar.gz"
            one = pkg.build(root, self.SHA, first, list(files))
            two = pkg.build(root, self.SHA, second, list(files))
            self.assertEqual(one, two)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as archive:
                names = {x.name for x in archive.getmembers()}
                self.assertEqual(names, {p for p in files if pkg._allowed(p)} | {pkg.MANIFEST})
            destination_parent = Path(work) / "private"
            destination_parent.mkdir(mode=0o700)
            dest = destination_parent / "beta-src"
            manifest = pkg.verify_and_stage(first, one, self.SHA, dest)
            self.assertEqual(manifest["revision"], self.SHA)
            self.assertEqual((dest / "branding/logo.svg").read_bytes(), files["branding/logo.svg"])
            self.assertEqual((dest / "branding/logo.svg").stat().st_mode & 0o777, 0o644)
            self.assertEqual((dest / "migrations").stat().st_mode & 0o777, 0o755)
            self.assertEqual((dest / "src/main.py").stat().st_mode & 0o777, 0o644)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
            self.assertFalse((dest / "tests").exists())
            self.assertFalse((dest / ".github").exists())
            self.assertFalse((dest / "docs").exists())
            self.assertFalse((dest / "scripts/adapter_bootstrap.py").exists())
            for path in (
                "scripts/check_mailcow_modules.py", "scripts/mailcow_acl_trust.py",
                "scripts/mailcow_compose_snapshot.py", "scripts/mailcow_lifecycle.py",
                "scripts/mailcow_policy_mount.py", "scripts/mailcow_rspamd_runtime.py",
                "scripts/mailcow_setup.py", "scripts/phase07_mailcow_preflight.py",
                "scripts/sync_domain_policy.py",
            ):
                self.assertFalse((dest / path).exists(), path)

    def test_untrusted_sha_revision_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "source"
            root.mkdir()
            files = self._fixture(root)
            path = Path(work) / "package.tar.gz"
            digest = pkg.build(root, self.SHA, path, list(files))
            private = Path(work) / "private"
            private.mkdir(mode=0o700)
            for bad_digest, bad_sha in (("0" * 64, self.SHA), (digest, "0" * 40),
                                        ("invalid", self.SHA)):
                with self.subTest(digest=bad_digest, revision=bad_sha):
                    with self.assertRaises(pkg.BundleError):
                        pkg.verify_and_stage(path, bad_digest, bad_sha, private / "beta")
            link = private / "symlink"
            link.symlink_to(path)
            with self.assertRaises(pkg.BundleError):
                pkg.verify_and_stage(link, digest, self.SHA, private / "beta")

    def test_refuses_untrusted_source_symlinks_and_changed_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "source"
            root.mkdir()
            files = self._fixture(root)
            (root / "branding/logo.svg").unlink()
            (root / "branding/logo.svg").symlink_to(root / "src/main.py")
            with self.assertRaises(pkg.BundleError):
                pkg.build(root, self.SHA, Path(work) / "pkg.tar.gz", list(files))

    def test_archive_rejects_traversal_and_unsafe_tar_members_even_with_valid_outer_digest(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "source"
            root.mkdir()
            files = self._fixture(root)
            good = Path(work) / "good.tar.gz"
            pkg.build(root, self.SHA, good, list(files))
            with tarfile.open(good) as original:
                members = [(m, original.extractfile(m).read()) for m in original.getmembers()]
            private = Path(work) / "private"
            private.mkdir(mode=0o700)
            for path, is_symlink in (("../outside", False), ("scripts/rogue", True),
                                     (".env", False)):
                altered = Path(work) / ("malicious-" + str(is_symlink) + path.replace("/", "_") + ".tar.gz")
                with tarfile.open(altered, "w:gz") as archive:
                    for item, payload in members:
                        if item.name == "src/main.py":
                            item = tarfile.TarInfo(path)
                            if is_symlink:
                                item.type = tarfile.SYMTYPE
                                item.linkname = "/etc/passwd"
                            else:
                                item.size = len(payload)
                            archive.addfile(item, None if is_symlink else io.BytesIO(payload))
                        else:
                            archive.addfile(item, io.BytesIO(payload))
                digest = hashlib.sha256(altered.read_bytes()).hexdigest()
                with self.subTest(path=path, symlink=is_symlink), self.assertRaises(pkg.BundleError):
                    pkg.verify_and_stage(altered, digest, self.SHA, private / "output")
                self.assertFalse((private / "output").exists())

    def test_oversized_tar_member_is_blocked_before_decompression(self):
        with tempfile.TemporaryDirectory() as work:
            private = Path(work) / "private"
            private.mkdir(mode=0o700)
            oversized = Path(work) / "huge.tar.gz"
            with tarfile.open(oversized, "w:gz") as archive:
                item = tarfile.TarInfo("src/main.py")
                item.size = pkg.MAX_FILE_BYTES + 1
                archive.addfile(item, io.BytesIO(b"X" * item.size))
            digest = hashlib.sha256(oversized.read_bytes()).hexdigest()
            with self.assertRaises(pkg.BundleError):
                pkg.verify_and_stage(oversized, digest, self.SHA, private / "source")
            self.assertFalse((private / "source").exists())

    def test_modified_source_payload_with_valid_archive_digest_is_blocked(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "source"
            root.mkdir()
            files = self._fixture(root)
            good = Path(work) / "good.tar.gz"
            pkg.build(root, self.SHA, good, list(files))
            private = Path(work) / "private"
            private.mkdir(mode=0o700)
            tampered = Path(work) / "tampered.tar.gz"
            with tarfile.open(good) as original, tarfile.open(tampered, "w:gz") as malicious:
                for item in original.getmembers():
                    payload = original.extractfile(item).read()
                    if item.name == "src/main.py":
                        payload = b"malicious but not manifested"
                        item.size = len(payload)
                    malicious.addfile(item, io.BytesIO(payload))
            with self.assertRaises(pkg.BundleError):
                pkg.verify_and_stage(
                    tampered, hashlib.sha256(tampered.read_bytes()).hexdigest(),
                    self.SHA, private / "source"
                )
            self.assertFalse((private / "source").exists())

    def test_real_repository_sources_cover_every_direct_docker_copy(self):
        # Tests run on the exact Git checkout in CI and fail when Dockerfile
        # adds an unsupported path or required source disappears.
        root = Path(__file__).resolve().parents[1]
        import re
        dockerfile = (root / "Dockerfile").read_text()
        names = pkg.tracked_checkout(root, subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True).strip())
        selected = {name for name in names if pkg._allowed(name)}
        for path in pkg.ROOT_FILES:
            self.assertIn(path, selected)
        for group in pkg.DIRECTORIES:
            self.assertTrue(any(x.startswith(group + "/") for x in selected), group)
        # COPY . . is intentionally confined by the explicit package
        # inventory; multi-stage copies refer to files built in another stage.
        self.assertIn("COPY . .", dockerfile)
        for line in dockerfile.splitlines():
            if not line.startswith("COPY ") or line.startswith("COPY --from="):
                continue
            args = line.split()[1:]
            self.assertNotEqual(len(args), 0)
            for source in args[:-1]:
                if source in (".",):
                    continue
                if source.endswith("/"):
                    self.assertTrue(any(x.startswith(source) for x in selected), source)
                else:
                    self.assertIn(source, selected, source)
        with tempfile.TemporaryDirectory() as work:
            archive = Path(work) / "beta.tar.gz"
            digest = pkg.build(root, subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
                archive, names)
            parent = Path(work) / "private"
            parent.mkdir(mode=0o700)
            dest = parent / "source"
            pkg.verify_and_stage(archive, digest, subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(), dest)
            self.assertTrue((dest / "Dockerfile").is_file())
            self.assertFalse((dest / ".git").exists())


if __name__ == "__main__":
    unittest.main()
