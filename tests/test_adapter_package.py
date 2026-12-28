"""Offline release package trust tests using an ephemeral Ed25519 key."""
import copy
import gzip
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from scripts import adapter_package as pkg


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        for name in pkg.ASSETS:
            p = self.source / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(("fixture: " + name).encode())
        self.key = self.root / "test-only.pem"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "Ed25519",
                        "-out", str(self.key)], check=True, capture_output=True)
        self.key.chmod(0o600)
        self.public = pkg._openssl("pkey", "-in", str(self.key), "-pubout")
        self.key_id = pkg._key_id(self.public, self.root)
        self.now = 1800000000
        self.detected = dict(zip(pkg.PROFILE_FIELDS, (
            "ubuntu", "24.04", "x86_64", "3.12.3", "255", "2.40.0",
            "fixture-mailcow", "4.2.3", "2026.12-beta",
        )))
        self.detected["rspamd_capabilities"] = ["rspamadm_configtest"]
        self.profile = dict({key: self.detected[key] for key in pkg.PROFILE_FIELDS},
                            evidence_commit="a"*40, evidence_run_id=123)
        self.args = dict(adapter_version="0.1.0", manager_version="0.1.0", channel="beta",
                         revision="a"*40, sequence=1, issued_at=self.now,
                         expires_at=self.now+3600, key_id=self.key_id, profiles=[self.profile])
        self.raw, self.archive = pkg.build(self.source, **self.args)
        self.sig, _ = pkg.sign_manifest(self.raw, self.key)

    def verify(self, **kw):
        args = dict(raw=self.raw, signature=self.sig, archive=self.archive,
                    public_key=self.public, pinned_key_id=self.key_id, channel="beta",
                    release=pkg.release_id("0.1.0", "beta"), detected=self.detected,
                    now=self.now)
        args.update(kw)
        return pkg.verify(**args)

    def test_reproducible_build_and_real_signature(self):
        self.assertEqual(pkg.build(self.source, **self.args), (self.raw, self.archive))
        result = self.verify()
        self.assertEqual(tuple(result.files), pkg.ASSETS)
        self.assertEqual(result.manifest_sha256, pkg.digest(self.raw))
        self.assertEqual(pkg.sign_manifest(self.raw, self.key)[0], self.sig)

    def test_modified_manifest_signature_and_archive_rejected(self):
        for changes in ({"raw": self.raw.replace(b'"sequence":1', b'"sequence":2')},
                        {"signature": bytes([self.sig[0]^1])+self.sig[1:]},
                        {"archive": self.archive+b"extra"}):
            with self.subTest(changes=list(changes)):
                with self.assertRaises(pkg.PackageError):
                    self.verify(**changes)

    def test_wrong_trust_root_channel_release_and_expiry(self):
        for changes in ({"pinned_key_id": "b"*64}, {"channel": "stable"},
                        {"release": "adapter-mailcow-rspamd-0.2.0-beta"},
                        {"now": self.now+3600}):
            with self.subTest(changes=changes):
                with self.assertRaises(pkg.PackageError):
                    self.verify(**changes)

    def test_exact_compatibility_and_evidence(self):
        self.assertEqual(self.verify(detected=dict(self.detected, rspamd="4.3.2-dev")).manifest_sha256,
                         pkg.digest(self.raw))
        self.assertEqual(self.verify(detected=dict(self.detected, rspamd="5.1.0")).manifest_sha256,
                         pkg.digest(self.raw))
        without_capability = dict(self.detected, rspamd="4.3.2-dev")
        del without_capability["rspamd_capabilities"]
        with self.assertRaisesRegex(pkg.PackageError, "UNQUALIFIED_RSPAMD_RUNTIME"):
            self.verify(detected=without_capability)
        with self.assertRaisesRegex(pkg.PackageError, "UNTESTED"):
            self.verify(detected=dict(self.detected, compose="2.41.0"))
        with self.assertRaisesRegex(pkg.PackageError, "EVIDENCE_COMMIT"):
            pkg.build(self.source, **dict(self.args, profiles=[
                dict(self.profile, evidence_commit="b"*40)]))

    def test_duplicate_json_and_noncanonical_signed_manifest(self):
        raw = self.raw.replace(b'"sequence":1', b'"sequence":1,"sequence":1')
        sig, _ = pkg.sign_manifest(raw, self.key)
        with self.assertRaisesRegex(pkg.PackageError, "DUPLICATE"):
            self.verify(raw=raw, signature=sig)
        raw = json.dumps(json.loads(self.raw), indent=2).encode()
        sig, _ = pkg.sign_manifest(raw, self.key)
        with self.assertRaisesRegex(pkg.PackageError, "NONCANONICAL"):
            self.verify(raw=raw, signature=sig)

    def test_even_signed_malicious_archive_members_are_rejected(self):
        for kind in ("traversal", "symlink", "duplicate", "extra"):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for i, name in enumerate(pkg.ASSETS):
                    content = (self.source / name).read_bytes()
                    info = tarfile.TarInfo(name)
                    info.mode = 0o644
                    info.size = len(content)
                    if i == 0 and kind == "traversal":
                        info.name = "../outside"
                    if i == 0 and kind == "symlink":
                        info.type = tarfile.SYMTYPE
                        info.linkname = "/etc/passwd"
                        info.size = 0
                    if i == 1 and kind == "duplicate":
                        info.name = pkg.ASSETS[0]
                    tar.addfile(info, io.BytesIO(content) if info.isreg() else None)
                if kind == "extra":
                    extra = tarfile.TarInfo("unexpected")
                    tar.addfile(extra)
            archive = gzip.compress(out.getvalue(), mtime=0)
            m = copy.deepcopy(json.loads(self.raw))
            m["archive"].update(size=len(archive), sha256=pkg.digest(archive))
            raw = pkg.canonical(m)
            sig, _ = pkg.sign_manifest(raw, self.key)
            with self.subTest(kind=kind):
                with self.assertRaises(pkg.PackageError):
                    self.verify(raw=raw, signature=sig, archive=archive)

    def test_symlinked_build_source_rejected(self):
        path = self.source / pkg.ASSETS[0]
        path.unlink()
        path.symlink_to(self.key)
        with self.assertRaises(pkg.PackageError):
            pkg.build(self.source, **self.args)

    def test_private_key_permission_required(self):
        self.key.chmod(0o644)
        with self.assertRaisesRegex(pkg.PackageError, "UNSAFE_SIGNING_KEY"):
            pkg.sign_manifest(self.raw, self.key)


if __name__ == "__main__":
    unittest.main()
