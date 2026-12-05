"""Release 2 backup failures: real age crypto when installed, private restore proof."""
from __future__ import annotations

import errno
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from backup_archive import create_archive, extract_archive, write_manifest
from backup_encryption import (
    BackupEncryptionError, decrypt_and_verify_archive, encrypt_archive,
)
from backup_restore_proof import (
    PROOF_NAME, RestoreProofError, read_restore_proof, write_restore_proof,
)


class RestoreProofTests(unittest.TestCase):
    def test_receipt_requires_verified_private_new_target(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            archive = root / "encrypted.age"
            archive.write_bytes(b"encrypted test data")
            target = root / "restore"
            target.mkdir(mode=0o700)
            proof = write_restore_proof(
                archive, target, project="osw-test-restore", revision="0023_test",
            )
            data = read_restore_proof(proof)
            self.assertEqual(data["format"], "opensigweave-fresh-restore-v1")
            self.assertEqual(len(data["encrypted_archive_sha256"]), 64)
            self.assertEqual(stat.S_IMODE(proof.stat().st_mode), 0o600)
            self.assertNotIn(str(archive), proof.read_text())
            self.assertNotIn(str(target), proof.read_text())
            with self.assertRaises(RestoreProofError):
                write_restore_proof(
                    archive, target, project="osw-test-restore", revision="0023_test",
                )
            target.chmod(0o755)
            with self.assertRaises(RestoreProofError):
                write_restore_proof(
                    archive, target, project="other-test", revision="0023_test",
                )
            target.chmod(0o700)
            proof.chmod(0o644)
            with self.assertRaises(RestoreProofError):
                read_restore_proof(proof)

    def test_symlink_or_failed_restore_cannot_issue_receipt(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            archive = root / "archive.age"
            archive.write_bytes(b"age")
            restore = root / "restore"
            restore.mkdir(mode=0o700)
            foreign = root / "foreign"
            foreign.mkdir()
            linked = root / "redirect"
            linked.symlink_to(foreign, target_is_directory=True)
            with self.assertRaises(RestoreProofError):
                write_restore_proof(archive, linked, project="osw-test", revision="r1")
            self.assertFalse((foreign / PROOF_NAME).exists())
            with self.assertRaises(RestoreProofError):
                write_restore_proof(root / "missing.age", restore,
                                    project="osw-test", revision="r1")
            self.assertFalse((restore / PROOF_NAME).exists())


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),
                     "Actual age and age-keygen are required for crypto integration")
class RealAgeRecoveryTests(unittest.TestCase):
    def test_create_verify_extract_compare_and_wrong_key_tamper(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            (source / "database").mkdir(parents=True)
            (source / "data" / "signatures" / "sig-v1").mkdir(parents=True)
            (source / "data" / "idp-config").mkdir(parents=True)
            (source / "deployment").mkdir()
            (source / "database" / "opensigweave.dump").write_bytes(b"PGDMP data-probe")
            (source / "data" / "signatures" / "sig-v1" / "signature.html").write_bytes(b"<b>v1</b>")
            (source / "data" / "idp-config" / "ldap.env").write_bytes(b"LDAP_BIND_PASSWORD=test-secret")
            (source / "deployment" / "env.enc").write_bytes(b"age encrypted environment placeholder")
            write_manifest(source, {"backup_kind": "application"})
            plaintext = root / "backup.tar.gz"
            create_archive(source, plaintext)
            first = root / "first.age"
            identity = root / "identity.txt"
            wrong_key = root / "other-identity.txt"
            subprocess.run(["age-keygen", "-o", str(identity)], capture_output=True, check=True)
            subprocess.run(["age-keygen", "-o", str(wrong_key)], capture_output=True, check=True)
            identity.chmod(0o600)
            wrong_key.chmod(0o600)
            recipient = subprocess.run(["age-keygen", "-y", str(identity)],
                                       capture_output=True, text=True, check=True).stdout.strip()
            encrypt_archive(plaintext, first, recipient)
            self.assertNotIn(b"LDAP_BIND_PASSWORD", first.read_bytes())
            self.assertEqual(decrypt_and_verify_archive(first, identity)["metadata"]["backup_kind"],
                             "application")
            with self.assertRaises(BackupEncryptionError):
                decrypt_and_verify_archive(first, wrong_key)
            mutated = root / "mutated.age"
            data = bytearray(first.read_bytes())
            data[-1] ^= 0x7f
            mutated.write_bytes(data)
            with self.assertRaises(BackupEncryptionError):
                decrypt_and_verify_archive(mutated, identity)
            recovered = root / "restored"
            with patch("backup_encryption.decrypt_archive") as wrapper:
                # The verified plaintext is only used for private extraction;
                # age decryption and manifest validation were tested above.
                wrapper.return_value = plaintext
            extract_archive(plaintext, recovered)
            for relative in (
                "database/opensigweave.dump",
                "data/signatures/sig-v1/signature.html",
                "data/idp-config/ldap.env",
                "deployment/env.enc",
            ):
                self.assertEqual((source / relative).read_bytes(),
                                 (recovered / relative).read_bytes())

    def test_disk_full_during_encryption_does_not_replace_previous_archive(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            source.mkdir()
            (source / "data.txt").write_text("protected")
            write_manifest(source)
            plain = root / "plain.tar.gz"
            create_archive(source, plain)
            previous = root / "previous.age"
            previous.write_bytes(b"old retained recovery archive")
            def disk_full(*args, **kwargs):
                raise OSError(errno.ENOSPC, "simulated full backup disk")
            with patch("backup_encryption._run_age", side_effect=disk_full):
                with self.assertRaises(BackupEncryptionError):
                    encrypt_archive(plain, root / "new.age", "age1test")
            self.assertFalse((root / "new.age").exists())
            self.assertEqual(previous.read_bytes(), b"old retained recovery archive")
            self.assertFalse(list(root.glob(".opensigweave-age-*.tmp")))


if __name__ == "__main__":
    unittest.main()
