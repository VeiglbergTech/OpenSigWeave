"""Regression tests for explicit trusted Mailcow ACL administrator authorization."""
import json
import os
from pathlib import Path
import pwd
import struct
import tempfile
import unittest
from unittest.mock import patch

from scripts import mailcow_acl_trust as trust
from scripts import mailcow_policy_mount as mount


def _pack_acl(*entries: tuple[int, int, int]) -> bytes:
    """Pack Linux POSIX ACL v2 binary xattr payload."""
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in entries)


class MailcowAclTrustTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "mailcow-dockerized"
        self.root.mkdir(mode=0o755)
        self.private_dir = base / "private"
        self.private_dir.mkdir(mode=0o700)

        p1 = patch.object(trust, "PRIVATE_DIR", self.private_dir)
        p1.start()
        self.addCleanup(p1.stop)

        # Pick a real non-root local user on this Linux host
        non_root = [u for u in pwd.getpwall() if u.pw_uid > 0]
        self.assertTrue(non_root, "Expected at least one non-root local user")
        self.admin = non_root[0]
        self.other = non_root[1] if len(non_root) > 1 else None

    def _patch_trust_io(self):
        p_td = patch.object(trust.mount, "_trusted_directory", lambda path, create=False: None)
        p_pr = patch.object(
            trust.mount,
            "_protected_regular",
            lambda path, limit=65536: path.read_bytes() if path.exists() else None,
        )
        p_td.start()
        p_pr.start()
        self.addCleanup(p_td.stop)
        self.addCleanup(p_pr.stop)

    def test_wal_test_01_reproduced_acl_rejected_then_authorized_and_revoked(self):
        self._patch_trust_io()
        # WAL-TEST-01: named user rwx + mask rwx + default ACL
        wal_acl = _pack_acl(
            (mount._ACL_TAG_USER, 0x07, self.admin.pw_uid),
            (mount._ACL_TAG_MASK, 0x07, 0xFFFFFFFF),
        )
        with patch.object(mount, "_root_docker_socket_group", return_value=None), \
             patch.object(os, "getxattr", return_value=wal_acl):
            # 1. Rejected by default with rich diagnostics
            detail = mount._acl_writer_detail(self.root, allowed_uids=frozenset())
            self.assertIsNotNone(detail)
            reason, extra = detail
            self.assertEqual(reason, f"ACCESS_ACL_UID_{self.admin.pw_uid}_WRITABLE")
            self.assertIn(f"principal={self.admin.pw_name}(uid={self.admin.pw_uid})", extra)
            self.assertIn("perm=rwx", extra)
            self.assertIn("action=authorize-mailcow-admin", extra)

            # 2. Explicitly authorize the admin
            record = trust.authorize_admin(self.root, self.admin.pw_name)
            self.assertEqual([a["uid"] for a in record["trusted_admins"]], [self.admin.pw_uid])
            allowed = trust.load_trusted_uids(self.root)
            self.assertEqual(allowed, frozenset({self.admin.pw_uid}))

            # 3. Now accepted for Mailcow path
            self.assertIsNone(mount._acl_writer(self.root, allowed_uids=allowed))

            # 4. Revoke authorization -> immediately rejected again
            trust.revoke_admin(self.root, self.admin.pw_name)
            self.assertEqual(trust.load_trusted_uids(self.root), frozenset())
            self.assertIsNotNone(mount._acl_writer(self.root, allowed_uids=frozenset()))

    def test_effective_acl_mask_removes_write_without_needing_authorization(self):
        # User has rwx, but mask is r-x (0x05) -> effective perm has no write
        masked_acl = _pack_acl(
            (mount._ACL_TAG_USER, 0x07, self.admin.pw_uid),
            (mount._ACL_TAG_MASK, 0x05, 0xFFFFFFFF),
        )
        with patch.object(mount, "_root_docker_socket_group", return_value=None), \
             patch.object(os, "getxattr", return_value=masked_acl):
            self.assertIsNone(mount._acl_writer(self.root, allowed_uids=frozenset()))

    def test_newly_added_unauthorized_acl_user_rejected_immediately(self):
        if self.other is None:
            self.skipTest("Requires at least two non-root local users")
        self._patch_trust_io()
        trust.authorize_admin(self.root, self.admin.pw_name)
        allowed = trust.load_trusted_uids(self.root)

        two_users_acl = _pack_acl(
            (mount._ACL_TAG_USER, 0x07, self.admin.pw_uid),
            (mount._ACL_TAG_USER, 0x06, self.other.pw_uid),
            (mount._ACL_TAG_MASK, 0x07, 0xFFFFFFFF),
        )
        with patch.object(mount, "_root_docker_socket_group", return_value=None), \
             patch.object(os, "getxattr", return_value=two_users_acl):
            writer = mount._acl_writer(self.root, allowed_uids=allowed)
            self.assertIsNotNone(writer)
            self.assertIn(f"UID_{self.other.pw_uid}_WRITABLE", writer)

    def test_group_membership_change_rejects_untrusted_member(self):
        self._patch_trust_io()
        trust.authorize_admin(self.root, self.admin.pw_name)
        allowed = trust.load_trusted_uids(self.root)

        with patch.object(mount, "_root_docker_socket_group", return_value=None), \
             patch.object(mount, "_root_group_private", return_value=False), \
             patch.object(trust, "group_member_uids", return_value={self.admin.pw_uid}):
            self.assertTrue(mount._group_all_trusted(1234, allowed))

        # A second unauthorized user joins the group -> immediately rejected
        with patch.object(mount, "_root_docker_socket_group", return_value=None), \
             patch.object(mount, "_root_group_private", return_value=False), \
             patch.object(trust, "group_member_uids", return_value={self.admin.pw_uid, 99999}):
            self.assertFalse(mount._group_all_trusted(1234, allowed))

    def test_unknown_identity_and_tampered_trust_store_rejected(self):
        self._patch_trust_io()
        with self.assertRaisesRegex(ValueError, "UNKNOWN_MAILCOW_ADMIN_IDENTITY"):
            trust.authorize_admin(self.root, "nonexistent-osw-user-xyz-999")

        # Corrupt trust store JSON
        (self.private_dir / trust.TRUST_FILENAME).write_text("{corrupt", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "TRUST_STORE_CORRUPT"):
            trust.load_trust_record(self.root)

        # Symlink trust store
        outside = self.root / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        tp = self.private_dir / trust.TRUST_FILENAME
        tp.unlink()
        tp.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "TRUST_STORE_SYMLINK_REJECTED"):
            trust.load_trust_record(self.root)

    def test_osw_private_directory_never_accepts_mailcow_admin_acl(self):
        # Even if a Mailcow admin is authorized, _trusted_directory without mailcow_root
        # uses allowed_uids=frozenset() and rejects the ACL.
        wal_acl = _pack_acl(
            (mount._ACL_TAG_USER, 0x07, self.admin.pw_uid),
            (mount._ACL_TAG_MASK, 0x07, 0xFFFFFFFF),
        )
        with patch.object(mount, "_root_docker_socket_group", return_value=None), \
             patch.object(os, "getxattr", return_value=wal_acl):
            self.assertIsNotNone(mount._acl_writer(self.private_dir))

    def test_existing_installation_without_trust_store_and_unchanged_mailcow_perms(self):
        self._patch_trust_io()
        mode_before = self.root.stat().st_mode
        self.assertIsNone(trust.load_trust_record(self.root))
        self.assertEqual(trust.load_trusted_uids(self.root), frozenset())
        self.assertEqual(self.root.stat().st_mode, mode_before)

    def test_signed_package_assets_match_mailcow_setup_source_inventory(self):
        from scripts import adapter_package as pkg
        from scripts import mailcow_setup as setup
        expected = {
            *(setup.SOURCE_PATHS.get(name, name) for name in setup.FILES),
            setup.SOURCE_PATHS["scripts/sync_domain_policy.py"],
            setup.SOURCE_PATHS["scripts/mailcow_setup.py"],
            *(setup.SOURCE_PATHS.get(name, name) for name in (
                setup.MOUNT_HELPER, setup.LOCK_HELPER, setup.MANAGER_HELPER,
                setup.LIFECYCLE_HELPER, setup.PACKAGE_HELPER,
                setup.DISTRIBUTION_HELPER, setup.TRUST_HELPER,
                setup.COMPOSE_SNAPSHOT_HELPER, setup.ACL_TRUST_HELPER,
                setup.RSPAMD_RUNTIME_HELPER)),
        }
        self.assertEqual(set(pkg.ASSETS), expected)
        self.assertEqual(list(pkg.ASSETS), sorted(pkg.ASSETS))

    def test_real_linux_posix_acl_xattr_end_to_end(self):
        """Exercise real kernel system.posix_acl_access/default xattrs on disk."""
        self._patch_trust_io()
        # Full minimal valid Linux POSIX ACL v2: USER_OBJ, USER(admin), GROUP_OBJ, MASK, OTHER
        uid = self.admin.pw_uid
        acl_access = _pack_acl(
            (0x01, 0x07, 0xFFFFFFFF),  # ACL_USER_OBJ: rwx
            (mount._ACL_TAG_USER, 0x07, uid),  # ACL_USER: rwx
            (0x04, 0x07, 0xFFFFFFFF),  # ACL_GROUP_OBJ: rwx
            (mount._ACL_TAG_MASK, 0x07, 0xFFFFFFFF),  # ACL_MASK: rwx
            (0x20, 0x05, 0xFFFFFFFF),  # ACL_OTHER: r-x
        )
        try:
            os.setxattr(self.root, "system.posix_acl_access", acl_access)
            os.setxattr(self.root, "system.posix_acl_default", acl_access)
        except OSError as exc:
            self.skipTest(f"Filesystem does not allow POSIX ACL xattr write: {exc}")

        before_access = os.getxattr(self.root, "system.posix_acl_access")
        before_default = os.getxattr(self.root, "system.posix_acl_default")

        with patch.object(mount, "_root_docker_socket_group", return_value=None):
            # 1. Unauthorized WAL-TEST-01 layout rejected from real kernel xattr
            detail = mount._acl_writer_detail(self.root, allowed_uids=frozenset())
            self.assertIsNotNone(detail)
            self.assertEqual(detail[0], f"ACCESS_ACL_UID_{uid}_WRITABLE")
            self.assertIn("perm=rwx", detail[1])

            # 2. Explicit authorization allows it
            trust.authorize_admin(self.root, self.admin.pw_name)
            allowed = trust.load_trusted_uids(self.root)
            self.assertIsNone(mount._acl_writer(self.root, allowed_uids=allowed))

            # 3. Permission drift: another user added to real ACL -> immediately rejected
            if self.other is not None:
                drifted = _pack_acl(
                    (0x01, 0x07, 0xFFFFFFFF),
                    (mount._ACL_TAG_USER, 0x07, uid),
                    (mount._ACL_TAG_USER, 0x06, self.other.pw_uid),
                    (0x04, 0x07, 0xFFFFFFFF),
                    (mount._ACL_TAG_MASK, 0x07, 0xFFFFFFFF),
                    (0x20, 0x05, 0xFFFFFFFF),
                )
                os.setxattr(self.root, "system.posix_acl_access", drifted)
                self.assertEqual(
                    mount._acl_writer(self.root, allowed_uids=allowed),
                    f"ACCESS_ACL_UID_{self.other.pw_uid}_WRITABLE",
                )
                os.setxattr(self.root, "system.posix_acl_access", acl_access)

            # 4. Revocation immediately rejects again
            trust.revoke_admin(self.root, self.admin.pw_name)
            self.assertEqual(
                mount._acl_writer(self.root, allowed_uids=trust.load_trusted_uids(self.root)),
                f"ACCESS_ACL_UID_{uid}_WRITABLE",
            )

        # 5. Mailcow ACL xattrs were never modified by OpenSigWeave
        self.assertEqual(os.getxattr(self.root, "system.posix_acl_access"), before_access)
        self.assertEqual(os.getxattr(self.root, "system.posix_acl_default"), before_default)


if __name__ == "__main__":
    unittest.main()
