"""Offline external policy mount contract; no real Mailcow changes."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import mailcow_policy_mount as mount


class PolicyMountTests(unittest.TestCase):
    def config(self):
        return {"name": "mailcow", "services": {mount.SERVICE: {"volumes": [
            {"type": "bind", "source": str(mount.POLICY_DIRECTORY),
             "target": mount.POLICY_TARGET, "read_only": True}
        ]}}}

    def test_exact_effective_bind(self):
        self.assertEqual(mount.verify_effective_config(self.config()), "mailcow")
        for update in ({"read_only": False}, {"source": "/tmp/foreign"},
                       {"type": "volume"}, {"target": "/tmp/other"}):
            config = self.config()
            config["services"][mount.SERVICE]["volumes"][0].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                mount.verify_effective_config(config)

    def test_shadowing_and_writable_aliases_rejected(self):
        for other in (
            {"type": "bind", "source": "/tmp/other", "target": "/etc"},
            {"type": "bind", "source": "/tmp/other", "target": mount.POLICY_TARGET + "/policy.json"},
            {"type": "bind", "source": "/var/lib", "target": "/other"},
            {"type": "bind", "source": str(mount.POLICY_DIRECTORY), "target": "/other"},
            {"type": "bind", "source": str(mount.POLICY_DIRECTORY),
             "target": mount.POLICY_TARGET, "read_only": True},
        ):
            config = self.config()
            config["services"][mount.SERVICE]["volumes"].append(other)
            with self.subTest(other=other), self.assertRaises(ValueError):
                mount.verify_effective_config(config)

    def test_live_mount_project_identity_and_read_only(self):
        container = {
            "Config": {"Labels": {"com.docker.compose.project": "mailcow",
                                   "com.docker.compose.service": mount.SERVICE}},
            "State": {"Running": True},
            "Mounts": [{"Type": "bind", "Source": str(mount.POLICY_DIRECTORY),
                        "Destination": mount.POLICY_TARGET, "RW": False}],
        }
        mount.verify_live_container(container, project="mailcow")
        for key, value in (("RW", True), ("Source", "/tmp/foreign")):
            bad = copy.deepcopy(container)
            bad["Mounts"][0][key] = value
            with self.assertRaises(ValueError):
                mount.verify_live_container(bad, project="mailcow")
        with self.assertRaises(ValueError):
            mount.verify_live_container(container, project="foreign")

    def test_removed_mount_must_be_absent_in_effective_and_live_config(self):
        empty = self.config()
        empty["services"][mount.SERVICE]["volumes"] = []
        self.assertEqual(mount.verify_effective_config(empty, required=False), "mailcow")
        with self.assertRaises(ValueError):
            mount.verify_effective_config(self.config(), required=False)
        container = {
            "Config": {"Labels": {"com.docker.compose.project": "mailcow",
                                   "com.docker.compose.service": mount.SERVICE}},
            "State": {"Running": True},
            "Mounts": [],
        }
        mount.verify_live_container(container, project="mailcow", required=False)
        container["Mounts"] = [{"Type": "bind", "Source": str(mount.POLICY_DIRECTORY),
                                 "Destination": mount.POLICY_TARGET, "RW": False}]
        with self.assertRaises(ValueError):
            mount.verify_live_container(container, project="mailcow", required=False)

    def test_override_only_mounts_directory_not_secret(self):
        raw = mount.override_bytes()
        self.assertIn(str(mount.POLICY_DIRECTORY).encode(), raw)
        self.assertIn(b'"read_only": true', raw)
        self.assertNotIn(b"engine.key", raw)
        self.assertNotIn(b"policy.json", raw)

    def test_exclusive_publication_never_replaces_foreign_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / mount.OVERRIDE_NAME
            path.write_bytes(b"foreign")
            with self.assertRaises(FileExistsError):
                mount._create_exclusive(path, mount.override_bytes())
            self.assertEqual(path.read_bytes(), b"foreign")
            path.unlink()
            mount._create_exclusive(path, mount.override_bytes())
            self.assertEqual(path.read_bytes(), mount.override_bytes())
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_foreign_override_even_if_identical_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docker-compose.yml").write_bytes(b"base")
            foreign = root / mount.OVERRIDE_NAME
            foreign.write_bytes(mount.override_bytes())
            with patch.object(mount, "_trusted_directory"), patch.object(
                    mount, "_protected_regular", side_effect=lambda p: p.read_bytes()):
                with self.assertRaisesRegex(ValueError, "Foreign"):
                    mount.plan_override(root)
                self.assertEqual(mount.plan_override(root, recorded_sha=mount._sha(foreign.read_bytes())), foreign)
                foreign.write_bytes(b"locally modified")
                with self.assertRaises(ValueError):
                    mount.plan_override(root, recorded_sha=mount._sha(mount.override_bytes()))
            self.assertEqual(foreign.read_bytes(), b"locally modified")

    def test_default_compose_ignores_override_rolls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docker-compose.yml").write_bytes(b"base")
            baseline = self.config()
            baseline["services"][mount.SERVICE]["volumes"] = []
            with patch.object(mount, "_trusted_directory"), patch.object(
                    mount, "_protected_regular", side_effect=lambda p: p.read_bytes()), patch.object(
                    mount, "effective_config", return_value=baseline):
                with self.assertRaisesRegex(ValueError, "not present"):
                    mount.publish_override(root)
            self.assertFalse((root / mount.OVERRIDE_NAME).exists())
            self.assertEqual((root / "docker-compose.yml").read_bytes(), b"base")

    def test_default_compose_mount_and_idempotent_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docker-compose.yml").write_bytes(b"base")
            baseline = self.config()
            baseline["services"][mount.SERVICE]["volumes"] = []
            with patch.object(mount, "_trusted_directory"), patch.object(
                    mount, "_protected_regular", side_effect=lambda p: p.read_bytes()), patch.object(
                    mount, "effective_config", side_effect=[baseline, self.config(), self.config()]):
                sha = mount.publish_override(root)
                self.assertEqual(mount.publish_override(root, recorded_sha=sha), sha)
                mount.remove_owned_override(root, sha)
            self.assertFalse((root / mount.OVERRIDE_NAME).exists())

    def test_symlink_override_is_not_adopted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docker-compose.yml").write_bytes(b"base")
            foreign = root / "foreign"
            foreign.write_bytes(mount.override_bytes())
            path = root / mount.OVERRIDE_NAME
            path.symlink_to(foreign)
            with patch.object(mount, "_trusted_directory"), patch.object(
                    mount, "_protected_regular", wraps=mount._protected_regular):
                with self.assertRaises(ValueError):
                    mount.plan_override(root, recorded_sha=mount._sha(foreign.read_bytes()))
            self.assertTrue(path.is_symlink())
            self.assertEqual(foreign.read_bytes(), mount.override_bytes())


    def test_posix_acl_detects_effective_named_writers(self):
        import struct
        from unittest.mock import patch
        def acl(*entries):
            return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
        user = (mount._ACL_TAG_USER, 0o7, 1001)
        mask_write = (mount._ACL_TAG_MASK, 0o7, 0)
        mask_read = (mount._ACL_TAG_MASK, 0o5, 0)
        path = Path("/opt/mailcow-dockerized/data/conf/rspamd")
        with patch.object(mount.os, "getxattr", return_value=acl(user, mask_write)):
            with self.assertRaisesRegex(ValueError, "UID 1001"):
                mount._check_acl_boundary(path, directory=False)
        with patch.object(mount.os, "getxattr", return_value=acl(user, mask_read)):
            mount._check_acl_boundary(path, directory=False)

    def test_default_acl_rejected_without_modifying_mailcow(self):
        import struct
        from unittest.mock import patch
        path = Path("/opt/mailcow-dockerized/data/conf/rspamd")
        def acl(*entries):
            return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
        named = acl((mount._ACL_TAG_USER, 0o7, 1001),
                    (mount._ACL_TAG_MASK, 0o7, 0))
        def getxattr(_path, attr, **kwargs):
            if attr.endswith("_default"):
                return named
            raise OSError(__import__("errno").ENODATA, "no ACL")
        with patch.object(mount.os, "getxattr", side_effect=getxattr):
            with self.assertRaisesRegex(ValueError, "inherited default ACL.*UID 1001"):
                mount._check_acl_boundary(path)

    def test_acl_missing_invalid_or_unreadable_is_handled_fail_closed(self):
        import errno
        from unittest.mock import patch
        path = Path("/opt/mailcow-dockerized/data/conf/rspamd")
        with patch.object(mount.os, "getxattr", side_effect=OSError(errno.ENODATA, "none")):
            mount._check_acl_boundary(path)
        with patch.object(mount.os, "getxattr", return_value=b"malformed"):
            with self.assertRaisesRegex(ValueError, "Invalid POSIX ACL"):
                mount._check_acl_boundary(path)
        with patch.object(mount.os, "getxattr", side_effect=OSError(errno.EACCES, "denied")):
            with self.assertRaisesRegex(ValueError, "Unable to inspect POSIX ACL"):
                mount._check_acl_boundary(path)

    def test_acl_group_and_other_writers_are_not_trusted_automatically(self):
        import struct
        from unittest.mock import patch
        path = Path("/opt/mailcow-dockerized")
        def raw(tag, perms, identity=0):
            return struct.pack("<I", 2) + struct.pack("<HHI", tag, perms, identity)
        for tag, principal in ((mount._ACL_TAG_GROUP_OBJ, "owning group"),
                               (mount._ACL_TAG_GROUP, "named GID 1002"),
                               (mount._ACL_TAG_OTHER, "other users")):
            with self.subTest(tag=tag), patch.object(mount.os, "getxattr",
                                                 return_value=raw(tag, 0o7, 1002)):
                with self.assertRaisesRegex(ValueError, principal):
                    mount._check_acl_boundary(path, directory=False)

    def test_symlink_and_untrusted_mode_remain_refused(self):
        import stat
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "actual").mkdir()
            (root / "alias").symlink_to(root / "actual")
            with patch.object(mount.os, "geteuid", return_value=0):
                with self.assertRaises(ValueError):
                    mount._trusted_directory(root / "alias")
            # The normal root requirement and writability checks remain mandatory.
            with patch.object(mount.os, "geteuid", return_value=1000):
                with self.assertRaisesRegex(ValueError, "require root"):
                    mount._trusted_directory(root)


if __name__ == "__main__":
    unittest.main()
