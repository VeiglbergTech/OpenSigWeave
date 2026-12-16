"""Offline external policy mount contract; no real Mailcow changes."""
import copy
import os
from pathlib import Path
import struct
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


    @staticmethod
    def acl(*entries):
        return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)

    def test_acl_mask_and_named_untrusted_writer(self):
        acl = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0), (16, 5, 0), (32, 5, 0))
        def xattr(path, name, **kwargs):
            if name.endswith("_access"):
                return acl
            raise OSError(__import__("errno").ENODATA, "no default")
        with patch.object(mount.os, "getxattr", side_effect=xattr):
            self.assertIsNone(mount._acl_writer(Path("/opt/mailcow-dockerized")))
        acl = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0), (16, 7, 0), (32, 5, 0))
        with patch.object(mount.os, "getxattr", side_effect=xattr):
            self.assertEqual(mount._acl_writer(Path("/opt/mailcow-dockerized")),
                             "ACCESS_ACL_UID_1000_WRITABLE")

    def test_acl_default_inheritance_and_rejection(self):
        default = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0), (16, 7, 0), (32, 5, 0))
        def xattr(path, name, **kwargs):
            if name.endswith("_default"):
                return default
            raise OSError(__import__("errno").ENODATA, "no access")
        with patch.object(mount.os, "getxattr", side_effect=xattr):
            self.assertEqual(mount._acl_writer(Path("/opt")), "DEFAULT_ACL_UID_1000_WRITABLE")

    def test_acl_parser_rejects_bad_binary_and_unreadable_metadata(self):
        with patch.object(mount.os, "getxattr", return_value=b"unsafe"):
            with self.assertRaisesRegex(ValueError, "MALFORMED_POSIX_ACL"):
                mount._acl_writer(Path("/opt"))
        with patch.object(mount.os, "getxattr", side_effect=OSError(__import__("errno").EACCES, "denied")):
            with self.assertRaisesRegex(ValueError, "ACL_READ_FAILED"):
                mount._acl_writer(Path("/opt"))

    def test_root_group_membership_must_be_exclusive(self):
        from types import SimpleNamespace
        with patch.object(mount.grp, "getgrgid", return_value=SimpleNamespace(gr_mem=[])), patch.object(
                mount.pwd, "getpwall", return_value=[SimpleNamespace(pw_uid=0,pw_gid=0)]):
            self.assertTrue(mount._root_group_private())
        with patch.object(mount.grp, "getgrgid", return_value=SimpleNamespace(gr_mem=[])), patch.object(
                mount.pwd, "getpwall", return_value=[SimpleNamespace(pw_uid=0,pw_gid=0),
                                                      SimpleNamespace(pw_uid=1000,pw_gid=0)]):
            self.assertFalse(mount._root_group_private())

    def test_path_diagnostic_and_symlink_refusal(self):
        import stat
        from types import SimpleNamespace
        def fake_lstat(path):
            mode = (stat.S_IFLNK | 0o777) if str(path) == "/opt/linked" else (stat.S_IFDIR | 0o755)
            return SimpleNamespace(st_mode=mode, st_uid=0, st_gid=0)
        with patch.object(mount.os, "geteuid", return_value=0), patch.object(
                mount.Path, "lstat", fake_lstat), patch.object(
                mount.os, "getxattr", side_effect=OSError(__import__("errno").ENODATA, "no acl")):
            with self.assertRaisesRegex(ValueError, "OSW-BST-002 path=/opt/linked reason=NOT_ROOT_OWNED_DIRECTORY"):
                mount._trusted_directory(Path("/opt/linked"))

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


if __name__ == "__main__":
    unittest.main()
