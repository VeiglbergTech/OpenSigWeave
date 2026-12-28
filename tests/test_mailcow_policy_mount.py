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
        with patch.object(mount.os, "getxattr", side_effect=xattr), patch.object(
                mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid == 0):
            self.assertIsNone(mount._acl_writer(Path("/opt/mailcow-dockerized")))
        acl = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0), (16, 7, 0), (32, 5, 0))
        with patch.object(mount.os, "getxattr", side_effect=xattr), patch.object(
                mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid == 0):
            self.assertEqual(mount._acl_writer(Path("/opt/mailcow-dockerized")),
                             "ACCESS_ACL_UID_1000_WRITABLE")

    def test_acl_default_inheritance_and_rejection(self):
        default = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0), (16, 7, 0), (32, 5, 0))
        def xattr(path, name, **kwargs):
            if name.endswith("_default"):
                return default
            raise OSError(__import__("errno").ENODATA, "no access")
        with patch.object(mount.os, "getxattr", side_effect=xattr), patch.object(
                mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid == 0):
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
            with self.assertRaisesRegex(ValueError, "OSW-BST-002 path=/opt/linked reason=SYMLINKED_DIRECTORY"):
                mount._trusted_directory(Path("/opt/linked"))


    def test_writeable_mailcow_parent_is_never_used_for_privileged_activation(self):
        import stat
        from types import SimpleNamespace
        def fake_lstat(path):
            path = str(path)
            is_mailcow = path == "/opt/mailcow-dockerized"
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | (0o775 if is_mailcow else 0o755),
                st_uid=0, st_gid=0)
        acl = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0),
                       (16, 7, 0), (32, 5, 0))
        def fake_xattr(path, name, **kwargs):
            if str(path) == "/opt/mailcow-dockerized" and name.endswith("_access"):
                return acl
            raise OSError(__import__("errno").ENODATA, "no ACL")
        with patch.object(mount.os, "geteuid", return_value=0), patch.object(
                mount.Path, "lstat", fake_lstat), patch.object(
                    mount.os, "getxattr", side_effect=fake_xattr), patch.object(
                    mount, "_root_group_private", return_value=True), patch.object(
                    mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid == 0), patch.object(
                    mount.Path, "mkdir") as mkdir:
            with self.assertRaisesRegex(ValueError, "OSW-BST-002 path=/opt/mailcow-dockerized reason=ACCESS_ACL_UID_1000_WRITABLE"):
                mount._trusted_directory(Path("/opt/mailcow-dockerized/data/conf/osw-adapter/private"), create=True)
            mkdir.assert_not_called()

    def test_root_owned_regular_file_refuses_symlink_and_link_replacement(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            actual = root / "regular"
            actual.write_bytes(b"fixture")
            linked = root / "linked"
            linked.symlink_to(actual)
            with self.assertRaisesRegex(ValueError, "OSW-BST-002 path=.*linked reason=UNTRUSTED_MANAGED_FILE"):
                mount._protected_regular(linked)
            # Multiple hard links permit untracked replacement of a privileged input.
            other = root / "second"
            os.link(actual, other)
            with self.assertRaisesRegex(ValueError, "OSW-BST-002 path=.*regular reason=UNTRUSTED_MANAGED_FILE"):
                mount._protected_regular(actual)

    def test_explicit_root_equivalent_acl_principal_needs_root_served_socket(self):
        from types import SimpleNamespace
        uid = 1000
        account = SimpleNamespace(pw_name="trusted-test-user", pw_gid=1000)
        with patch.object(mount, "_root_docker_socket_group", return_value=None), patch.object(
                mount.pwd, "getpwuid", return_value=account), patch.object(
                mount.os, "getgrouplist", return_value=[1000, 998]):
            self.assertFalse(mount._root_equivalent_acl_uid(uid))
        with patch.object(mount, "_root_docker_socket_group", return_value=998), patch.object(
                mount.pwd, "getpwuid", return_value=account), patch.object(
                mount.os, "getgrouplist", return_value=[1000, 998]):
            self.assertTrue(mount._root_equivalent_acl_uid(uid))
        with patch.object(mount, "_root_docker_socket_group", return_value=998), patch.object(
                mount.pwd, "getpwuid", return_value=account), patch.object(
                mount.os, "getgrouplist", return_value=[1000]):
            self.assertFalse(mount._root_equivalent_acl_uid(uid))

    def test_root_equivalent_acl_is_not_a_blanket_user_allowlist(self):
        from errno import ENODATA
        acl = self.acl((1, 7, 0), (2, 7, 1000), (2, 7, 1001),
                       (4, 5, 0), (16, 7, 0), (32, 5, 0))
        def fake_xattr(path, name, **kwargs):
            if name.endswith("_access"):
                return acl
            raise OSError(ENODATA, "no inherited ACL")
        with patch.object(mount.os, "getxattr", side_effect=fake_xattr), patch.object(
                mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid in (0, 1000)):
            self.assertEqual(mount._acl_writer(Path("/opt/mailcow-dockerized")),
                             "ACCESS_ACL_UID_1001_WRITABLE")
        with patch.object(mount.os, "getxattr", side_effect=fake_xattr), patch.object(
                mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid in (0, 1000, 1001)):
            self.assertIsNone(mount._acl_writer(Path("/opt/mailcow-dockerized")))


    def test_existing_root_group_and_root_equivalent_named_acl_is_accepted_unchanged(self):
        import stat
        from errno import ENODATA
        from types import SimpleNamespace
        root = Path("/opt/mailcow-dockerized/data/conf/rspamd")
        acl = self.acl((1, 7, 0), (2, 7, 1000), (4, 5, 0),
                       (16, 7, 0), (32, 5, 0))
        def fake_lstat(path):
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | (0o775 if str(path).startswith("/opt/mailcow-dockerized") else 0o755),
                st_uid=0, st_gid=0)
        def fake_xattr(path, name, **kwargs):
            if str(path).startswith("/opt/mailcow-dockerized") and name.endswith(("_default", "_access")):
                return acl
            raise OSError(ENODATA, "no ACL")
        with patch.object(mount.os, "geteuid", return_value=0), patch.object(
                mount.Path, "lstat", fake_lstat), patch.object(
                mount.os, "getxattr", side_effect=fake_xattr), patch.object(
                mount, "_root_group_private", return_value=True), patch.object(
                mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid in (0, 1000)), patch.object(
                mount.Path, "mkdir") as mkdir:
            mount._trusted_directory(root)
            mkdir.assert_not_called()

    def test_docker_socket_authorization_fails_closed_for_non_root_daemon(self):
        import stat
        from types import SimpleNamespace
        base = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0, st_gid=998,
                               st_dev=1, st_ino=2)
        class Client:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def settimeout(self, value): pass
            def connect(self, path): pass
            def getsockopt(self, level, option, size): return struct.pack("3i", 1, 1000, 998)
        def stat_path(path):
            return base if path == "/run" else sock
        with patch.object(mount.os, "lstat", side_effect=stat_path), patch.object(
                mount.grp, "getgrgid", return_value=SimpleNamespace(gr_name="docker")), patch.object(
                mount.socket, "socket", return_value=Client()), patch.object(
                mount.subprocess, "run") as docker:
            self.assertIsNone(mount._root_docker_socket_group())
            docker.assert_not_called()
            
    def test_root_served_socket_must_have_unrestricted_rootful_docker_api(self):
        import json
        import stat
        from types import SimpleNamespace
        root = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0,
                               st_gid=998, st_dev=1, st_ino=2)
        class Client:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def settimeout(self, value): pass
            def connect(self, path): pass
            def getsockopt(self, level, option, size): return struct.pack("3i", 1, 0, 0)
        def fake_lstat(path):
            return root if path == "/run" else sock
        response = lambda payload: SimpleNamespace(stdout=json.dumps(payload))
        base = {"ServerVersion": "29.0", "Plugins": {"Authorization": []},
                "SecurityOptions": ["name=seccomp,profile=builtin"]}
        with patch.object(mount.os, "lstat", side_effect=fake_lstat), patch.object(
                mount.grp, "getgrgid", return_value=SimpleNamespace(gr_name="docker")), patch.object(
                mount.socket, "socket", return_value=Client()), patch.object(
                mount.subprocess, "run") as docker:
            for info, expected in (
                (base, 998),
                ({**base, "Rootless": True}, None),
                ({**base, "SecurityOptions": ["name=userns"]}, None),
                ({**base, "Plugins": {"Authorization": ["approval-plugin"]}}, None)):
                docker.return_value = response(info)
                self.assertEqual(mount._root_docker_socket_group(), expected)
            
    def test_protected_regular_rejects_named_acl_writer_on_open_inode(self):
        import errno
        import stat
        from types import SimpleNamespace
        data = b"managed fixture"
        access = self.acl((1, 7, 0), (2, 6, 1000), (4, 4, 0),
                          (16, 6, 0), (32, 4, 0))
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "managed.json"
            path.write_bytes(data)
            # CI is non-root: test mode/owner independently from actual host.
            original_lstat = path.lstat()
            meta = SimpleNamespace(st_mode=stat.S_IFREG | 0o640,
                                   st_nlink=1, st_uid=0, st_gid=0,
                                   st_size=len(data), st_dev=original_lstat.st_dev,
                                   st_ino=original_lstat.st_ino)
            actual_fstat = os.fstat
            def xattr(value, kind, **kwargs):
                if isinstance(value, int):
                    if kind.endswith("_access"):
                        return access
                    raise OSError(errno.ENODATA, "no default")
                raise AssertionError("ACL must be checked on the opened file descriptor")
            with patch.object(mount.Path, "lstat", return_value=meta), patch.object(
                    mount.os, "fstat", return_value=meta), patch.object(
                    mount.os, "getxattr", side_effect=xattr), patch.object(
                    mount, "_root_equivalent_acl_uid", side_effect=lambda uid: uid == 0):
                with self.assertRaisesRegex(ValueError, "MANAGED_FILE_ACCESS_ACL_UID_1000_WRITABLE"):
                    mount._protected_regular(path)

    def test_docker_group_verification_is_never_cached_across_acl_checks(self):
        import inspect
        self.assertFalse(hasattr(mount._root_docker_socket_group, "cache_info"))
        with patch.object(mount, "_root_docker_socket_group", side_effect=[998, None]), patch.object(
                mount.pwd, "getpwuid") as account, patch.object(
                mount.os, "getgrouplist", return_value=[998]):
            account.return_value.pw_name = "fixture"
            account.return_value.pw_gid = 1000
            self.assertTrue(mount._root_equivalent_acl_uid(1000))
            self.assertFalse(mount._root_equivalent_acl_uid(1000))

    def test_open_regular_rejects_symlinked_ancestor_even_if_final_is_regular(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            actual = root / "trusted"
            actual.mkdir()
            (actual / "managed.json").write_bytes(b"fixture")
            (root / "alias").symlink_to(actual, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "UNTRUSTED_MANAGED_FILE"):
                mount._open_regular_no_symlink_ancestors(root / "alias" / "managed.json")

    def test_open_regular_pins_directory_inode_before_accessing_file(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "parent"
            source.mkdir()
            target = source / "data"
            target.write_bytes(b"original")
            fd = mount._open_regular_no_symlink_ancestors(target)
            try:
                source.rename(root / "renamed")
                replacement = root / "parent"
                replacement.mkdir()
                (replacement / "data").write_bytes(b"attacker")
                self.assertEqual(os.read(fd, 100), b"original")
            finally:
                os.close(fd)


    def test_protected_key_staging_requires_private_parent_without_rewriting_acl(self):
        with tempfile.TemporaryDirectory() as name:
            parent = Path(name)
            policy = parent / "policy"
            key = "a" * 40
            with patch.object(mount, "KEY_DIRECTORY", policy), patch.object(
                    mount, "_trusted_directory", side_effect=lambda path, create=False:
                                 path.mkdir(parents=True, exist_ok=True) if create else None) as trust:
                parent.chmod(0o755)
                with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_PARENT_NOT_PRIVATE"):
                    mount.stage_protected_engine_key(key)
                self.assertFalse(policy.exists())
                parent.chmod(0o700)
                path, sha = mount.stage_protected_engine_key(key)
                self.assertEqual(path, policy / "engine.key")
                self.assertEqual(mount.key_digest((key + "\n").encode()), sha)
                self.assertEqual(path.read_bytes(), (key + "\n").encode())
                self.assertEqual(path.stat().st_mode & 0o777, 0o644)
                with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_ALREADY_EXISTS"):
                    mount.stage_protected_engine_key(key)
                self.assertTrue(trust.called)

    def test_protected_key_staging_rejects_malformed_secret_before_filesystem(self):
        with patch.object(mount, "_trusted_directory") as trusted:
            for secret in ("short", "x" * 4097, "x" * 32 + "\n"):
                with self.subTest(secret_len=len(secret)), self.assertRaises(ValueError):
                    mount.stage_protected_engine_key(secret)
            trusted.assert_not_called()


    def test_staged_key_verification_and_rollback_are_integrity_bound(self):
        with tempfile.TemporaryDirectory() as name:
            parent = Path(name)
            parent.chmod(0o700)
            policy = parent / "policy"
            key = "a" * 40
            def trust(path, create=False):
                if create:
                    path.mkdir(parents=True, exist_ok=True)
            with patch.object(mount, "KEY_DIRECTORY", policy), patch.object(
                    mount, "_trusted_directory", side_effect=trust), patch.object(
                    mount, "_protected_regular", side_effect=lambda path, limit=4097: path.read_bytes() if path.exists() else None):
                path, sha = mount.stage_protected_engine_key(key)
                self.assertEqual(mount.verify_staged_engine_key(sha), path)
                with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_INTEGRITY_FAILED"):
                    mount.discard_staged_engine_key("0" * 64)
                self.assertTrue(path.exists())
                mount.discard_staged_engine_key(sha)
                self.assertFalse(path.exists())

    def test_staged_key_rollback_refuses_changed_permissions_and_content(self):
        with tempfile.TemporaryDirectory() as name:
            parent = Path(name)
            parent.chmod(0o700)
            policy = parent / "policy"
            def trust(path, create=False):
                if create:
                    path.mkdir(parents=True, exist_ok=True)
            with patch.object(mount, "KEY_DIRECTORY", policy), patch.object(
                    mount, "_trusted_directory", side_effect=trust), patch.object(
                    mount, "_protected_regular", side_effect=lambda path, limit=4097: path.read_bytes() if path.exists() else None):
                path, sha = mount.stage_protected_engine_key("k" * 40)
                path.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_MODE_INVALID"):
                    mount.discard_staged_engine_key(sha)
                path.chmod(0o644)
                path.write_bytes(b"modified")
                with self.assertRaisesRegex(ValueError, "PROTECTED_KEY_INTEGRITY_FAILED"):
                    mount.discard_staged_engine_key(sha)
                self.assertEqual(path.read_bytes(), b"modified")

    def test_external_policy_source_cannot_be_exposed_to_another_service(self):
        for source in (str(mount.POLICY_DIRECTORY),
                       str(mount.POLICY_DIRECTORY.parent)):
            with self.subTest(source=source):
                config = self.config()
                config["services"]["other"] = {"volumes": [
                    {"type": "bind", "source": source, "target": "/leak",
                     "read_only": True}]}
                with self.assertRaisesRegex(ValueError, "exposes private adapter storage"):
                    mount.verify_effective_config(config)

    def test_staged_key_parent_cannot_be_alias_mounted_to_other_services(self):
        with tempfile.TemporaryDirectory() as name:
            parent = Path(name)
            policy = parent / "policy"
            policy.mkdir()
            (policy / mount.PROTECTED_KEY_NAME).write_bytes(b"fixture")
            with patch.object(mount, "POLICY_DIRECTORY", policy):
                config = self.config()
                # self.config captures the patched expected policy path.
                config["services"]["other"] = {"volumes": [
                    {"type": "bind", "source": str(parent),
                     "target": "/shared", "read_only": True}]}
                with self.assertRaisesRegex(ValueError, "exposes private adapter storage"):
                    mount.verify_effective_config(config)
                config["services"].pop("other")
                config["volumes"] = {"leak": {"driver_opts": {"device": str(parent)}}}
                with self.assertRaisesRegex(ValueError, "Named volume aliases"):
                    mount.verify_effective_config(config)

    def test_key_mount_is_opt_in_and_never_uses_policy_source(self):
        with patch.object(mount, "KEY_MOUNT_ENABLED", False):
            base = mount.override_bytes()
            self.assertNotIn(mount.KEY_TARGET.encode(), base)
        with patch.object(mount, "KEY_MOUNT_ENABLED", True):
            data = mount.override_bytes()
            self.assertIn(mount.KEY_TARGET.encode(), data)
            self.assertIn(str(mount.KEY_DIRECTORY).encode(), data)
            self.assertNotEqual(base, data)

    def test_future_private_key_parent_isolation_checks_all_service_sources(self):
        base = self.config()
        with patch.object(mount, "KEY_DIRECTORY", Path("/var/lib/osw-private/key")):
            mount.verify_future_key_parent_isolation(base)
            injected = copy.deepcopy(base)
            injected["services"]["other"] = {"volumes": [
                {"type": "bind", "source": "/var/lib/osw-private", "target": "/leak",
                 "read_only": True}]}
            with self.assertRaisesRegex(ValueError, "future private Engine key"):
                mount.verify_future_key_parent_isolation(injected)
            injected = copy.deepcopy(base)
            injected["volumes"] = {"foreign": {"driver_opts": {
                "device": "/var/lib/osw-private/key"}}}
            with self.assertRaisesRegex(ValueError, "future private Engine key"):
                mount.verify_future_key_parent_isolation(injected)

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
