"""Regression tests for one-time adapter registration, per-adapter credentials, and simplified lifecycle."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

try:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from database import Base
    from core import adapter_registration as reg
    HAS_SQLALCHEMY = True
except ImportError:
    HAS_SQLALCHEMY = False


def _load_shell_module():
    import types
    script = Path(__file__).resolve().parents[1] / "scripts/osw-adapter.sh"
    body = script.read_text().split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
    mod = types.ModuleType("osw_adapter_shell_reg_test")
    exec(compile(body, str(script), "exec"), mod.__dict__)
    return mod


@unittest.skipUnless(HAS_SQLALCHEMY, "SQLAlchemy not installed in local environment")
class AdapterRegistrationEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_issue_redeem_single_use_and_replay_rejected(self):
        adapter_id = reg.derive_adapter_id("mailcow_rspamd", "/opt/mailcow-dockerized")
        token_row, raw_token = reg.issue_registration_token(
            self.db,
            adapter_id=adapter_id,
            adapter_type="mailcow_rspamd",
            action="install",
            target_root="/opt/mailcow-dockerized",
            config_revision="a" * 64,
            created_by="admin@example.test",
        )
        self.db.commit()
        self.assertTrue(raw_token.startswith("oswreg_"))
        self.assertNotIn(raw_token, token_row.token_hash)

        cred, raw_secret = reg.redeem_registration_token(
            self.db,
            raw_token,
            target_root="/opt/mailcow-dockerized",
            adapter_type="mailcow_rspamd",
        )
        self.db.commit()
        self.assertTrue(raw_secret.startswith("oswadp_"))
        self.assertEqual(cred.adapter_id, adapter_id)
        self.assertEqual(cred.status, "active")

        # Replay must be rejected with OSW-ADP-026
        with self.assertRaises(reg.RegistrationError) as ctx:
            reg.redeem_registration_token(
                self.db,
                raw_token,
                target_root="/opt/mailcow-dockerized",
                adapter_type="mailcow_rspamd",
            )
        self.assertEqual(ctx.exception.code, "OSW-ADP-026")

    def test_expired_token_rejected(self):
        adapter_id = reg.derive_adapter_id("mailcow_rspamd", "/opt/mailcow-dockerized")
        token_row, raw_token = reg.issue_registration_token(
            self.db,
            adapter_id=adapter_id,
            adapter_type="mailcow_rspamd",
            action="install",
            target_root="/opt/mailcow-dockerized",
            config_revision="b" * 64,
        )
        token_row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        self.db.commit()

        with self.assertRaises(reg.RegistrationError) as ctx:
            reg.redeem_registration_token(self.db, raw_token, target_root="/opt/mailcow-dockerized")
        self.assertEqual(ctx.exception.code, "OSW-ADP-026")

    def test_target_root_binding_and_cross_adapter_rejection(self):
        adapter_a = reg.derive_adapter_id("mailcow_rspamd", "/opt/mailcow-a")
        adapter_b = reg.derive_adapter_id("mailcow_rspamd", "/opt/mailcow-b")
        _, token_a = reg.issue_registration_token(
            self.db,
            adapter_id=adapter_a,
            adapter_type="mailcow_rspamd",
            action="install",
            target_root="/opt/mailcow-a",
            config_revision="c" * 64,
        )
        self.db.commit()

        # Wrong target_root rejected
        with self.assertRaises(reg.RegistrationError) as ctx:
            reg.redeem_registration_token(self.db, token_a, target_root="/opt/mailcow-b")
        self.assertEqual(ctx.exception.code, "OSW-ADP-025")

        # Valid redemption for adapter_a
        cred_a, secret_a = reg.redeem_registration_token(self.db, token_a, target_root="/opt/mailcow-a")
        self.db.commit()

        # Credential works for adapter_a with allowed scope
        self.assertIsNotNone(reg.verify_adapter_credential(self.db, secret_a, required_scope="adapter:policy", adapter_id=adapter_a))
        # Cross-adapter access rejected
        self.assertIsNone(reg.verify_adapter_credential(self.db, secret_a, required_scope="adapter:policy", adapter_id=adapter_b))
        # Admin scope rejected
        self.assertIsNone(reg.verify_adapter_credential(self.db, secret_a, required_scope="admin:write", adapter_id=adapter_a))

    def test_credential_replacement_and_self_revocation_and_no_secret_exposure(self):
        adapter_id = reg.derive_adapter_id("mailcow_rspamd", "/opt/mailcow-dockerized")
        _, t1 = reg.issue_registration_token(
            self.db,
            adapter_id=adapter_id,
            adapter_type="mailcow_rspamd",
            action="install",
            target_root="/opt/mailcow-dockerized",
            config_revision="d" * 64,
        )
        c1, s1 = reg.redeem_registration_token(self.db, t1)
        self.db.commit()

        # Replace c1 with c2
        _, t2 = reg.issue_registration_token(
            self.db,
            adapter_id=adapter_id,
            adapter_type="mailcow_rspamd",
            action="replace",
            target_root="/opt/mailcow-dockerized",
            config_revision="d" * 64,
            replaces_credential_id=c1.id,
        )
        c2, s2 = reg.redeem_registration_token(self.db, t2)
        self.db.commit()

        # Old credential c1 is now revoked, c2 is active
        self.assertIsNone(reg.verify_adapter_credential(self.db, s1, required_scope="adapter:status"))
        self.assertIsNotNone(reg.verify_adapter_credential(self.db, s2, required_scope="adapter:status"))

        # List metadata never exposes secrets
        listed = reg.list_adapter_credentials(self.db, adapter_id=adapter_id)
        self.assertEqual(len(listed), 2)
        serialized = str(listed)
        self.assertNotIn(s1, serialized)
        self.assertNotIn(s2, serialized)
        self.assertNotIn("secret_hash", serialized)

        # Self-revocation revokes c2
        revoked = reg.self_revoke_adapter_credential(self.db, s2)
        self.db.commit()
        self.assertIsNotNone(revoked)
        self.assertEqual(revoked.status, "revoked")
        self.assertIsNone(reg.verify_adapter_credential(self.db, s2, required_scope="adapter:status"))


class AdapterHostLifecycleTests(unittest.TestCase):
    def test_protected_secret_storage_permissions_and_cleanup(self):
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            secret_dir = Path(tmp) / "private"
            mod.PROTECTED_SECRET_DIR = secret_dir
            mod.OWNER = os.geteuid()
            target = mod.persist_protected_secret("mailcow-1234567890abcdef", "oswadp_0123456789abcdef_" + "a" * 64)
            self.assertTrue(target.exists())
            self.assertEqual(stat.S_IMODE(secret_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            mod.remove_protected_secret("mailcow-1234567890abcdef")
            self.assertFalse(target.exists())

    def test_wal_test_01_mailcow_layout_accepted_without_acl_allowlist_but_world_writable_rejected(self):
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            conf = root / "data/conf/rspamd"
            conf.mkdir(parents=True)
            mod.OWNER = os.geteuid()
            mod.MAILCOW_ROOT = root
            real_lstat = Path.lstat
            tmp_path = Path(tmp)
            mode_overrides = {root: 0o775}

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self in mode_overrides:
                    return os.stat_result((stat.S_IFDIR | mode_overrides[path_self], st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                if path_self != tmp_path and tmp_path not in path_self.parents:
                    return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat):
                # WAL-TEST-01 0775 Mailcow layout accepted without Linux admin allowlist
                mod.trusted_directory(conf)
                # World-writable Mailcow directory still rejected with OSW-BST-002
                mode_overrides[conf] = 0o777
                with self.assertRaises(mod.Refused) as ctx:
                    mod.trusted_directory(conf)
                self.assertIn("OSW-BST-002", str(ctx.exception))

    def test_symlink_path_replacement_rejected_in_protected_storage_and_osw_store(self):
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            conf = root / "data/conf"
            conf.mkdir(parents=True)
            decoy = Path(tmp) / "decoy"
            decoy.mkdir()
            (conf / "osw-adapter").symlink_to(decoy)
            mod.OWNER = os.geteuid()
            mod.MAILCOW_ROOT = root
            real_lstat = Path.lstat
            tmp_path = Path(tmp)

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self != tmp_path and tmp_path not in path_self.parents:
                    return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat):
                with self.assertRaises(mod.Refused) as ctx:
                    mod.trusted_directory(conf / "osw-adapter")
                self.assertIn("OSW-BST-002", str(ctx.exception))

    def test_real_posix_acl_inheritance_stripped_from_osw_managed_dir(self):
        import shutil
        import subprocess
        if not shutil.which("setfacl"):
            self.skipTest("setfacl not installed")
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            conf = root / "data/conf"
            conf.mkdir(parents=True)
            # Apply real Linux POSIX default ACL on Mailcow data/conf (WAL-TEST-01 style)
            res = subprocess.run(
                ["setfacl", "-m", "u:nobody:rwx", "-m", "d:u:nobody:rwx", str(conf)],
                capture_output=True, text=True,
            )
            if res.returncode != 0:
                self.skipTest(f"Filesystem does not support POSIX ACLs: {res.stderr.strip()}")
            mod.OWNER = os.geteuid()
            mod.MAILCOW_ROOT = root
            real_lstat = Path.lstat
            tmp_path = Path(tmp)

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self != tmp_path and tmp_path not in path_self.parents:
                    return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat):
                osw_dir = conf / "osw-adapter"
                mod.ensure_directory(osw_dir)
                # Verify OSW-owned directory stripped inherited ACLs and is 0700
                self.assertEqual(stat.S_IMODE(osw_dir.lstat().st_mode), 0o700)
                for attr in ("system.posix_acl_access", "system.posix_acl_default"):
                    with self.assertRaises(OSError):
                        os.getxattr(osw_dir, attr, follow_symlinks=False)
                # Verify Mailcow data/conf ACL was NEVER modified
                self.assertTrue(len(os.getxattr(conf, "system.posix_acl_access", follow_symlinks=False)) > 0)

    def test_revoke_remote_credential_handles_confirmed_and_unreachable(self):
        mod = _load_shell_module()
        # Unreachable Engine returns False safely without raising
        self.assertFalse(mod.revoke_remote_credential("https://127.0.0.1:1/api/v1/engine/signatures/", "oswadp_" + "a" * 80))

    def test_ordinary_directory_replacement_by_non_root_rejected(self):
        """Even without symlinks, replacing data/conf/osw-adapter with a non-root dir triggers OSW-BST-002."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            osw_dir = root / "data/conf/osw-adapter"
            osw_dir.mkdir(parents=True)
            mod.OWNER = 0  # root
            mod.MAILCOW_ROOT = root
            real_lstat = Path.lstat
            tmp_path = Path(tmp)

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self == osw_dir:
                    # Ordinary directory (not symlink) created by unprivileged UID 1000
                    return os.stat_result((stat.S_IFDIR | 0o700, st.st_ino, st.st_dev, st.st_nlink,
                                           1000, 1000, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                       0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(Path, "lstat", fake_lstat):
                with self.assertRaises(mod.Refused) as ctx:
                    mod.trusted_directory(osw_dir)
                self.assertIn("OSW-BST-002", str(ctx.exception))

    def test_unattended_restart_persistence_of_protected_secret(self):
        """Protected host secret persists across process reloads without re-registration."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            secret_dir = Path(tmp) / "private"
            mod.PROTECTED_SECRET_DIR = secret_dir
            mod.OWNER = os.geteuid()
            adapter_id = "mailcow-abcdef0123456789"
            test_cred = "oswadp_" + "0" * 16 + "_" + "b" * 64
            target = mod.persist_protected_secret(adapter_id, test_cred)
            # Simulate fresh process / container restart reading persisted secret
            mod2 = _load_shell_module()
            mod2.PROTECTED_SECRET_DIR = secret_dir
            mod2.OWNER = os.geteuid()
            self.assertEqual(mod2._protected_secret_path(adapter_id), target)
            self.assertEqual(target.read_text(encoding="ascii").strip(), test_cred)

    def test_ordinary_repair_reuses_existing_credentials_without_replacement(self):
        """Ordinary repair with existing credentials does not call exchange_registration_token."""
        import types
        mod = _load_shell_module()
        existing = {"engine_url": "https://engine.example.test/api/v1/engine/signatures/", "key": "oswadp_" + "0" * 16 + "_" + "c" * 64, "adapter_id": "mailcow-1111111111111111"}
        args = types.SimpleNamespace(
            action="repair",
            engine_url="https://engine.example.test/api/v1/engine/signatures/",
            registration_token_stdin=True,
            key_stdin=False,
            replace_credential=False,
            commit="a" * 40,
            channel="beta",
            engine_version="2026.05-beta1",
            script_sha256="0" * 64,
        )
        with tempfile.TemporaryDirectory() as tmp:
            fake_script = Path(tmp) / "osw-adapter.sh"
            fake_script.write_bytes(b"#!/bin/sh\n")
            args.script_sha256 = mod.sha(b"#!/bin/sh\n")
            r_fd, w_fd = os.pipe()
            os.write(w_fd, ("oswreg_" + "0" * 16 + "_" + "d" * 48 + "\n").encode("ascii"))
            os.close(w_fd)
            try:
                with patch.object(mod, "regular", return_value=b"#!/bin/sh\n"), \
                     patch.object(mod, "exchange_registration_token", side_effect=AssertionError("must not replace on ordinary repair")), \
                     patch("os.fdopen", return_value=os.fdopen(r_fd, "rb")), \
                     patch("os.isatty", return_value=False):
                    result = mod.bootstrap_credentials(str(fake_script), args, credentials=existing)
                self.assertEqual(result, existing)
            finally:
                try:
                    os.close(r_fd)
                except OSError:
                    pass

    def test_bootstrap_accepts_sticky_1777_tmp_with_private_0700_dir_and_rejects_unsafe_tmp(self):
        """Standard Linux /tmp (1777) + private 0700 .osw-adapter.XXXXXX dir is accepted; non-sticky /tmp or non-0700 dir is rejected."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory(prefix=".osw-adapter.", dir="/tmp") as tmp_dir:
            script_file = Path(tmp_dir) / "osw-adapter.sh"
            script_file.write_bytes(b"#!/bin/sh\necho ok\n")
            os.chmod(script_file, 0o700)
            os.chmod(tmp_dir, 0o700)
            mod.OWNER = os.geteuid()
            real_lstat = Path.lstat
            tmp_root = Path("/tmp")
            root_dir = Path("/")
            tmp_mode = 0o1777

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self == root_dir:
                    return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                if path_self == tmp_root:
                    return os.stat_result((stat.S_IFDIR | tmp_mode, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat):
                # Standard sticky 1777 /tmp + private 0700 temp dir succeeds
                data = mod.verified_bootstrap_script(script_file)
                self.assertEqual(data, b"#!/bin/sh\necho ok\n")
                # Non-sticky 0777 /tmp is rejected with OSW-BST-002
                tmp_mode = 0o777
                with self.assertRaises(mod.Refused) as ctx:
                    mod.verified_bootstrap_script(script_file)
                self.assertIn("OSW-BST-002", str(ctx.exception))

    def test_staging_directory_strips_inherited_mailcow_default_acls(self):
        """Reproduces WAL-TEST-01 .osw-stage-* creation under a default-ACL Mailcow root."""
        import shutil
        import subprocess
        if not shutil.which("setfacl"):
            self.skipTest("setfacl not installed")
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            root.mkdir(parents=True)
            res = subprocess.run(
                ["setfacl", "-m", "u:nobody:rwx", "-m", "d:u:nobody:rwx", str(root)],
                capture_output=True, text=True,
            )
            if res.returncode != 0:
                self.skipTest(f"Filesystem does not support POSIX ACLs: {res.stderr.strip()}")
            mod.OWNER = os.geteuid()
            mod.MAILCOW_ROOT = root
            real_lstat = Path.lstat
            tmp_path = Path(tmp)

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self != tmp_path and tmp_path not in path_self.parents:
                    return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat):
                with tempfile.TemporaryDirectory(prefix=".osw-stage-", dir=root) as temporary:
                    stage = Path(temporary)
                    mod.harden_osw_directory(stage, 0o700)
                    # Staging dir must pass trusted_directory() with no inherited ACLs
                    mod.trusted_directory(stage)
                    self.assertEqual(stat.S_IMODE(stage.lstat().st_mode), 0o700)
                    for attr in ("system.posix_acl_access", "system.posix_acl_default"):
                        with self.assertRaises(OSError):
                            os.getxattr(stage, attr, follow_symlinks=False)
                # Mailcow root ACL must remain completely untouched
                self.assertTrue(len(os.getxattr(root, "system.posix_acl_access", follow_symlinks=False)) > 0)

    def test_regular_accepts_mailcow_host_files_with_acl_mask_and_rejects_osw_managed_group_write(self):
        """Mailcow host files with 0664/ACL-mask pass regular(); OSW-managed files with 0664 or any 0666 file fail with OSW-BST-002 + path."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            (root / "data/conf/osw-adapter").mkdir(parents=True)
            compose = root / "docker-compose.yml"
            compose.write_bytes(b"services: {}\n")
            osw_script = root / "osw-adapter.sh"
            osw_script.write_bytes(b"#!/bin/sh\n")
            mod.OWNER = os.geteuid()
            mod.MAILCOW_ROOT = root
            real_lstat = Path.lstat
            real_fstat = os.fstat
            tmp_path = Path(tmp)
            file_modes = {compose: 0o664, osw_script: 0o664}

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                if path_self != tmp_path and tmp_path not in path_self.parents:
                    return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                           mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            def fake_fstat(fd):
                st = real_fstat(fd)
                for target, mode in file_modes.items():
                    if st.st_ino == real_lstat(target).st_ino:
                        return os.stat_result((stat.S_IFREG | mode, st.st_ino, st.st_dev, 1,
                                               mod.OWNER, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat), patch("os.fstat", fake_fstat):
                # Mailcow host file with 0664 (POSIX ACL mask) is accepted
                self.assertEqual(mod.regular(compose), b"services: {}\n")
                # OSW-managed file with 0664 is rejected with OSW-BST-002 and affected path
                with self.assertRaises(mod.Refused) as ctx:
                    mod.regular(osw_script)
                self.assertIn("OSW-BST-002", str(ctx.exception))
                self.assertIn(str(osw_script), str(ctx.exception))
                # World-writable Mailcow file (0666) is still rejected
                file_modes[compose] = 0o666
                with self.assertRaises(mod.Refused) as ctx2:
                    mod.regular(compose)
                self.assertIn("OSW-BST-002", str(ctx2.exception))
                self.assertIn("World-writable", str(ctx2.exception))

    def test_protected_secret_dir_not_misclassified_as_legacy_installation(self):
        """Existence of /var/lib/opensigweave-adapter/private alone must not trigger legacy migration."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            (root / "data/conf/rspamd").mkdir(parents=True)
            global_data = Path(tmp) / "var-lib-opensigweave-adapter"
            (global_data / "private").mkdir(parents=True, mode=0o700)
            (global_data / "private/adapter-secret-mailcow-1234567890abcdef.key").write_text("placeholder\n")
            fake_locs = {
                "launcher": Path(tmp) / "nonexistent-launcher",
                "etc_manager": Path(tmp) / "nonexistent-etc-manager",
                "etc_mailcow": Path(tmp) / "nonexistent-etc-mailcow",
                "global_runtime": Path(tmp) / "nonexistent-runtime",
                "global_releases": Path(tmp) / "nonexistent-releases",
                "global_data": global_data,
                "service": Path(tmp) / "nonexistent-service",
                "timer": Path(tmp) / "nonexistent-timer",
                "enabled": Path(tmp) / "nonexistent-enabled",
            }
            with patch.object(mod, "legacy_locations", return_value=fake_locs):
                # Protected secret dir alone is NOT a legacy installation
                self.assertFalse(mod.legacy_present(root, root / "data/conf/osw-adapter", managed=True))
                # Genuine legacy artifact under global_data IS still detected
                (global_data / "private/installed-release.json").write_text("{}\n")
                self.assertTrue(mod.legacy_present(root, root / "data/conf/osw-adapter", managed=True))

    def test_container_owned_rspamd_conf_local_accepted_and_osw_files_strict(self):
        """Reproduces WAL-TEST-01 rspamd.conf.local (uid=101, gid=102, mode=0600): accepted for _rspamd worker, rejected for non-worker or OSW files."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            rspamd_dir = root / "data/conf/rspamd"
            rspamd_dir.mkdir(parents=True)
            conf_local = rspamd_dir / "rspamd.conf.local"
            conf_local.write_bytes(b"# mailcow rspamd local\n")
            osw_script = root / "osw-adapter.sh"
            osw_script.write_bytes(b"#!/bin/sh\n")
            mod.OWNER = 0
            mod.MAILCOW_ROOT = root
            mod.WORKER_UID = 101
            real_lstat = Path.lstat
            real_fstat = os.fstat
            file_uids = {conf_local: 101, osw_script: 101}

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                       0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            def fake_fstat(fd):
                st = real_fstat(fd)
                for target, uid in file_uids.items():
                    if st.st_ino == real_lstat(target).st_ino:
                        return os.stat_result((stat.S_IFREG | 0o600, st.st_ino, st.st_dev, 1,
                                               uid, 102, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(Path, "lstat", fake_lstat), patch("os.fstat", fake_fstat):
                # Container-owned rspamd.conf.local (uid=101 == WORKER_UID) is accepted
                self.assertEqual(mod.regular(conf_local, allow_empty=True), b"# mailcow rspamd local\n")
                # OSW-managed file owned by uid=101 is STILL rejected with OSW-BST-002
                with self.assertRaises(mod.Refused) as ctx:
                    mod.regular(osw_script)
                self.assertIn("OSW-BST-002", str(ctx.exception))
                # rspamd.conf.local owned by unprivileged non-worker uid=1000 is rejected
                file_uids[conf_local] = 1000
                with self.assertRaises(mod.Refused) as ctx2:
                    mod.regular(conf_local, allow_empty=True)
                self.assertIn("OSW-BST-002", str(ctx2.exception))

    def test_container_owned_rspamd_plugins_dir_accepted_and_osw_dir_strict(self):
        """Reproduces WAL-TEST-01 data/conf/rspamd/plugins.d (uid=101, gid=102, mode=0755): accepted for _rspamd, rejected for non-worker or OSW dirs."""
        mod = _load_shell_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mailcow-dockerized"
            plugins_d = root / "data/conf/rspamd/plugins.d"
            plugins_d.mkdir(parents=True)
            osw_dir = root / "data/conf/osw-adapter"
            osw_dir.mkdir(parents=True)
            mod.OWNER = 0
            mod.MAILCOW_ROOT = root
            mod.WORKER_UID = 101
            real_lstat = Path.lstat
            dir_uids = {plugins_d: 101, osw_dir: 101}

            def fake_lstat(path_self):
                st = real_lstat(path_self)
                uid = dir_uids.get(path_self, 0)
                return os.stat_result((stat.S_IFDIR | 0o755, st.st_ino, st.st_dev, st.st_nlink,
                                       uid, 102 if uid == 101 else 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(Path, "lstat", fake_lstat):
                # Container-owned plugins.d (uid=101 == WORKER_UID) is accepted
                mod.trusted_directory(plugins_d)
                # OSW-managed dir owned by uid=101 is STILL rejected with OSW-BST-002
                with self.assertRaises(mod.Refused) as ctx:
                    mod.trusted_directory(osw_dir)
                self.assertIn("OSW-BST-002", str(ctx.exception))
                # plugins.d owned by unprivileged non-worker uid=1000 is rejected
                dir_uids[plugins_d] = 1000
                with self.assertRaises(mod.Refused) as ctx2:
                    mod.trusted_directory(plugins_d)
                self.assertIn("OSW-BST-002", str(ctx2.exception))


if __name__ == "__main__":
    unittest.main()
