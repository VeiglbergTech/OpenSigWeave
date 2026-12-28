"""Ownership-proven legacy migration with actual files and mocked host runtime."""
import contextlib
import io
import json
import os
import pwd
import secrets
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from tests import test_shell_adapter_lifecycle as fixtures


# Reuse the original fixture without inheriting and duplicating all of its tests.
class LegacyMigrationTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ShellLifecycleTests('test_shell_help_and_inventory_agree')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.f = fixture
        self.s = fixture.s
        self.root = fixture.root
        self.life = fixture.life
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        globals_dir = self.root.parent / 'legacy-global'
        globals_dir.mkdir()
        self.paths = self.s.legacy_locations(self.root)
        for name in ('etc_manager', 'etc_mailcow', 'global_runtime', 'global_releases', 'global_data', 'launcher', 'service', 'timer', 'enabled'):
            self.paths[name] = globals_dir / name
        self.paths['enabled'] = globals_dir / 'timers.target.wants' / self.s.TIMER_NAME
        self.stack.enter_context(patch.object(self.s, 'legacy_locations', return_value=self.paths))
        self.stack.enter_context(patch.object(self.s, 'legacy_lock', side_effect=contextlib.nullcontext))
        self.systemctl = self.stack.enter_context(patch.object(self.s, 'legacy_systemctl'))
        self.stack.enter_context(patch.object(self.s, 'legacy_unit_state', return_value=True))
        self.legacy_container = self.stack.enter_context(patch.object(self.s, 'legacy_container', side_effect=self.old_config))
        self.stack.enter_context(patch.object(self.s, 'compose', side_effect=self.compose))
        self.s.legacy_present.side_effect = lambda root, store, managed=False: any(os.path.lexists(self.paths[name]) for name in ('launcher','service','timer'))
        self.local = True
        self.policy_mount = True
        self.old_raw = b''

    @staticmethod
    def synthetic_scoped_key():
        return f"oswadp_{secrets.token_hex(8)}_{secrets.token_hex(32)}"

    def registration_credentials(self, adapter_id, key=None):
        return {
            'engine_url': self.f.engine,
            'key': key if key is not None else self.synthetic_scoped_key(),
            'adapter_id': adapter_id,
            'credential_id': secrets.token_hex(16),
        }

    def write(self, path, data, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return self.s.sha(data)

    @staticmethod
    def posix_acl(named_uid):
        entries = (
            (0x01, 0x07, 0xFFFFFFFF),  # ACL_USER_OBJ
            (0x02, 0x07, named_uid),   # ACL_USER
            (0x04, 0x07, 0xFFFFFFFF),  # ACL_GROUP_OBJ
            (0x10, 0x07, 0xFFFFFFFF),  # ACL_MASK
            (0x20, 0x05, 0xFFFFFFFF),  # ACL_OTHER
        )
        return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)

    def apply_mailcow_acl_layout(self):
        rspamd = self.root / "data/conf/rspamd"
        plugin_dir = rspamd / "plugins.d"
        lua_dir = rspamd / "lua"
        plugin_dir.mkdir(parents=True, exist_ok=True)
        lua_dir.mkdir(parents=True, exist_ok=True)
        candidates = [user.pw_uid for user in pwd.getpwall() if user.pw_uid != os.getuid()]
        named_uid = candidates[0] if candidates else 0
        acl = self.posix_acl(named_uid)
        directories = (self.root, self.root / "data", self.root / "data/conf", rspamd, plugin_dir, lua_dir)
        try:
            for directory in directories:
                directory.chmod(0o775)
                os.setxattr(directory, "system.posix_acl_access", acl)
                os.setxattr(directory, "system.posix_acl_default", acl)
        except OSError:
            return directories, acl, False
        return directories, acl, True

    def link(self, path, target):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)

    def test_legacy_inventory_reports_owner_failure_with_path_and_safe_reason(self):
        root = self.root.parent / 'owner-diagnostic'
        root.mkdir()
        actual_uid = root.lstat().st_uid
        expected_uid = actual_uid + 1
        with patch.object(self.s, 'trusted_directory'), \
             patch.object(self.s, 'legacy_mountpoints', return_value=set()), \
             patch.object(self.s, 'OWNER', expected_uid):
            with self.assertRaises(self.s.Refused) as raised:
                self.s.legacy_snapshot(root, lambda path, directory: True)
        message = str(raised.exception)
        self.assertIn(f'OSW-ADP-029 path={json.dumps(str(root))}', message)
        self.assertIn(f'reason=owner_mismatch actual_uid={actual_uid} expected_uid={expected_uid}', message)
        self.assertNotIn('secret', message.lower())

    def test_legacy_inventory_reports_nested_mountpoint_without_ignoring_it(self):
        root = self.root.parent / 'mounted-legacy-storage'
        nested = root / 'rspamd' / 'nested'
        nested.mkdir(parents=True)
        with patch.object(self.s, 'trusted_directory'), \
             patch.object(self.s, 'legacy_mountpoints', return_value={nested}):
            with self.assertRaises(self.s.Refused) as raised:
                self.s.legacy_snapshot(root, lambda path, directory: True)
        message = str(raised.exception)
        self.assertIn('OSW-ADP-029', message)
        self.assertIn('reason=nested_mountpoint', message)
        self.assertIn(f'mountpoint={json.dumps(str(nested))}', message)
        self.assertTrue(nested.is_dir())

    def test_generic_migration_refusal_has_phase_code_and_redacted_detail(self):
        synthetic = secrets.token_urlsafe(24)

        def fail(_self):
            raise self.s.Refused(f'Compose state changed at /private/mailcow path; credential={synthetic}')

        wrapped = self.s.migration_diagnostics('rollback', 'OSW-ADP-031', 'preserve_quarantine')(fail)
        with self.assertRaises(self.s.Refused) as raised:
            wrapped(self)
        message = str(raised.exception)
        self.assertIn('OSW-ADP-031 phase=rollback', message)
        self.assertIn('reason=compose_state_changed_at_', message)
        self.assertIn('Compose state changed at <path>', message)
        self.assertNotIn('/private/mailcow', message)
        self.assertNotIn(synthetic, message)

    def test_interrupted_migration_recovery_preserves_verified_mailcow_reference_acl(self):
        import base64
        self.populate(local=False)
        path = self.life.paths['reference']
        worker_uid, worker_gid = os.getuid(), os.getgid()
        self.assertGreater(worker_uid, 0, 'Test requires a non-root mapped Rspamd owner')
        self.f.worker.update(worker_uid=worker_uid, worker_gid=worker_gid,
                             host_worker_uid=worker_uid, host_worker_gid=worker_gid)
        self.life.worker = self.f.worker
        acl = self.posix_acl(worker_uid)
        path.chmod(0o660)
        try:
            os.setxattr(path, 'system.posix_acl_access', acl, follow_symlinks=False)
        except OSError as error:
            self.skipTest(f'Filesystem does not support POSIX ACL xattrs: {error}')
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        with patch.object(self.s, 'MAILCOW_ROOT', self.root), \
             patch.object(self.s, 'WORKER_UID', worker_uid), patch.object(self.s, 'WORKER_GID', worker_gid):
            original = path.read_bytes()
            original_stat = path.stat()
            original_acl = os.getxattr(path, 'system.posix_acl_access', follow_symlinks=False)
            new = b'# synthetic partially migrated Rspamd config\n'
            self.s.atomic(path, new, record['reference_mode'])
            self.life.store.mkdir(mode=0o700)
            self.s.harden_osw_directory(self.life.store, 0o700)
            row = {'before': base64.b64encode(original).decode('ascii'),
                   'after': base64.b64encode(new).decode('ascii'),
                   'mode': record['reference_mode']}
            journal = {'schema': 1, 'old_active': False, 'new_active': True,
                       'recreate': False, 'rows': {'reference': row}}
            self.s.atomic(self.life.journal, self.s.canonical(journal))

            self.life.recover(activate_runtime=False, migration_record=record)

            self.assertEqual(path.read_bytes(), original)
            self.assertEqual((path.stat().st_uid, path.stat().st_gid,
                              self.s.stat.S_IMODE(path.stat().st_mode)),
                             (original_stat.st_uid, original_stat.st_gid,
                              self.s.stat.S_IMODE(original_stat.st_mode)))
            self.assertEqual(os.getxattr(path, 'system.posix_acl_access', follow_symlinks=False), original_acl)
            self.assertFalse(self.life.journal.exists())

    def test_pre_acl_migration_journal_recovers_mapped_worker_file_without_acl(self):
        import base64
        self.populate(local=False)
        path = self.life.paths['reference']
        worker_uid, worker_gid = os.getuid(), os.getgid()
        self.assertGreater(worker_uid, 0, 'Test requires a non-root mapped Rspamd owner')
        self.f.worker.update(worker_uid=worker_uid, worker_gid=worker_gid,
                             host_worker_uid=worker_uid, host_worker_gid=worker_gid)
        self.life.worker = self.f.worker
        path.chmod(0o660)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertIsNone(record['reference_acl'])
        record.pop('reference_acl')  # Journal shape from before ACL metadata was recorded.
        record.pop('reference_uid')
        record.pop('reference_gid')
        original = path.read_bytes()
        new = b'# synthetic old-Beta partial reference\n'
        self.s.atomic(path, new, record['reference_mode'])
        self.life.store.mkdir(mode=0o700)
        self.s.harden_osw_directory(self.life.store, 0o700)
        row = {'before': __import__('base64').b64encode(original).decode('ascii'),
               'after': __import__('base64').b64encode(new).decode('ascii'),
               'mode': record['reference_mode']}
        journal = {'schema': 1, 'old_active': False, 'new_active': True,
                   'recreate': False, 'rows': {'reference': row}}
        self.s.atomic(self.life.journal, self.s.canonical(journal))

        with patch.object(self.s, 'MAILCOW_ROOT', self.root), \
             patch.object(self.s, 'WORKER_UID', worker_uid), patch.object(self.s, 'WORKER_GID', worker_gid):
            self.life.recover(activate_runtime=False, migration_record=record)

        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(self.s.stat.S_IMODE(path.stat().st_mode), 0o660)
        self.assertFalse(self.life.journal.exists())

    def test_pre_acl_journal_rejects_unrecorded_reference_acl_without_mutation(self):
        import base64
        self.populate(local=False)
        path = self.life.paths['reference']
        path.chmod(0o660)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        record.pop('reference_acl')
        record.pop('reference_uid')
        record.pop('reference_gid')
        old = path.read_bytes()
        new = b'# synthetic interrupted legacy reference\n'
        self.s.atomic(path, new, record['reference_mode'])
        self.life.store.mkdir(mode=0o700)
        self.s.harden_osw_directory(self.life.store, 0o700)
        row = {'before': base64.b64encode(old).decode('ascii'),
               'after': base64.b64encode(new).decode('ascii'), 'mode': record['reference_mode']}
        self.s.atomic(self.life.journal, self.s.canonical({'schema': 1, 'old_active': False,
                                                           'new_active': True, 'recreate': False,
                                                           'rows': {'reference': row}}))

        with patch.object(self.s, '_permission_acl_value', return_value='deadbeef'):
            with self.assertRaises(self.s.Refused) as raised:
                self.life.recover(activate_runtime=False, migration_record=record)

        message = str(raised.exception)
        self.assertIn('reason=unsafe_recovery_permission', message)
        self.assertIn('expected_acl=none', message)
        self.assertIn('actual_acl=sha256:', message)
        self.assertEqual(path.read_bytes(), new)
        self.assertTrue(self.life.journal.exists())

    def test_recovery_permission_mismatch_names_path_and_actual_metadata(self):
        import base64
        self.populate(local=False)
        path = self.life.paths['reference']
        path.chmod(0o660)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        original = path.read_bytes()
        new = b'# synthetic partial reference\n'
        self.s.atomic(path, new, record['reference_mode'])
        self.life.store.mkdir(mode=0o700)
        self.s.harden_osw_directory(self.life.store, 0o700)
        row = {'before': base64.b64encode(original).decode('ascii'),
               'after': base64.b64encode(new).decode('ascii'), 'mode': 0o660}
        journal = {'schema': 1, 'old_active': False, 'new_active': True,
                   'recreate': False, 'rows': {'reference': row}}
        self.s.atomic(self.life.journal, self.s.canonical(journal))
        record['reference_mode'] = 0o640

        with self.assertRaises(self.s.Refused) as raised:
            self.life.recover(activate_runtime=False, migration_record=record)

        message = str(raised.exception)
        self.assertIn('OSW-ADP-031 phase=rollback reason=unsafe_recovery_permission', message)
        self.assertIn(f'path={json.dumps(str(path))}', message)
        self.assertIn('expected_mode=0640', message)
        self.assertIn('actual_mode=0660', message)
        self.assertIn('expected_uid=', message)
        self.assertIn('actual_uid=', message)
        self.assertTrue(path.exists())
        self.assertTrue(self.life.journal.exists())

    def test_quarantine_permission_drift_is_diagnosed_without_mutation(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.migration.prepare(record)
        self.migration.directory.chmod(0o750)

        with self.assertRaises(self.s.Refused) as raised:
            self.migration.read_record()

        message = str(raised.exception)
        self.assertIn('OSW-ADP-031 phase=journal_validation reason=unsafe_quarantine_permission', message)
        self.assertIn(f'path={json.dumps(str(self.migration.directory))}', message)
        self.assertIn('expected_mode=0700', message)
        self.assertIn('actual_mode=0750', message)
        self.assertTrue(self.migration.journal.exists())
        self.assertFalse(self.paths['launcher'].exists())

    def test_quarantine_acl_drift_is_diagnosed_without_removal(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.migration.prepare(record)
        journal_before = self.migration.journal.read_bytes()
        with patch.object(self.s, '_permission_acl_snapshot', return_value='deadbeef'):
            with self.assertRaises(self.s.Refused) as raised:
                self.migration.read_record()
        message = str(raised.exception)
        self.assertIn('reason=unsafe_quarantine_permission', message)
        self.assertIn(f'path={json.dumps(str(self.migration.directory))}', message)
        self.assertIn('expected_acl=none', message)
        self.assertIn('actual_acl=sha256:', message)
        self.assertEqual(self.migration.journal.read_bytes(), journal_before)
        self.assertFalse(self.paths['launcher'].exists())

    def test_inherited_mailcow_default_acl_is_removed_from_private_quarantine_only(self):
        directories, acl, supported = self.apply_mailcow_acl_layout()
        real_getxattr, real_setxattr, real_removexattr = os.getxattr, os.setxattr, os.removexattr
        cleared_acl_paths = set()

        def as_path(path):
            return Path(os.readlink(f'/proc/self/fd/{path}')) if isinstance(path, int) else Path(path)

        def get_acl(path, attribute, *, follow_symlinks=True):
            candidate = as_path(path)
            if not supported and self.root in candidate.parents and str(candidate) not in cleared_acl_paths:
                if attribute in ('system.posix_acl_access', 'system.posix_acl_default'):
                    return acl
            return (real_getxattr(path, attribute) if isinstance(path, int)
                    else real_getxattr(path, attribute, follow_symlinks=follow_symlinks))

        def remove_acl(path, attribute, *, follow_symlinks=True):
            candidate = as_path(path)
            if not supported and self.root in candidate.parents:
                cleared_acl_paths.add(str(candidate))
                return None
            return (real_removexattr(path, attribute) if isinstance(path, int)
                    else real_removexattr(path, attribute, follow_symlinks=follow_symlinks))

        def set_acl(path, attribute, value, *, follow_symlinks=True):
            candidate = as_path(path)
            if not supported and self.root in candidate.parents:
                return None
            return (real_setxattr(path, attribute, value) if isinstance(path, int)
                    else real_setxattr(path, attribute, value, follow_symlinks=follow_symlinks))

        with patch.object(os, 'getxattr', side_effect=get_acl), patch.object(os, 'setxattr', side_effect=set_acl), \
             patch.object(os, 'removexattr', side_effect=remove_acl), \
             patch.object(self.s, 'trusted_directory'):
            self.populate(local=False)
            credentials = {'engine_url': self.f.engine, 'key': self.f.key}
            record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
            mailcow_conf = self.root / 'data/conf'
            original_acl = os.getxattr(mailcow_conf, 'system.posix_acl_default', follow_symlinks=False)

            self.migration.prepare(record)

            quarantine_stat = self.migration.directory.stat()
            self.assertEqual(quarantine_stat.st_uid, self.s.OWNER)
            self.assertEqual((quarantine_stat.st_uid, quarantine_stat.st_gid), (self.s.OWNER, self.s.OWNER))
            self.assertEqual(self.s.stat.S_IMODE(quarantine_stat.st_mode), 0o700)
            for attribute in ('system.posix_acl_access', 'system.posix_acl_default'):
                with self.assertRaises(OSError):
                    os.getxattr(self.migration.directory, attribute, follow_symlinks=False)
            self.assertEqual(os.getxattr(mailcow_conf, 'system.posix_acl_default', follow_symlinks=False), original_acl)
            self.assertTrue(all(path.exists() for path in directories))

    def test_quarantine_acl_removal_failure_stops_before_legacy_mutation(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        original_removexattr = os.removexattr

        def fail_quarantine_default_acl(path, attribute, *, follow_symlinks=True):
            candidate = Path(os.readlink(f'/proc/self/fd/{path}')) if isinstance(path, int) else Path(path)
            if candidate == self.migration.directory and attribute == 'system.posix_acl_default':
                raise OSError(1, 'synthetic ACL removal failure')
            return (original_removexattr(path, attribute) if isinstance(path, int)
                    else original_removexattr(path, attribute, follow_symlinks=follow_symlinks))

        with patch.object(os, 'removexattr', side_effect=fail_quarantine_default_acl):
            with self.assertRaises(self.s.Refused) as raised:
                self.migration.prepare(record)

        message = str(raised.exception)
        self.assertIn('reason=private_acl_removal_failed', message)
        self.assertIn(json.dumps(str(self.migration.directory)), message)
        self.assertTrue(self.paths['launcher'].exists())
        self.assertTrue(self.paths['timer'].exists())
        self.assertFalse(any(call.args[0] == 'stop' for call in self.systemctl.call_args_list))
        self.assertTrue(self.migration.directory.exists())
        self.assertFalse(self.migration.journal.exists())

    def test_compose_delta_failure_rolls_back_and_preserves_legacy_files(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        with patch.object(self.migration, 'validate_delta', side_effect=self.s.Refused('synthetic delta failure')):
            with self.assertRaisesRegex(self.s.Refused, 'synthetic delta failure'):
                self.migration.migrate(credentials, self.f.manifest, self.f.settings,
                                       self.f.policy, self.f.assets)
        self.assert_restored()
        self.assertFalse(self.life.journal.exists())

    def test_failed_rollback_can_be_retried_without_losing_restored_files(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.migration.prepare(record)
        real_compose = self.s.compose
        failed = {'once': False}

        def fail_first_recreate(root, *args):
            if args == ('up', '-d', '--no-deps', '--force-recreate', 'rspamd-mailcow') and not failed['once']:
                failed['once'] = True
                raise self.s.Refused('synthetic rollback recreate failure')
            return real_compose(root, *args)

        with patch.object(self.s, 'compose', side_effect=fail_first_recreate):
            with self.assertRaisesRegex(self.s.Refused, 'rollback.*recreate'):
                self.migration.recover(record)
            self.assertTrue(self.migration.directory.exists())
            self.assertTrue(self.paths['launcher'].exists())
            self.migration.recover(record)

        self.assert_restored()

    def test_finalization_failure_can_resume_without_rolling_back_active_adapter(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        with patch.object(self.migration, 'finish_directory', side_effect=self.s.Refused('synthetic finalize cleanup failure')):
            with self.assertRaisesRegex(self.s.Refused, 'phase=finalize'):
                self.migration.migrate(credentials, self.f.manifest, self.f.settings,
                                       self.f.policy, self.f.assets)
        record = self.migration.read_record()
        self.assertEqual(record['phase'], 'activated')
        self.assertTrue(self.life.state()['active'])
        self.migration.finalize(record)
        self.assertTrue(self.life.state()['active'])
        self.assertFalse(self.migration.directory.exists())

    def test_quarantine_cleanup_failure_leaves_only_safe_empty_marker_for_retry(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        marker = self.migration.directory / '.gitignore'
        original_unlink = Path.unlink
        failed = {'once': False}

        def fail_marker_unlink(path, *args, **kwargs):
            if path == marker and not failed['once']:
                failed['once'] = True
                raise PermissionError('synthetic marker cleanup failure')
            return original_unlink(path, *args, **kwargs)

        with patch.object(Path, 'unlink', autospec=True, side_effect=fail_marker_unlink):
            with self.assertRaisesRegex(self.s.Refused, 'phase=quarantine_cleanup'):
                self.migration.migrate(credentials, self.f.manifest, self.f.settings,
                                       self.f.policy, self.f.assets)
        self.assertTrue(self.life.state()['active'])
        self.assertFalse(self.migration.journal.exists())
        self.assertEqual({path.name for path in self.migration.directory.iterdir()}, {'.gitignore'})
        self.s.clear_empty_migration_quarantine(self.migration)
        self.assertFalse(self.migration.directory.exists())

    def test_rollback_failure_preserves_original_migration_failure_safely(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        token = 'oswadp_' + secrets.token_hex(8) + '_' + secrets.token_hex(32)
        failing_path = self.root / 'data/conf/rspamd/opensigweave.lua'

        def fail_prepare(record):
            self.migration.directory.mkdir(mode=0o700)
            self.s.harden_osw_directory(self.migration.directory, 0o700)
            self.s.atomic(self.migration.journal, self.s.canonical(record))
            raise self.s.Refused(
                f'OSW-ADP-029 phase=compose service=rspamd-mailcow reason=mount_inventory_incomplete '
                f'path={json.dumps(str(failing_path))} credential={token}'
            )

        rollback_failure = (
            f'OSW-ADP-031 phase=rollback reason=unsafe_recovery_permission '
            f'path={json.dumps(str(self.life.paths["reference"]))} expected_mode=0660 actual_mode=0660 '
            'detail="Unsafe recovery permission" action=preserve_quarantine_and_review_host_state'
        )
        with patch.object(self.migration, 'prepare', side_effect=fail_prepare), \
             patch.object(self.migration, 'recover', side_effect=self.s.Refused(rollback_failure)):
            with self.assertRaises(self.s.Refused) as raised:
                self.migration.migrate(credentials, self.f.manifest, self.f.settings,
                                       self.f.policy, self.f.assets)

        message = str(raised.exception)
        self.assertIn('phase=rollback', message)
        self.assertIn('reason=unsafe_recovery_permission', message)
        self.assertIn('original_phase=compose', message)
        self.assertIn('original_reason=mount_inventory_incomplete', message)
        self.assertIn(json.dumps(str(failing_path)), message)
        self.assertNotIn(token, message)
        journal = self.migration.read_record()
        self.assertEqual(journal['original_failure']['phase'], 'compose')
        self.assertEqual(journal['original_failure']['reason'], 'mount_inventory_incomplete')
        self.assertNotIn(token, self.s.canonical(journal).decode('ascii'))

    def test_rollback_error_preserves_safe_temporary_configtest_diagnostic(self):
        original = self.s._migration_failure_record(self.s.Refused(
            'OSW-ADP-032 operation=install stage=temporary_rspamd_configtest '
            'reason=compose_exit_status exit_status=1 diagnostic=rspamd_configtest_failed '
            'action=inspect_compose_and_rspamd_state_read_only'
        ))

        combined = self.s._combine_migration_failures(
            original,
            self.s.Refused('OSW-ADP-031 phase=rollback reason=rollback_failed action=preserve_quarantine_and_review_host_state'),
        )

        self.assertIn('original_stage=temporary_rspamd_configtest', combined)
        self.assertIn('original_diagnostic=rspamd_configtest_failed', combined)
        self.assertNotIn('raw_rspamd_output', combined)

    def test_migration_journal_accepts_safe_compose_failure_context(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.migration.prepare(record)
        record['original_failure'] = {
            'code': 'OSW-ADP-032',
            'phase': 'migration',
            'reason': 'compose_exit_status',
            'detail': 'Compose command failed; output suppressed',
            'operation': 'install',
            'stage': 'temporary_rspamd_configtest',
            'exit_status': '17',
            'diagnostic': 'rspamd_configtest_failed',
        }
        self.s.atomic(self.migration.journal, self.s.canonical(record))

        loaded = self.migration.read_record()

        self.assertEqual(loaded['original_failure']['code'], 'OSW-ADP-032')
        self.assertEqual(loaded['original_failure']['operation'], 'install')
        self.assertEqual(loaded['original_failure']['stage'], 'temporary_rspamd_configtest')
        self.assertEqual(loaded['original_failure']['exit_status'], '17')
        self.assertEqual(loaded['original_failure']['diagnostic'], 'rspamd_configtest_failed')
        self.assertEqual(loaded['original_failure']['detail'], 'Compose command failed; output suppressed')

    def test_namespace_id_translation_uses_live_mapping_ranges(self):
        namespace_id = secrets.randbelow(30000) + 20000
        host_start = secrets.randbelow(40000) + 120000
        mapping = f"0 {host_start} 65536\n"
        self.assertEqual(self.s.namespace_host_id(mapping, namespace_id, "UID"), host_start + namespace_id)
        with self.assertRaises(self.s.Refused):
            self.s.namespace_host_id("0 120000 10\n", namespace_id, "UID")
        with self.assertRaises(self.s.Refused):
            self.s.namespace_host_id("0 120000 65536\n5 220000 100\n", namespace_id, "UID")

    def test_worker_identity_uses_running_container_namespace_maps(self):
        shell = fixtures.load_shell()
        worker_uid = secrets.randbelow(30000) + 20000
        worker_gid = secrets.randbelow(30000) + 20000
        host_uid_start = secrets.randbelow(40000) + 120000
        host_gid_start = secrets.randbelow(40000) + 180000
        container_id = "a" * 64
        pid = 123456

        def compose(root, *args):
            if args == ("exec", "-T", "rspamd-mailcow", "rspamd", "--version"):
                return b"Rspamd daemon version 4.2.3\n"
            if args == ("exec", "-T", "rspamd-mailcow", "id", "-u", "_rspamd"):
                return str(worker_uid).encode()
            if args == ("exec", "-T", "rspamd-mailcow", "id", "-g", "_rspamd"):
                return str(worker_gid).encode()
            if args == ("config", "--format", "json"):
                return b'{"name":"mailcow-test"}'
            if args == ("ps", "-q", "rspamd-mailcow"):
                return container_id.encode()
            self.fail(f"Unexpected compose call: {args}")

        def read_proc_map(path, *args, **kwargs):
            if Path(path) == Path(f"/proc/{pid}/uid_map"):
                return f"0 {host_uid_start} 65536\n"
            if Path(path) == Path(f"/proc/{pid}/gid_map"):
                return f"0 {host_gid_start} 65536\n"
            return self.fail(f"Unexpected proc map path: {path}")

        inspected = [{"State": {"Running": True, "Pid": pid},
                      "Config": {"Labels": {
                          "com.docker.compose.project": "mailcow-test",
                          "com.docker.compose.service": "rspamd-mailcow"}},
                      "HostConfig": {"Privileged": False}}]
        with patch.object(shell, "compose", side_effect=compose), \
             patch.object(shell.subprocess, "run", return_value=SimpleNamespace(
                 returncode=0, stdout=json.dumps(inspected).encode())), \
             patch.object(Path, "read_text", autospec=True, side_effect=read_proc_map):
            identity = shell.worker_identity(self.root)
        self.assertEqual(identity["worker_uid"], worker_uid)
        self.assertEqual(identity["worker_gid"], worker_gid)
        self.assertEqual(identity["host_worker_uid"], host_uid_start + worker_uid)
        self.assertEqual(identity["host_worker_gid"], host_gid_start + worker_gid)

    def test_non_root_rspamd_owner_requires_exact_mapped_uid_and_gid(self):
        path = self.root / "data/conf/rspamd/plugins.d/opensigweave.lua"
        self.write(path, b"-- synthetic module\n")
        worker_uid, worker_gid = os.getuid(), os.getgid()
        self.assertGreater(worker_uid, 0, "Test requires a non-root host identity")
        with patch.object(self.s, "OWNER", 0), patch.object(self.s, "MAILCOW_ROOT", self.root), \
             patch.object(self.s, "WORKER_UID", worker_uid), patch.object(self.s, "WORKER_GID", worker_gid), \
             patch.object(self.s, "legacy_mountpoints", return_value=set()):
            inventory = self.s.legacy_snapshot(path)
            self.assertEqual(inventory["."]["owner_uid"], worker_uid)
            self.assertEqual(inventory["."]["owner_gid"], worker_gid)
            with patch.object(self.s, "WORKER_GID", worker_gid + 1):
                with self.assertRaisesRegex(self.s.Refused, "reason=owner_mismatch"):
                    self.s.legacy_snapshot(path)

            protected = self.root / "managed-secret"
            self.write(protected, b"synthetic protected data")
            with self.assertRaisesRegex(self.s.Refused, "reason=owner_mismatch"):
                self.s.legacy_snapshot(protected)

    def test_rspamd_ownership_allowance_is_scoped_to_mapped_uid_gid_and_paths(self):
        worker_uid, worker_gid = os.getuid() + 1000, os.getgid() + 1000
        rspamd = self.root / "data/conf/rspamd"
        module = rspamd / "plugins.d/opensigweave.lua"
        managed = self.root / "data/conf/osw-adapter"
        with patch.object(self.s, "OWNER", 0), patch.object(self.s, "MAILCOW_ROOT", self.root), \
             patch.object(self.s, "WORKER_UID", worker_uid), patch.object(self.s, "WORKER_GID", worker_gid):
            self.assertTrue(self.s._dir_owner_allowed(rspamd / "plugins.d", worker_uid, worker_gid))
            self.assertFalse(self.s._dir_owner_allowed(rspamd / "plugins.d", worker_uid, worker_gid + 1))
            self.assertTrue(self.s._owner_allowed(module, worker_uid, worker_gid))
            self.assertFalse(self.s._owner_allowed(module, worker_uid, worker_gid + 1))
            self.assertFalse(self.s._dir_owner_allowed(managed, worker_uid, worker_gid))
            self.assertFalse(self.s._owner_allowed(managed / "private", worker_uid, worker_gid))

    def test_rspamd_identity_cannot_bind_host_root_ids(self):
        identity = {"worker_uid": 101, "worker_gid": 102,
                    "host_worker_uid": 0, "host_worker_gid": 102,
                    "rspamd_version": "4.2.3"}
        with patch.object(self.s, "OWNER", 0):
            with self.assertRaisesRegex(self.s.Refused, "protected root ownership"):
                self.s.bind_rspamd_identity(identity)

    def test_legacy_inventory_reports_exact_limit_path_and_retains_limit(self):
        root = self.root.parent / 'entry-limit'
        root.mkdir()
        for index in range(4095):
            (root / f'{index:04d}').write_bytes(b'')
        allowed = lambda path, directory: True
        with patch.object(self.s, 'legacy_mountpoints', return_value=set()):
            self.assertEqual(len(self.s.legacy_snapshot(root, allowed)), 4096)
            extra = root / '4095'
            extra.write_bytes(b'')
            with self.assertRaises(self.s.Refused) as raised:
                self.s.legacy_snapshot(root, allowed)
        message = str(raised.exception)
        self.assertIn(f'OSW-ADP-029 path={json.dumps(str(extra))}', message)
        self.assertIn('reason=legacy_entry_limit_4096_reached current_count=4096', message)
        self.assertTrue(extra.exists())

    def test_verified_registered_credential_is_separate_from_legacy_entry_budget(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        credentials = self.registration_credentials(adapter_id, scoped_key)
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        secret_path = self.s.persist_protected_secret(adapter_id, scoped_key)
        backups = self.paths['global_data'] / 'private' / 'backups'
        backups.mkdir()
        for index in range(4090):
            self.write(backups / f'{index:04d}-{secrets.token_hex(16)}.json', b'')

        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        inventory = record['entries']['global_data']
        relative = str(secret_path.relative_to(self.paths['global_data']))
        self.assertEqual(len(inventory), 4097)
        self.assertEqual(inventory[relative]['auxiliary'], 'verified-registration-credential')
        self.assertEqual(inventory[relative]['sha256'], self.s.sha((scoped_key + '\n').encode()))

        self.migration.prepare(record)
        record = self.migration.read_record()
        self.migration.recover(record)
        self.assert_restored()
        self.assertEqual(self.s.read_protected_secret(adapter_id), scoped_key)
        self.assertEqual(len(list(backups.iterdir())), 4090)

        extra = backups / f'999999-{secrets.token_hex(16)}.json'
        self.write(extra, b'')
        with self.assertRaises(self.s.Refused) as raised:
            self.migration.audit(credentials, self.f.manifest, self.f.settings)
        message = str(raised.exception)
        self.assertIn('OSW-ADP-029', message)
        failing_path = self.paths['global_data'] / 'private' / 'status-installation-id'
        self.assertIn(f'path={json.dumps(str(failing_path))}', message)
        self.assertIn('reason=legacy_entry_limit_4096_reached current_count=4096', message)
        self.assertNotIn(scoped_key, message)
        self.assertTrue(extra.exists())

    def old_config(self, root=None, expected=None, protected=None, optional_expected=None, forbidden_targets=()):
        mounts = self.s.LegacyMigration(self.life).expected_mounts(self.local)
        if not self.policy_mount:
            mounts.pop('/etc/opensigweave-policy')
        return {'name':'mailcow', 'services': {'rspamd-mailcow': {'volumes': [
            {'type':'bind','source':str(source),'target':target,'read_only':True,'bind':{'create_host_path':False}}
            for target, source in mounts.items()], 'environment': {'FOREIGN':'keep'}}, 'postfix-mailcow': {'image':'postfix'}}}

    def run_real_legacy_container_check(self, expected, config, live_mounts=None, *,
                                        optional_expected=None, forbidden_targets=()):
        checker = fixtures.load_shell()
        checker.Refused = self.s.Refused
        container_id = 'a' * 64
        calls = []

        def compose(root, *args):
            calls.append(args)
            if args == ('config', '--format', 'json'):
                return checker.canonical(config)
            if args == ('ps', '-q', 'rspamd-mailcow'):
                return container_id.encode()
            self.fail(f'Unexpected legacy Compose call: {args}')

        def inspect(command, **kwargs):
            self.assertEqual(command[-2:], ['inspect', container_id])
            row = {'State': {'Running': True, 'Pid': 9876},
                   'Config': {'Labels': {'com.docker.compose.project': config['name'],
                                         'com.docker.compose.service': 'rspamd-mailcow'}},
                   'HostConfig': {'Privileged': False},
                   'Mounts': live_mounts if live_mounts is not None else []}
            return SimpleNamespace(returncode=0, stdout=json.dumps([row]).encode())

        with patch.object(checker, 'compose', side_effect=compose), \
             patch.object(checker.subprocess, 'run', side_effect=inspect):
            return checker.legacy_container(self.root, expected, (self.root / 'protected',),
                                            optional_expected=optional_expected,
                                            forbidden_targets=forbidden_targets), calls

    def test_legacy_mount_inventory_accepts_absent_optional_policy_mount(self):
        policy = self.root / 'verified-legacy-policy'
        policy.mkdir()
        config = {'name': 'mailcow-fixture', 'services': {
            'rspamd-mailcow': {'volumes': []}, 'postfix-mailcow': {'volumes': []}}, 'volumes': {}}
        result, calls = self.run_real_legacy_container_check(
            {}, config, optional_expected={'/etc/opensigweave-policy': policy})
        self.assertEqual(result, config)
        self.assertEqual(calls, [('config', '--format', 'json'), ('ps', '-q', 'rspamd-mailcow')])

    def test_legacy_mount_inventory_accepts_only_verified_optional_policy_source(self):
        policy, foreign = self.root / 'verified-legacy-policy', self.root / 'foreign-policy'
        policy.mkdir()
        foreign.mkdir()
        config = {'name': 'mailcow-fixture', 'services': {
            'rspamd-mailcow': {'volumes': [
                {'type': 'bind', 'source': str(policy), 'target': '/etc/opensigweave-policy', 'read_only': True}]},
            'postfix-mailcow': {'volumes': []}}, 'volumes': {}}
        live_mounts = [{'Type': 'bind', 'Source': str(policy.resolve()),
                        'Destination': '/etc/opensigweave-policy', 'RW': False}]
        result, _ = self.run_real_legacy_container_check(
            {}, config, live_mounts, optional_expected={'/etc/opensigweave-policy': policy})
        self.assertEqual(result, config)

        config['services']['rspamd-mailcow']['volumes'][0]['source'] = str(foreign)
        live_mounts[0]['Source'] = str(foreign.resolve())
        with self.assertRaisesRegex(self.s.Refused, 'reason=managed_bind_source_mismatch'):
            self.run_real_legacy_container_check(
                {}, config, live_mounts, optional_expected={'/etc/opensigweave-policy': policy})

        with self.assertRaisesRegex(self.s.Refused, 'reason=forbidden_mount_present'):
            self.run_real_legacy_container_check(
                {}, config, live_mounts, forbidden_targets=('/etc/opensigweave-policy',))

    def test_mount_inventory_accepts_canonical_mailcow_binds_and_nested_service_mounts(self):
        policy = self.root / 'legacy-policy'
        rspamd = self.root / 'legacy-rspamd'
        local_d = self.root / 'data/conf/rspamd/local.d'
        nested_maps = local_d / 'maps'
        plugins = self.root / 'data/conf/rspamd/plugins.d'
        for directory in (policy, rspamd, local_d, nested_maps, plugins):
            directory.mkdir(parents=True, exist_ok=True)
        expected = {'/etc/opensigweave-policy': policy,
                    '/etc/osw-adapter/rspamd': rspamd}
        volumes = [
            {'type': 'bind', 'source': str(policy) + '//', 'target': '/etc//opensigweave-policy/', 'read_only': True},
            {'type': 'bind', 'source': str(rspamd) + '/', 'target': '/etc/osw-adapter/rspamd', 'read_only': True},
            {'type': 'bind', 'source': str(local_d), 'target': '/etc/rspamd/local.d', 'read_only': False},
            {'type': 'bind', 'source': str(nested_maps), 'target': '/etc/rspamd/local.d/maps', 'read_only': False},
            {'type': 'bind', 'source': str(plugins), 'target': '/etc/rspamd/plugins.d', 'read_only': False},
        ]
        config = {'name': 'mailcow-fixture', 'services': {
            'rspamd-mailcow': {'volumes': volumes},
            'postfix-mailcow': {'volumes': []}}, 'volumes': {}}
        live_mounts = [
            {'Type': 'bind', 'Source': str(policy.resolve()), 'Destination': '/etc/opensigweave-policy', 'RW': False},
            {'Type': 'bind', 'Source': str(rspamd.resolve()), 'Destination': '/etc/osw-adapter/rspamd/', 'RW': False},
            {'Type': 'bind', 'Source': str(local_d.resolve()), 'Destination': '/etc/rspamd/local.d', 'RW': True},
            {'Type': 'bind', 'Source': str(nested_maps.resolve()), 'Destination': '/etc/rspamd/local.d/maps', 'RW': True},
            {'Type': 'bind', 'Source': str(plugins.resolve()), 'Destination': '/etc/rspamd/plugins.d', 'RW': True},
        ]
        result, calls = self.run_real_legacy_container_check(expected, config, live_mounts)
        self.assertEqual(result, config)
        self.assertEqual(calls, [('config', '--format', 'json'), ('ps', '-q', 'rspamd-mailcow')])

    def test_mount_inventory_reports_missing_expected_target_before_mutation(self):
        policy = self.root / 'legacy-policy'
        policy.mkdir()
        expected = {'/etc/opensigweave-policy': policy,
                    '/etc/osw-adapter/rspamd': self.root / 'legacy-rspamd'}
        config = {'name': 'mailcow-fixture', 'services': {
            'rspamd-mailcow': {'volumes': [
                {'type': 'bind', 'source': str(policy), 'target': '/etc/opensigweave-policy', 'read_only': True}]},
            'postfix-mailcow': {'volumes': []}}, 'volumes': {}}
        with self.assertRaises(self.s.Refused) as raised:
            self.run_real_legacy_container_check(expected, config)
        message = str(raised.exception)
        self.assertIn('OSW-ADP-029 phase=compose service=rspamd-mailcow reason=mount_inventory_incomplete', message)
        self.assertIn('missing_targets=["/etc/osw-adapter/rspamd"]', message)
        self.assertIn('expected_targets=', message)

    def test_live_mount_inventory_reports_missing_target_after_compose_matches(self):
        policy, rspamd = self.root / 'legacy-policy', self.root / 'legacy-rspamd'
        policy.mkdir()
        rspamd.mkdir()
        expected = {'/etc/opensigweave-policy': policy,
                    '/etc/osw-adapter/rspamd': rspamd}
        config = {'name': 'mailcow-fixture', 'services': {
            'rspamd-mailcow': {'volumes': [
                {'type': 'bind', 'source': str(policy), 'target': '/etc/opensigweave-policy', 'read_only': True},
                {'type': 'bind', 'source': str(rspamd), 'target': '/etc/osw-adapter/rspamd', 'read_only': True}]},
            'postfix-mailcow': {'volumes': []}}, 'volumes': {}}
        live_mounts = [{'Type': 'bind', 'Source': str(policy.resolve()),
                        'Destination': '/etc/opensigweave-policy', 'RW': False}]
        with self.assertRaises(self.s.Refused) as raised:
            self.run_real_legacy_container_check(expected, config, live_mounts)
        message = str(raised.exception)
        self.assertIn('OSW-ADP-029 phase=live', message)
        self.assertIn('reason=mount_inventory_incomplete', message)
        self.assertIn('missing_targets=["/etc/osw-adapter/rspamd"]', message)

    def test_mount_inventory_rejects_foreign_nested_managed_target(self):
        policy = self.root / 'legacy-policy'
        rspamd = self.root / 'legacy-rspamd'
        nested = self.root / 'foreign-runtime'
        for path in (policy, rspamd, nested):
            path.mkdir()
        expected = {'/etc/opensigweave-policy': policy,
                    '/etc/osw-adapter/rspamd': rspamd}
        config = {'name': 'mailcow-fixture', 'services': {
            'rspamd-mailcow': {'volumes': [
                {'type': 'bind', 'source': str(policy), 'target': '/etc/opensigweave-policy', 'read_only': True},
                {'type': 'bind', 'source': str(rspamd), 'target': '/etc/osw-adapter/rspamd', 'read_only': True},
                {'type': 'bind', 'source': str(nested), 'target': '/etc/opensigweave-policy/runtime', 'read_only': False}]},
            'postfix-mailcow': {'volumes': []}}, 'volumes': {}}
        with self.assertRaisesRegex(self.s.Refused, 'OSW-ADP-029.*reason=foreign_mount_overlaps_managed_target'):
            self.run_real_legacy_container_check(expected, config)

    def compose(self, root, *args):
        if args[:2] == ('config', '--format'):
            cfg = self.old_config()
            cfg['services']['rspamd-mailcow']['volumes'] = self.s.strict_json(self.life.override())['services']['rspamd-mailcow']['volumes']
            return self.s.canonical(cfg)
        return b''

    def populate(self, local=True, options=None, policy_mount=None):
        self.local = local
        if policy_mount is not None:
            self.policy_mount = policy_mount
        p, s = self.paths, self.s
        if local:
            store = self.life.store
            self.write(store / '.gitignore', s.LEGACY_IGNORE)
            private, runtime = store / 'private', store / 'runtime'
            config, policy = store / 'config/config.json', store / 'policy/policy.json'
            status_id = private / 'status-installation-id'
            targets = {'launcher':store/'bin/osw-adapter', 'service':store/'systemd'/s.SERVICE_NAME,
                       'timer':store/'systemd'/s.TIMER_NAME, 'override':store/'compose/docker-compose.override.yml'}
            modules = {name:store/'rspamd'/rel for name,rel in s.LEGACY_MODULES.items()}
        else:
            private, runtime = p['etc_mailcow'], p['global_runtime']
            config, policy = p['etc_manager']/'config.json', p['global_data']/'policy/policy.json'
            status_id = p['global_data']/'private/status-installation-id'
            targets = {name:p[name] for name in ('launcher','service','timer','override')}
            modules = {name:p['module'+str(i)] for i,name in enumerate(s.LEGACY_MODULES)}
        key_path = private/'engine.key'
        self.write(key_path, (self.f.key+'\n').encode())
        self.write(config, s.canonical({'schema_version':1,'adapter':'mailcow_rspamd','root':str(self.root),'release_channel':'beta'}))
        self.write(status_id, b'c'*32+b'\n')
        self.write(policy, s.canonical(self.f.policy), 0o644)
        state = {'root':str(self.root),'revision':'e'*40,'engine_url':self.f.engine,'activation_status':'configured-unverified','failure_policy':'enabled',
                 'files':{name:self.write(path, name.encode()) for name,path in modules.items()}}
        if options is not None:
            state['adapter_settings'] = options
        for name, field in s.LEGACY_RUNTIME.items():
            state[field] = self.write(runtime/name, name.encode())
        state['launcher_hash'] = self.write(targets['launcher'], b'old owned launcher', 0o755)
        service = ('[Unit]\nDescription=OpenSigWeave authenticated domain policy synchronization\n'
                   '[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 ' + str(runtime/'sync_domain_policy.py')
                   + ' --url ' + s.endpoint(self.f.engine) + '/api/v1/mail/domain-policy --key-file ' + str(key_path)
                   + ' --output ' + str(policy) + ' --report-status\nNoNewPrivileges=true\nPrivateTmp=true\n').encode()
        timer = b'[Unit]\nDescription=OpenSigWeave domain policy synchronization timer\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\nPersistent=true\n[Install]\nWantedBy=timers.target\n'
        state['service_hash'] = self.write(targets['service'], service, 0o644)
        state['timer_hash'] = self.write(targets['timer'], timer, 0o644)
        override = ('# OpenSigWeave managed external policy bind mount\n'+json.dumps({'services':{'rspamd-mailcow':{'volumes':self.old_config()['services']['rspamd-mailcow']['volumes']}}},indent=2,sort_keys=True)+'\n').encode()
        state['override_hash'] = self.write(targets['override'], override, 0o644)
        self.write(private/'install-state.json', s.canonical(state))
        if local:
            for name,path in targets.items():
                self.link(p[name], path)
            for i,name in enumerate(s.LEGACY_MODULES):
                self.link(p['module'+str(i)], os.path.relpath(modules[name], p['module'+str(i)].parent))
        self.link(p['enabled'], p['timer'])
        block,_ = s.legacy_block(state,self.f.key)
        self.old_raw = b'# unrelated setting\n'+block+b'\n# retain me\n'
        self.write(self.life.paths['reference'], self.old_raw)
        self.old_state_path = private/'install-state.json'
        self.migration = s.LegacyMigration(self.life)
        return state

    def assert_restored(self):
        self.assertEqual(self.life.read('reference'),self.old_raw)
        self.assertTrue(self.old_state_path.exists())
        self.assertTrue(self.paths['launcher'].exists())
        self.assertTrue(self.paths['timer'].exists())
        self.assertTrue(self.paths['enabled'].exists())
        self.assertFalse(self.migration.directory.exists())
        self.assertIn(('start',self.s.TIMER_NAME), [call.args for call in self.systemctl.call_args_list])

    def install_with_registration(self, requested):
        # Reproduce the installer flow: registration succeeds and persists the
        # new scoped credential before the legacy migration inventory runs.
        real_fdopen = self.s.os.fdopen
        registration_token = (
            f"oswreg_{secrets.token_hex(8)}_{secrets.token_hex(24)}\n"
        ).encode()
        def fdopen(fd, *args, **kwargs):
            if fd == 3 and kwargs.get('closefd') is False:
                return io.BytesIO(registration_token)
            return real_fdopen(fd, *args, **kwargs)
        with patch.object(self.s, 'exchange_registration_token', return_value=requested), \
             patch.object(self.s.os, 'fdopen', side_effect=fdopen), \
             patch.object(self.s.os, 'isatty', return_value=False):
            with contextlib.redirect_stdout(io.StringIO()):
                return self.s.main(str(self.f.root_script), [
                    'install', '--engine-url', self.f.engine, '--registration-token-stdin',
                    '--commit', self.f.manifest['source_commit'], '--channel', 'beta',
                    '--engine-version', '2026.12-beta',
                    '--script-sha256', self.f.manifest['files'][-1]['sha256'],
                ])

    def test_local_migration(self):
        self.populate(local=True)
        self.f.install()
        self.assertTrue(self.life.state()['active'])
        self.assertEqual(self.life.state()['installation_id'],'c'*32)
        self.assertFalse(self.paths['launcher'].exists())
        self.assertFalse(self.paths['timer'].exists())
        self.assertFalse(self.migration.directory.exists())
        self.assertNotIn(self.s.LEGACY_BEGIN,self.life.read('reference'))
        self.assertIn(b'# retain me',self.life.read('reference'))
        self.assertFalse(self.old_state_path.exists())

    def test_global_migration(self):
        self.populate(local=False)
        self.f.install()
        self.assertTrue(self.life.state()['active'])
        self.assertFalse(self.paths['etc_mailcow'].exists())
        self.assertFalse(self.paths['global_runtime'].exists())
        self.assertFalse(self.migration.directory.exists())

    def test_non_root_rspamd_migration_preserves_inherited_acl_and_mailcow_modes(self):
        directories, acl, real_acl = self.apply_mailcow_acl_layout()
        # Container account IDs differ from host ownership on deployments with
        # user namespaces; the migration must use the live host-side mapping.
        self.f.worker.update(worker_uid=secrets.randbelow(30000) + 20000,
                             worker_gid=secrets.randbelow(30000) + 20000,
                             host_worker_uid=os.getuid(), host_worker_gid=os.getgid())
        self.populate(local=False)
        module = self.paths["module0"]
        self.assertGreater(module.stat().st_uid, 0, "Test requires a non-root Rspamd owner")
        self.assertEqual((module.stat().st_uid, module.stat().st_gid), (os.getuid(), os.getgid()))
        real_getxattr = os.getxattr
        real_setxattr = os.setxattr
        real_removexattr = os.removexattr
        cleared_acl_paths = set()

        def as_path(path):
            return Path(os.readlink(f'/proc/self/fd/{path}')) if isinstance(path, int) else Path(path)

        def in_mailcow(path):
            candidate = as_path(path)
            return candidate == self.root or self.root in candidate.parents

        def get_acl(path, attribute, *, follow_symlinks=True):
            candidate = as_path(path)
            if not real_acl and in_mailcow(path) and str(candidate) not in cleared_acl_paths:
                if attribute in ("system.posix_acl_access", "system.posix_acl_default"):
                    return acl
            return (real_getxattr(path, attribute) if isinstance(path, int)
                    else real_getxattr(path, attribute, follow_symlinks=follow_symlinks))

        def set_acl(path, attribute, value, *, follow_symlinks=True):
            if not real_acl and in_mailcow(path):
                return None
            return real_setxattr(path, attribute, value, follow_symlinks=follow_symlinks)

        def remove_acl(path, attribute, *, follow_symlinks=True):
            if not real_acl and in_mailcow(path):
                cleared_acl_paths.add(str(as_path(path)))
                return None
            return (real_removexattr(path, attribute) if isinstance(path, int)
                    else real_removexattr(path, attribute, follow_symlinks=follow_symlinks))

        with patch.object(os, "getxattr", side_effect=get_acl), \
             patch.object(os, "setxattr", side_effect=set_acl), \
             patch.object(os, "removexattr", side_effect=remove_acl), \
             patch.object(self.s, "trusted_directory"):
            original_module_acl = os.getxattr(module, "system.posix_acl_access")
            original_directories = {
                path: (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode,
                       os.getxattr(path, "system.posix_acl_access"),
                       os.getxattr(path, "system.posix_acl_default"))
                for path in directories
            }

            original_module = module.read_bytes()
            module.write_bytes(original_module + b"-- modified before migration\n")
            with self.assertRaisesRegex(self.s.Refused, "Legacy managed file missing or modified"):
                self.f.install()
            self.assertFalse(any(call.args[0] == "stop" for call in self.systemctl.call_args_list))
            module.write_bytes(original_module)

            self.f.activate.side_effect = self.s.Refused("synthetic activation refusal")
            with self.assertRaisesRegex(self.s.Refused, "synthetic activation refusal"):
                self.f.install()
            self.assertEqual(os.getxattr(module, "system.posix_acl_access"), original_module_acl)
            self.assert_restored()

            self.f.activate.side_effect = None
            self.f.install()
            self.assertTrue(self.life.state()["active"])
            self.assertFalse(module.exists())
            self.assertFalse(self.migration.directory.exists())
            for path, before in original_directories.items():
                after = (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode,
                         os.getxattr(path, "system.posix_acl_access"),
                         os.getxattr(path, "system.posix_acl_default"))
                self.assertEqual(after, before)

    def test_mailcow_mount_acl_uid_map_end_to_end_migration_without_target_policy_mount(self):
        directories, acl, real_acl = self.apply_mailcow_acl_layout()
        self.policy_mount = False
        legacy_state = self.populate(local=False)
        module_paths = [self.paths['module' + str(index)] for index in range(len(self.s.LEGACY_MODULES))]
        module_name = next(iter(self.s.LEGACY_MODULES))
        host_uid = 65534 if os.getuid() == 0 else os.getuid()
        host_gid = 65534 if os.getgid() == 0 else os.getgid()
        if (host_uid, host_gid) != (os.getuid(), os.getgid()):
            for path in (*module_paths, *(module.parent for module in module_paths)):
                os.chown(path, host_uid, host_gid)
        self.assertGreater(host_uid, 0, 'Regression requires a non-root Rspamd host identity')
        self.f.worker.update(worker_uid=secrets.randbelow(30000) + 20000,
                             worker_gid=secrets.randbelow(30000) + 20000,
                             host_worker_uid=host_uid, host_worker_gid=host_gid)

        rspamd = self.root / 'data/conf/rspamd'
        local_d, nested_maps, override_d = (rspamd / 'local.d', rspamd / 'local.d/maps', rspamd / 'override.d')
        for directory in (local_d, nested_maps, override_d):
            directory.mkdir(parents=True, exist_ok=True)
        standard_mounts = [
            (local_d, '/etc/rspamd/local.d', False),
            (nested_maps, '/etc/rspamd/local.d/maps', False),
            (override_d, '/etc/rspamd/override.d', False),
        ]
        checker = fixtures.load_shell()
        checker.Refused = self.s.Refused

        def add_standard_mounts(config):
            volumes = config['services']['rspamd-mailcow']['volumes']
            volumes.extend({'type': 'bind', 'source': str(source), 'target': target, 'read_only': read_only}
                           for source, target, read_only in standard_mounts)
            return config

        def compose_new(root, *args):
            if args == ('config', '--format', 'json'):
                config = self.s.strict_json(self.compose(root, *args))
                return checker.canonical(add_standard_mounts(config))
            return self.compose(root, *args)

        def compose_old(root, *args):
            if args == ('config', '--format', 'json'):
                return checker.canonical(add_standard_mounts(self.old_config()))
            if args == ('ps', '-q', 'rspamd-mailcow'):
                return container_id.encode()
            self.fail(f'Unexpected legacy Compose call: {args}')

        container_id = 'b' * 64

        def inspect(command, **kwargs):
            self.assertEqual(command[-2:], ['inspect', container_id])
            config = add_standard_mounts(self.old_config())
            mounts = []
            for volume in config['services']['rspamd-mailcow']['volumes']:
                mounts.append({'Type': volume['type'],
                               'Source': str(Path(volume['source']).resolve()),
                               'Destination': volume['target'],
                               'RW': not volume['read_only']})
            row = {'State': {'Running': True, 'Pid': 24680},
                   'Config': {'Labels': {'com.docker.compose.project': config['name'],
                                         'com.docker.compose.service': 'rspamd-mailcow'}},
                   'HostConfig': {'Privileged': False}, 'Mounts': mounts}
            return SimpleNamespace(returncode=0, stdout=json.dumps([row]).encode())

        cleared_acl_paths = set()

        def as_path(path):
            return Path(os.readlink(f'/proc/self/fd/{path}')) if isinstance(path, int) else Path(path)

        def get_acl(path, attribute, *, follow_symlinks=True):
            candidate = as_path(path)
            if not real_acl and (candidate == self.root or self.root in candidate.parents) and str(candidate) not in cleared_acl_paths:
                if attribute in ('system.posix_acl_access', 'system.posix_acl_default'):
                    return acl
            return (os_getxattr(path, attribute) if isinstance(path, int)
                    else os_getxattr(path, attribute, follow_symlinks=follow_symlinks))

        def set_acl(path, attribute, value, *, follow_symlinks=True):
            candidate = as_path(path)
            if not real_acl and (candidate == self.root or self.root in candidate.parents):
                return None
            return (os_setxattr(path, attribute, value) if isinstance(path, int)
                    else os_setxattr(path, attribute, value, follow_symlinks=follow_symlinks))

        def remove_acl(path, attribute, *, follow_symlinks=True):
            candidate = as_path(path)
            if not real_acl and (candidate == self.root or self.root in candidate.parents):
                cleared_acl_paths.add(str(candidate))
                return None
            return (os_removexattr(path, attribute) if isinstance(path, int)
                    else os_removexattr(path, attribute, follow_symlinks=follow_symlinks))

        os_getxattr, os_setxattr, os_removexattr = os.getxattr, os.setxattr, os.removexattr
        activation_checks = []

        def verify_policy_provisioned_before_activation(*_args, **_kwargs):
            target_mounts = {row['target'] for row in
                             self.s.strict_json(self.life.override())['services']['rspamd-mailcow']['volumes']}
            self.assertTrue((self.life.store / 'policy/policy.json').is_file())
            self.assertTrue(self.life.runtime_cache.is_dir())
            self.assertEqual((self.life.runtime_cache.stat().st_uid, self.life.runtime_cache.stat().st_gid),
                             (host_uid, host_gid))
            self.assertIn('/etc/opensigweave-policy', target_mounts)
            self.assertIn('/etc/opensigweave-policy/runtime', target_mounts)
            activation_checks.append(target_mounts)

        with patch.object(self.s, 'compose', side_effect=compose_new), \
             patch.object(self.s, 'legacy_container', side_effect=checker.legacy_container), \
             patch.object(checker, 'compose', side_effect=compose_old), \
             patch.object(checker.subprocess, 'run', side_effect=inspect), \
             patch.object(os, 'getxattr', side_effect=get_acl), \
             patch.object(os, 'setxattr', side_effect=set_acl), \
             patch.object(os, 'removexattr', side_effect=remove_acl), \
             patch.object(self.s, 'trusted_directory'):
            original_directories = {
                path: (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode,
                       os.getxattr(path, 'system.posix_acl_access'),
                       os.getxattr(path, 'system.posix_acl_default'))
                for path in directories
            }
            original_module = module_paths[0].read_bytes()
            self.f.activate.side_effect = self.s.Refused('synthetic target activation failure')
            with self.assertRaisesRegex(self.s.Refused, 'synthetic target activation failure'):
                self.f.install()
            self.assert_restored()
            self.assertFalse(any(row['target'] == '/etc/opensigweave-policy'
                                 for row in self.old_config()['services']['rspamd-mailcow']['volumes']))

            self.f.activate.side_effect = verify_policy_provisioned_before_activation
            self.f.install()
            self.assertTrue(self.life.state()['active'])
            self.assertFalse(module_paths[0].exists())
            self.assertFalse(self.migration.directory.exists())
            self.assertEqual(len(activation_checks), 1)
            target_mounts = {row['target'] for row in self.s.strict_json(self.life.override())['services']['rspamd-mailcow']['volumes']}
            self.assertIn('/etc/opensigweave-policy', target_mounts)
            self.assertIn('/etc/opensigweave-policy/runtime', target_mounts)
            for path, before in original_directories.items():
                after = (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode,
                         os.getxattr(path, 'system.posix_acl_access'),
                         os.getxattr(path, 'system.posix_acl_default'))
                self.assertEqual(after, before)
            self.assertEqual(self.s.sha(original_module), legacy_state['files'][module_name])
            self.f.install()
            targets = [row['target'] for row in self.s.strict_json(self.life.override())['services']['rspamd-mailcow']['volumes']]
            self.assertEqual(targets.count('/etc/opensigweave-policy'), 1)
            self.assertEqual(targets.count('/etc/opensigweave-policy/runtime'), 1)

    def test_registered_secret_at_legacy_data_path_is_preserved_during_migration(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        credentials = self.registration_credentials(adapter_id, scoped_key)
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        self.f.key = scoped_key
        self.assertEqual(self.install_with_registration(credentials), 0)
        secret_path = self.s._protected_secret_path(adapter_id)
        self.assertEqual(self.s.read_protected_secret(adapter_id), scoped_key)
        self.assertTrue(secret_path.exists())
        self.assertEqual(secret_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.life.credentials()['key'], scoped_key)
        self.assertTrue(self.life.state()['active'])

    def test_registered_secret_survives_legacy_migration_rollback(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        credentials = self.registration_credentials(adapter_id, scoped_key)
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        self.f.key = scoped_key
        self.f.activate.side_effect = self.s.Refused('activation refused')
        with self.assertRaisesRegex(self.s.Refused, 'activation refused'):
            self.install_with_registration(credentials)
        secret_path = self.s._protected_secret_path(adapter_id)
        self.assertEqual(self.s.read_protected_secret(adapter_id), scoped_key)
        self.assertEqual(secret_path.stat().st_mode & 0o777, 0o600)
        self.assert_restored()
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())

    def test_interrupted_credential_handoff_restores_verified_quarantine_copy(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        secret_path = self.s.persist_protected_secret(adapter_id, scoped_key)
        credentials = self.registration_credentials(adapter_id, scoped_key)
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.migration.prepare(record)
        quarantined_secret = (self.migration.directory / 'global_data' / 'private' / secret_path.name)
        quarantined_secret.write_bytes((scoped_key + '\n').encode())
        quarantined_secret.chmod(0o600)
        self.migration.recover(record)
        self.assert_restored()
        self.assertEqual(self.s.read_protected_secret(adapter_id), scoped_key)
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())

    def test_registered_secret_is_accepted_with_local_legacy_layout(self):
        self.populate(local=True)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        credentials = self.registration_credentials(adapter_id, scoped_key)
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        self.f.key = scoped_key
        self.assertEqual(self.install_with_registration(credentials), 0)
        self.assertEqual(self.s.read_protected_secret(adapter_id), scoped_key)
        self.assertEqual(self.life.credentials()['key'], scoped_key)
        self.assertTrue(self.life.state()['active'])

    def test_registered_secret_mismatch_and_weak_permissions_refuse_without_changes(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        expected = self.synthetic_scoped_key()
        stored = self.synthetic_scoped_key()
        self.assertNotEqual(expected, stored)
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        secret_path = self.s.persist_protected_secret(adapter_id, stored)
        credentials = self.registration_credentials(adapter_id, expected)
        with self.assertRaisesRegex(self.s.Refused, 'does not match the authenticated Engine registration'):
            self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertTrue(secret_path.exists())
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())
        self.systemctl.assert_not_called()

        secret_path.write_text(expected + '\n')
        secret_path.chmod(0o644)
        credentials['key'] = expected
        with self.assertRaisesRegex(self.s.Refused, 'Unsafe protected adapter credential file'):
            self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertEqual(secret_path.read_text(), expected + '\n')
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())
        self.systemctl.assert_not_called()

    def test_unrelated_file_next_to_registered_secret_remains_fail_closed(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        self.s.persist_protected_secret(adapter_id, scoped_key)
        unknown = self.paths['global_data'] / 'private' / 'unknown-backup.key'
        self.write(unknown, b'preserve this unknown file')
        credentials = self.registration_credentials(adapter_id, scoped_key)
        with self.assertRaisesRegex(self.s.Refused, 'OSW-ADP-029.*reason=unknown_legacy_file'):
            self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertEqual(unknown.read_bytes(), b'preserve this unknown file')
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())
        self.systemctl.assert_not_called()

    def test_registered_secret_symlink_and_hardlink_are_refused(self):
        self.populate(local=False)
        adapter_id = 'mailcow-rspamd-4cfe8ca11cab46b6'
        scoped_key = self.synthetic_scoped_key()
        self.s.PROTECTED_SECRET_DIR = self.paths['global_data'] / 'private'
        secret_path = self.s.persist_protected_secret(adapter_id, scoped_key)
        outside = self.root.parent / 'untrusted-credential'
        self.write(outside, (scoped_key + '\n').encode())
        secret_path.unlink()
        secret_path.symlink_to(outside)
        credentials = self.registration_credentials(adapter_id, scoped_key)
        with self.assertRaisesRegex(self.s.Refused, 'OSW-ADP-030.*reason=oserror.*path='):
            self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertTrue(secret_path.is_symlink())
        self.systemctl.assert_not_called()

        secret_path.unlink()
        os.link(outside, secret_path)
        with self.assertRaisesRegex(self.s.Refused, 'Unsafe protected adapter credential file'):
            self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertEqual(secret_path.stat().st_nlink, 2)
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())
        self.systemctl.assert_not_called()

    def test_activation_failure_restores_legacy_before_any_recreate(self):
        self.policy_mount = False
        self.populate(local=False)
        self.assertNotIn('/etc/opensigweave-policy', {
            row['target'] for row in self.old_config()['services']['rspamd-mailcow']['volumes']})
        self.f.activate.side_effect = self.s.Refused('activation refused')
        with self.assertRaisesRegex(self.s.Refused,'activation refused'):
            self.f.install()
        self.assert_restored()
        self.assertEqual(self.f.activate.call_count,1)
        self.assertNotIn('/etc/opensigweave-policy', {
            row['target'] for row in self.old_config()['services']['rspamd-mailcow']['volumes']})
        self.f.activate.side_effect = None
        self.f.install()
        self.assertTrue(self.life.state()['active'])
        self.assertFalse(self.migration.directory.exists())
        self.f.install()
        targets = [row['target'] for row in self.s.strict_json(self.life.override())['services']['rspamd-mailcow']['volumes']]
        self.assertEqual(targets.count('/etc/opensigweave-policy'), 1)
        self.assertEqual(targets.count('/etc/opensigweave-policy/runtime'), 1)

    def test_unknown_file_and_modified_unit_fail_without_timer_stop(self):
        self.populate()
        foreign=self.life.store/'private/foreign.json'
        self.write(foreign,b'keep')
        with self.assertRaisesRegex(self.s.Refused,'OSW-ADP-029 path=.*foreign\\.json.*reason=unknown_legacy_file'):
            self.f.install()
        self.assertEqual(foreign.read_bytes(),b'keep')
        foreign.unlink()
        self.paths['service'].resolve().write_bytes(b'changed')
        with self.assertRaisesRegex(self.s.Refused,'missing or modified'):
            self.f.install()
        self.systemctl.assert_not_called()
        self.assertEqual(self.life.read('reference'),self.old_raw)

    def test_interrupted_migration_rollback(self):
        self.populate()
        credentials={'engine_url':self.f.engine,'key':self.f.key}
        record,_=self.migration.audit(credentials,self.f.manifest,self.f.settings)
        self.migration.prepare(record)
        self.assertTrue(self.migration.journal.exists())
        self.assertFalse(self.paths['launcher'].exists())
        self.f.run_action('rollback')
        self.assert_restored()

    def test_pre_marker_migration_journal_keeps_verified_policy_mount_rollback_contract(self):
        self.populate(local=True, policy_mount=True)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertTrue(record['policy_mount_present'])
        # Schema-1 journals written before this field existed could only be
        # created after the old required-mount preflight had verified it.
        record.pop('policy_mount_present')
        self.migration.prepare(record)
        self.migration.recover(record)
        self.assert_restored()

    def test_stale_legacy_transaction_marker_is_inventoried_and_restored_on_rollback(self):
        self.populate(local=False)
        marker = self.paths['etc_mailcow'] / 'transaction-pending.json'
        original = self.s.canonical({'root': str(self.root), 'phase': 'legacy-test-marker'})
        self.write(marker, original)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        self.assertTrue(marker.exists(), 'Preflight must not delete migration state')
        self.assertEqual(record['entries']['etc_mailcow']['transaction-pending.json']['sha256'],
                         self.s.sha(original))
        self.migration.prepare(record)
        self.assertFalse(marker.exists())
        self.migration.recover(record)
        self.assertEqual(marker.read_bytes(), original)
        self.assert_restored()

    def test_separate_mount_boundary_refuses_before_timer_stop_or_quarantine(self):
        self.populate(local=False)
        credentials = {'engine_url': self.f.engine, 'key': self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        real_lstat = Path.lstat

        def separate_device(path):
            info = real_lstat(path)
            if path == self.paths['global_data']:
                return SimpleNamespace(st_dev=info.st_dev + 1)
            return info

        with patch.object(self.s, 'legacy_mountpoints', return_value=set()), \
             patch.object(Path, 'lstat', autospec=True, side_effect=separate_device):
            with self.assertRaisesRegex(self.s.Refused,
                                        'OSW-ADP-029 phase=prepare.*reason=cross_device_move_not_safe') as raised:
                self.migration.prepare(record)
        self.assertIn(f'path={json.dumps(str(self.paths["global_data"]))}', str(raised.exception))
        self.assertFalse(self.migration.directory.exists())
        self.assertTrue((self.paths['global_data'] / 'policy/policy.json').exists())
        self.assertFalse(any(call.args[0] == 'stop' for call in self.systemctl.call_args_list))

    def test_preserve_custom_cid_and_mime_settings(self):
        options={'inline_images':'cid','timeout':8.0,'max_response_size':6291456,'max_message_size_mib':25,'max_output_size_mib':30}
        self.populate(options=options)
        with self.assertRaisesRegex(self.s.Refused,'settings differ'):
            self.f.install()
        self.systemctl.assert_not_called()
        self.f.settings['settings']['adapter_settings']=options
        self.f.settings['config_revision']=self.s.sha(self.s.canonical(self.f.settings['settings']))
        self.f.install()
        config=self.life.read('ucl')
        self.assertIn(b'inline_images = "cid";',config)
        self.assertIn(b'max_message_size_mib = 25;',config)
        self.assertIn(b'max_output_size_mib = 30;',config)

    def test_new_fixed_limits_and_domain_cid_migrate_legacy_settings(self):
        self.populate(options={"inline_images": "external", "max_message_size_mib": 25,
                               "max_output_size_mib": 30})
        self.f.settings["settings"]["adapter_settings"] = {
            "inline_images": "cid", "max_message_size_mib": 100, "max_output_size_mib": 125}
        self.f.settings["config_revision"] = self.s.sha(self.s.canonical(self.f.settings["settings"]))
        self.f.install()
        self.assertIn(b'max_message_size_mib = 100;', self.life.read("ucl"))
        self.assertIn(b'max_output_size_mib = 125;', self.life.read("ucl"))

    def test_global_migration_allows_customized_compose_override_checksum_drift(self):
        self.populate(local=False)
        override = self.f.root / "docker-compose.override.yml"
        # Simulate administrator customization so checksum differs from legacy override_hash
        override.write_text(override.read_text() + "# custom mailcow override comment\n")
        credentials = {"engine_url": self.f.engine, "key": self.f.key}
        record, _ = self.migration.audit(credentials, self.f.manifest, self.f.settings)
        # Shared override must not be archived/removed as a legacy file
        self.assertNotIn("override", record["entries"])
        self.f.install()
        self.assertTrue(self.life.state()["active"])

