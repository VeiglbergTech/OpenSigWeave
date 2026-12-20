"""Ownership-proven legacy migration with actual files and mocked host runtime."""
import contextlib
import io
import json
import os
import secrets
from pathlib import Path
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

    def link(self, path, target):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)

    def old_config(self, root=None, expected=None, protected=None):
        mounts = self.s.LegacyMigration(self.life).expected_mounts(self.local)
        return {'name':'mailcow', 'services': {'rspamd-mailcow': {'volumes': [
            {'type':'bind','source':str(source),'target':target,'read_only':True,'bind':{'create_host_path':False}}
            for target, source in mounts.items()], 'environment': {'FOREIGN':'keep'}}, 'postfix-mailcow': {'image':'postfix'}}}

    def compose(self, root, *args):
        if args[:2] == ('config', '--format'):
            cfg = self.old_config()
            cfg['services']['rspamd-mailcow']['volumes'] = self.s.strict_json(self.life.override())['services']['rspamd-mailcow']['volumes']
            return self.s.canonical(cfg)
        return b''

    def populate(self, local=True, options=None):
        self.local = local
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
        with self.assertRaisesRegex(self.s.Refused, 'Unknown legacy file'):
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
        with self.assertRaises(OSError):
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
        self.populate()
        self.f.activate.side_effect = self.s.Refused('activation refused')
        with self.assertRaisesRegex(self.s.Refused,'activation refused'):
            self.f.install()
        self.assert_restored()
        self.assertEqual(self.f.activate.call_count,1)

    def test_unknown_file_and_modified_unit_fail_without_timer_stop(self):
        self.populate()
        foreign=self.life.store/'private/foreign.json'
        self.write(foreign,b'keep')
        with self.assertRaisesRegex(self.s.Refused,'OSW-ADP-019 path=.*foreign\\.json: Unknown legacy file'):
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

