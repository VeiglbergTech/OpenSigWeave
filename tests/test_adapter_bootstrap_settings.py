"""Bootstrap desired state, explicit approval and additive schema regression."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from core.adapter_bootstrap_settings import BootstrapSettings, approved_change, read_settings

ROOT = Path(__file__).resolve().parents[1]


class BootstrapSettingsTests(unittest.TestCase):
    def setUp(self):
        self.settings = BootstrapSettings(root="/opt/mailcow", channel="beta", version="0.1.0",
                                          bootstrap_sha256="a"*64, publisher_key_id="b"*64)

    def test_pin_change_requires_explicit_independent_confirmation(self):
        with self.assertRaises(ValueError):
            approved_change(None, self.settings, confirmed=False)
        row = approved_change(None, self.settings, confirmed=True)
        self.assertEqual(row, self.settings.model_dump())
        self.assertNotIn("bootstrap_pins_confirmed", row)
        self.assertEqual(approved_change(row, self.settings, confirmed=False), row)
        for change in ({"version": "0.2.0"}, {"publisher_key_id": "c"*64},
                       {"channel": "stable"}, {"bootstrap_sha256": "d"*64}):
            modified = BootstrapSettings.model_validate(dict(row, **change))
            with self.assertRaises(ValueError):
                approved_change(row, modified, confirmed=False)
        updated = BootstrapSettings.model_validate(dict(row, root="/opt/another-mailcow"))
        self.assertEqual(approved_change(row, updated, confirmed=False)["root"], updated.root)

    def test_no_default_trust_and_bad_inputs_fail_closed(self):
        self.assertFalse(read_settings(None).ready)
        for change in ({"root": "/opt/../mailcow"}, {"root": "/opt/mailcow; reboot"},
                       {"version": "01.2.3"}, {"version": "999999.0.0"},
                       {"bootstrap_sha256": "secret-value"}, {"channel": ""},
                       {"publisher_key_id": ""}, {"action": "recover"},
                       {"adopt_unmanaged": "yes"}, {"unknown": "ignored?"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                BootstrapSettings.model_validate(dict(self.settings.model_dump(), **change))

    def test_new_column_preserves_existing_setup_and_refuses_lossy_downgrade(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "legacy.db"
            env = dict(os.environ, DATABASE_URL="sqlite:///" + str(path))
            def alembic(*args):
                return subprocess.run([sys.executable, "-m", "alembic", "-c", str(ROOT/"deploy/alembic.ini"), *args],
                                      cwd=ROOT, env=env, capture_output=True, text=True, timeout=90)
            result = alembic("upgrade", "0026_additive_roles")
            self.assertEqual(result.returncode, 0, result.stderr)
            with sqlite3.connect(path) as db:
                db.execute("INSERT INTO system_setup (id,mail_server,monitoring_enabled,"
                           "monitoring_interval,controller_url,engine_url,setup_completed,"
                           "last_monitor_status,last_monitor_detail,failure_policy) "
                           "VALUES (1,'mailcow_rspamd',0,300,'','https://engine.example.test/api/v1/engine/signatures/',"
                           "0,'not_checked','','disabled')")
            result = alembic("upgrade", "head")
            self.assertEqual(result.returncode, 0, result.stderr)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT failure_policy,adapter_bootstrap FROM system_setup").fetchone(),
                                 ("disabled", None))
                db.execute("UPDATE system_setup SET adapter_bootstrap=?", (json.dumps(self.settings.model_dump()),))
            self.assertNotEqual(alembic("downgrade", "0026_additive_roles").returncode, 0)
            with sqlite3.connect(path) as db:
                self.assertEqual(json.loads(db.execute("SELECT adapter_bootstrap FROM system_setup").fetchone()[0]),
                                 self.settings.model_dump())


if __name__ == "__main__":
    unittest.main()
