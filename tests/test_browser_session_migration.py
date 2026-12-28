"""Verify the effective ceiling survives upgrade and cannot be undone by rollback."""
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class BrowserSessionMigrationTests(unittest.TestCase):
    def test_ceiling_upgrade_and_downgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "sessions.db"
            env = dict(os.environ, DATABASE_URL="sqlite:///" + str(path))
            def migrate(action, revision):
                run = subprocess.run([sys.executable,"-m","alembic","-c",
                                      str(ROOT / "deploy/alembic.ini"),action,revision],
                                     cwd=ROOT,env=env,capture_output=True,text=True)
                self.assertEqual(run.returncode,0,run.stdout + run.stderr)
            migrate("upgrade","0030_idp_browser_sessions")
            with sqlite3.connect(path) as db:
                db.execute("INSERT INTO browser_sessions(session_hash, expires_at) VALUES (?,?)",
                           ("a"*64, 9000))
                db.execute("INSERT INTO browser_sessions(session_hash, expires_at) VALUES (?,?)",
                           ("b"*64, 8000))
            migrate("upgrade","head")
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT effective_expires_at FROM browser_sessions ORDER BY session_hash").fetchall(),
                                 [(9000,), (8000,)])
                db.execute("UPDATE browser_sessions SET effective_expires_at=7000 WHERE session_hash=?",("a"*64,))
            migrate("downgrade","0030_idp_browser_sessions")
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT session_hash,expires_at FROM browser_sessions").fetchall(),
                                 [("b"*64,8000)])
