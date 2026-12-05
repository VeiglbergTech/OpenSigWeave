"""Offline, database-local administrator recovery regression tests."""
import tempfile
import unittest
from unittest.mock import patch
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database import Base
from models import LocalAdminDB
from auth_config import hash_local_admin_password, verify_local_admin_password
from scripts import recover_local_admin as recovery


class EmergencyAdminRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                                    poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    def tearDown(self):
        self.engine.dispose()

    def test_existing_web_admin_rotates_password_without_recreating_account(self):
        with self.factory() as db:
            db.add(LocalAdminDB(id=1, email="owner@example.test",
                                password_hash=hash_local_admin_password("previous long password")))
            db.commit()
        email = recovery.reset_local_admin(self.factory,
                                           "new secure password 1234",
                                           "new secure password 1234")
        self.assertEqual(email, "owner@example.test")
        with self.factory() as db:
            admin = db.get(LocalAdminDB, 1)
            self.assertTrue(verify_local_admin_password("new secure password 1234",
                                                        admin.password_hash))
            self.assertFalse(verify_local_admin_password("previous long password",
                                                         admin.password_hash))
            self.assertEqual(db.query(LocalAdminDB).count(), 1)

    def test_no_admin_no_default_account_and_no_reset_without_password_match(self):
        with self.assertRaisesRegex(ValueError, "No web-provisioned"):
            recovery.reset_local_admin(self.factory, "new secure password 1234",
                                       "new secure password 1234")
        with self.factory() as db:
            self.assertEqual(db.query(LocalAdminDB).count(), 0)
            db.add(LocalAdminDB(id=1, email="owner@example.test",
                                password_hash=hash_local_admin_password("previous long password")))
            db.commit()
        with self.assertRaisesRegex(ValueError, "differ"):
            recovery.reset_local_admin(self.factory, "new secure password 1234",
                                       "different secure password")
        with self.factory() as db:
            self.assertTrue(verify_local_admin_password(
                "previous long password", db.get(LocalAdminDB, 1).password_hash))

    def test_recovery_cli_refuses_noninteractive_or_unconfirmed_sessions(self):
        with self.assertRaises(SystemExit) as missing:
            recovery.main([])
        self.assertEqual(missing.exception.code, 2)
        with patch.object(recovery.sys.stdin, "isatty", return_value=False), \
             self.assertRaises(SystemExit) as piped:
            recovery.main(["--confirm-offline"])
        self.assertEqual(piped.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
