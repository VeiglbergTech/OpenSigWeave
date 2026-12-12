"""Admin list queries must remain bounded as the catalog grows.

N+1 regression, response compatibility and access-control tests. These use an
isolated SQLite database; PostgreSQL rotation correctness is tested separately.
"""
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "localhost,127.0.0.1")
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
from auth_config import hash_local_admin_password
os.environ.setdefault("LOCAL_ADMIN_PASSWORD_HASH", hash_local_admin_password("correct horse battery staple"))

from fastapi import HTTPException
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
from database import Base
from models import (
    DomainDB, SignatureDB, SignatureDomainDB, SignatureVersionDB,
    SignatureGroupDB, SignatureGroupDomainDB, SignatureGroupMemberDB,
    SignatureRuleDB, SignatureRuleConditionDB,
)


class AdminListQueryEfficiencyTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                                    poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session.begin() as db:
            domain = DomainDB(domain_name="query-benchmark.example.test", is_active=True)
            db.add(domain)
            db.flush()
            self.domain_id = domain.id
            for index in range(24):
                sid = f"{index:032x}"
                gid = f"{index:032x}"
                rid = f"{index:032x}"
                db.add(SignatureDB(id=sid, name=f"Signature {index:02}", scope="GLOBAL",
                                   mode="UNUSED", is_active=True))
                db.flush()
                db.add(SignatureDomainDB(signature_id=sid, domain_id=domain.id))
                db.add(SignatureGroupDB(id=gid, name=f"Group {index:02}",
                                        slug=f"group-{index:02}", is_active=True))
                db.flush()
                db.add(SignatureGroupDomainDB(group_id=gid, domain_id=domain.id))
                db.add(SignatureGroupMemberDB(group_id=gid, signature_id=sid,
                                              weight=index + 1, is_enabled=True))
                db.add(SignatureRuleDB(id=rid, name=f"Rule {index:02}",
                                       priority=index, is_enabled=True))
                db.flush()
                for version in (1, 2):
                    db.add(SignatureVersionDB(
                        id=f"{index * 2 + version:032x}", signature_id=sid,
                        version_number=version,
                        relative_path=f"test/{index}/{version}",
                        sha256="0" * 64, size_bytes=1))
                for offset in (0, 1):
                    db.add(SignatureRuleConditionDB(
                        rule_id=rid, kind="sender", key=f"key-{offset}",
                        value=f"value-{index}-{offset}"))

    def tearDown(self):
        self.engine.dispose()

    def measure(self, fn):
        statements = []
        def record(conn, cursor, statement, params, context, executemany):
            if statement.lstrip().upper().startswith("SELECT"):
                statements.append(statement)
        event.listen(self.engine, "before_cursor_execute", record)
        try:
            with self.Session() as db:
                with patch.object(main, "is_admin_user", return_value=True):
                    result = fn(None, db)
        finally:
            event.remove(self.engine, "before_cursor_execute", record)
        return result, statements

    def test_signature_list_is_three_queries_and_preserves_versions_and_domains(self):
        rows, statements = self.measure(main.list_signatures)
        self.assertEqual(len(statements), 3, statements)
        self.assertEqual(len(rows), 24)
        self.assertEqual(rows[0]["name"], "Signature 00")
        self.assertEqual(rows[0]["domain_ids"], [self.domain_id])
        self.assertEqual(rows[0]["versions"], 2)
        self.assertEqual(rows[-1]["versions"], 2)
        self.assertEqual(len(rows[0]["marker_code"]), 4)

    def test_group_list_is_three_queries_and_preserves_member_weights(self):
        rows, statements = self.measure(main.list_signature_groups)
        self.assertEqual(len(statements), 3, statements)
        self.assertEqual(len(rows), 24)
        self.assertEqual(rows[0]["domain_ids"], [self.domain_id])
        self.assertEqual(rows[0]["members"], [{
            "signature_id": f"{0:032x}", "weight": 1, "is_enabled": True,
        }])
        self.assertEqual(rows[-1]["members"][0]["weight"], 24)

    def test_rule_list_is_two_queries_and_preserves_condition_order(self):
        rows, statements = self.measure(main.list_signature_rules)
        self.assertEqual(len(statements), 2, statements)
        self.assertEqual(len(rows), 24)
        self.assertEqual(rows[0]["priority"], 23)
        self.assertEqual([x["key"] for x in rows[0]["conditions"]],
                         ["key-0", "key-1"])
        self.assertEqual(rows[-1]["priority"], 0)

    def test_rejects_non_administrator_without_database_reads(self):
        with self.Session() as db, patch.object(main, "is_admin_user", return_value=False):
            for fn in (main.list_signatures, main.list_signature_groups, main.list_signature_rules):
                with self.subTest(endpoint=fn.__name__):
                    with self.assertRaises(HTTPException) as raised:
                        fn(None, db)
                    self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
