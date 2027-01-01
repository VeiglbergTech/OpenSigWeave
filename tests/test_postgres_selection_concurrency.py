"""PostgreSQL-only concurrency regression for signature-group selection."""
import os
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.orm import sessionmaker

from core.group_selection_repository import select_and_record_group_signature
from models import (DomainDB, GroupSelectionStateDB, SignatureDB, SignatureGroupDB, SignatureGroupMemberDB, SignatureVersionDB)
from signature_catalog import create_signature, add_signature_version
from signature_storage import SignatureFileStore


DATABASE_URL = os.environ.get("DATABASE_URL", "")
POSTGRES_URL = DATABASE_URL.startswith(("postgresql://", "postgresql+psycopg://"))


@unittest.skipUnless(POSTGRES_URL, "requires the PostgreSQL CI database")
class PostgreSQLSelectionConcurrencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine(DATABASE_URL, pool_size=12, max_overflow=0)
        cls.Session = sessionmaker(bind=cls.engine, expire_on_commit=False)

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def test_catalog_share_lock_does_not_block_an_unrelated_sender(self):
        """Concurrent catalog readers must not force every sender to queue."""
        principal = f"oidc:{uuid.uuid4().hex}"
        group_id = uuid.uuid4().hex
        signature_id = uuid.uuid4().hex
        with self.Session.begin() as session:
            domain = DomainDB(domain_name=f"{uuid.uuid4().hex}.example", is_active=True)
            session.add(domain)
            session.flush()
            domain_id = domain.id
            session.add(SignatureGroupDB(
                id=group_id, name="Unrelated principal", slug=f"cc-{group_id[:12]}",
                is_active=True,
            ))
            session.add(SignatureDB(
                id=signature_id, name=f"Signature-{signature_id}", scope="GLOBAL",
                mode="UNUSED", is_active=True,
            ))
            session.add(SignatureGroupMemberDB(
                group_id=group_id, signature_id=signature_id, weight=1, is_enabled=True,
            ))
        try:
            # A concurrent reader holds FOR SHARE. The previous group
            # candidate FOR UPDATE blocked here; the new read does not.
            # A real administrator's FOR UPDATE still legitimately blocks
            # foreign-key KEY SHARE checks on the selected signature.
            with self.Session() as editor:
                editor.execute(
                    select(SignatureDB).where(SignatureDB.id == signature_id)
                    .with_for_update(read=True)
                ).scalar_one()
                with ThreadPoolExecutor(max_workers=1) as executor:
                    def select_other_sender():
                        with self.Session.begin() as session:
                            # Independent protection against an indefinitely blocked CI job.
                            session.execute(
                                text("SELECT set_config('lock_timeout', '1500ms', true)")
                            )
                            return select_and_record_group_signature(
                                session, principal, group_id, domain_id
                            ).id
                    result = executor.submit(select_other_sender).result(timeout=8)
                self.assertEqual(result, signature_id)
                editor.rollback()
        finally:
            with self.Session.begin() as session:
                session.execute(delete(GroupSelectionStateDB).where(
                    GroupSelectionStateDB.principal_id == principal,
                    GroupSelectionStateDB.group_id == group_id,
                ))
                session.execute(delete(SignatureGroupMemberDB).where(
                    SignatureGroupMemberDB.group_id == group_id,
                ))
                session.execute(delete(SignatureGroupDB).where(SignatureGroupDB.id == group_id))
                session.execute(delete(SignatureDB).where(SignatureDB.id == signature_id))
                session.execute(delete(DomainDB).where(DomainDB.id == domain_id))

    def test_concurrent_group_messages_never_repeat_previous_signature(self):
        principal = f"authentik:{uuid.uuid4().hex}"
        domain_id = None
        group_id = uuid.uuid4().hex
        signature_ids = [uuid.uuid4().hex for _ in range(3)]
        with self.Session.begin() as session:
            domain = DomainDB(domain_name=f"{uuid.uuid4().hex}.example", is_active=True)
            group = SignatureGroupDB(id=group_id, name="Concurrency group", slug=f"cg-{group_id[:12]}", is_active=True)
            session.add_all([domain, group])
            session.flush()
            domain_id = domain.id
            session.add_all([
                SignatureDB(id=signature_id, name=f"Group {index}", scope="GLOBAL", mode="UNUSED", is_active=True)
                for index, signature_id in enumerate(signature_ids)
            ])
            session.add_all([
                SignatureGroupMemberDB(group_id=group_id, signature_id=signature_id, weight=1, is_enabled=True)
                for signature_id in signature_ids
            ])

        selected_in_transaction_order = []
        result_lock = threading.Lock()
        start = threading.Barrier(12)

        def select_one(_):
            with self.Session() as session:
                start.wait(timeout=15)
                selected = select_and_record_group_signature(session, principal, group_id, domain_id)
                self.assertIsNotNone(selected)
                with result_lock:
                    selected_in_transaction_order.append(selected.id)
                session.commit()
                return selected.id

        try:
            with ThreadPoolExecutor(max_workers=12) as executor:
                results = list(executor.map(select_one, range(12)))
            self.assertEqual(len(results), 12)
            self.assertTrue(set(results).issubset(set(signature_ids)))
            self.assertTrue(
                all(previous != current for previous, current in zip(
                    selected_in_transaction_order, selected_in_transaction_order[1:]
                )),
                selected_in_transaction_order,
            )
        finally:
            with self.Session.begin() as session:
                session.execute(delete(GroupSelectionStateDB).where(
                    GroupSelectionStateDB.principal_id == principal,
                    GroupSelectionStateDB.group_id == group_id,
                ))
                session.execute(delete(SignatureGroupMemberDB).where(SignatureGroupMemberDB.group_id == group_id))
                session.execute(delete(SignatureGroupDB).where(SignatureGroupDB.id == group_id))
                session.execute(delete(SignatureDB).where(SignatureDB.id.in_(signature_ids)))
                session.execute(delete(DomainDB).where(DomainDB.id == domain_id))


    def test_rollback_of_uncommitted_selection_is_not_persisted(self):
        """A failed mail rewrite must not consume the no-repeat rotation state."""
        principal = f"authentik:{uuid.uuid4().hex}"
        group_id = uuid.uuid4().hex
        signatures = [uuid.uuid4().hex, uuid.uuid4().hex]
        with self.Session.begin() as db:
            domain = DomainDB(
                domain_name=f"{uuid.uuid4().hex}.example", is_active=True,
            )
            db.add(domain)
            db.add(SignatureGroupDB(
                id=group_id, name="Rollback race", slug=f"rb-{group_id[:12]}", is_active=True,
            ))
            db.add_all([
                SignatureDB(id=sid, name=f"Rollback {sid}",
                            scope="GLOBAL", mode="UNUSED", is_active=True)
                for sid in signatures
            ])
            db.flush()
            domain_id = domain.id
            db.add_all([
                SignatureGroupMemberDB(
                    group_id=group_id, signature_id=sid, weight=1, is_enabled=True,
                )
                for sid in signatures
            ])
        try:
            with self.Session() as first:
                selected_but_rejected = select_and_record_group_signature(
                    first, principal, group_id, domain_id
                )
                self.assertIsNotNone(selected_but_rejected)
                first.rollback()

            with self.Session.begin() as db:
                self.assertIsNone(db.get(GroupSelectionStateDB, (principal, group_id)))
                accepted = select_and_record_group_signature(db, principal, group_id, domain_id)
                self.assertIn(accepted.id, signatures)

            with self.Session.begin() as db:
                previous = db.get(GroupSelectionStateDB, (principal, group_id))
                self.assertEqual(previous.last_signature_id, accepted.id)
                following = select_and_record_group_signature(db, principal, group_id, domain_id)
                self.assertNotEqual(following.id, accepted.id)

            with self.Session() as db:
                self.assertEqual(db.get(GroupSelectionStateDB, (principal, group_id)).last_signature_id,
                                 following.id)
        finally:
            with self.Session.begin() as db:
                db.execute(delete(GroupSelectionStateDB).where(
                    GroupSelectionStateDB.principal_id == principal,
                    GroupSelectionStateDB.group_id == group_id,
                ))
                db.execute(delete(SignatureGroupMemberDB).where(
                    SignatureGroupMemberDB.group_id == group_id
                ))
                db.execute(delete(SignatureGroupDB).where(SignatureGroupDB.id == group_id))
                db.execute(delete(SignatureDB).where(SignatureDB.id.in_(signatures)))
                db.execute(delete(DomainDB).where(DomainDB.id == domain_id))


@unittest.skipUnless(POSTGRES_URL, "requires the PostgreSQL CI database")
class PostgreSQLCatalogConcurrencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine(DATABASE_URL, pool_size=12, max_overflow=0)
        cls.Session = sessionmaker(bind=cls.engine, expire_on_commit=False)

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def test_simultaneous_casefold_duplicate_catalog_creates_only_one_row(self):
        token = uuid.uuid4().hex
        name = f"Race-{token}"
        start = threading.Barrier(2)
        with tempfile.TemporaryDirectory(prefix="osw-pg-catalog-") as root:
            store = SignatureFileStore(root)

            def create_one(value):
                with self.Session() as session:
                    start.wait(timeout=15)
                    try:
                        signature, _ = create_signature(
                            session, store, name=value, html_content="<p>Catalog</p>"
                        )
                        return ("created", signature.id)
                    except ValueError:
                        session.rollback()
                        return ("duplicate", None)

            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(pool.map(create_one, [name, name.casefold()]))
                self.assertEqual(sorted(kind for kind, _ in results),
                                 ["created", "duplicate"])
                with self.Session() as session:
                    rows = [
                        item for item in session.execute(
                            select(SignatureDB).where(SignatureDB.name.in_(
                                [name, name.casefold()]
                            ))
                        ).scalars()
                    ]
                    self.assertEqual(len(rows), 1)
            finally:
                ids = [ident for status, ident in results if status == "created"] if 'results' in locals() else []
                with self.Session.begin() as session:
                    session.execute(delete(SignatureVersionDB).where(
                        SignatureVersionDB.signature_id.in_(ids)
                    ))
                    session.execute(delete(SignatureDB).where(SignatureDB.id.in_(ids)))

    def test_parallel_versions_remain_contiguous_and_immutable(self):
        token = uuid.uuid4().hex
        name = f"History-{token}"
        with tempfile.TemporaryDirectory(prefix="osw-pg-versions-") as root:
            store = SignatureFileStore(root)
            with self.Session() as db:
                signature, initial = create_signature(
                    db, store, name=name, html_content="<p>Baseline</p>",
                )
                signature_id = signature.id
            barrier = threading.Barrier(6)

            def add_one(index):
                with self.Session() as session:
                    barrier.wait(timeout=15)
                    version = add_signature_version(
                        session, store, signature_id, f"<p>Parallel {index}</p>",
                    )
                    return version.id, version.version_number, index

            try:
                with ThreadPoolExecutor(max_workers=6) as pool:
                    versions = list(pool.map(add_one, range(6)))
                self.assertEqual(sorted(vnum for _, vnum, _ in versions),
                                 [2, 3, 4, 5, 6, 7])
                with self.Session() as db:
                    rows = db.execute(select(SignatureVersionDB).where(
                        SignatureVersionDB.signature_id == signature_id
                    )).scalars().all()
                    self.assertEqual(len(rows), 7)
                    self.assertEqual(sorted(row.version_number for row in rows),
                                     list(range(1, 8)))
                    for row in rows:
                        stored = store.read(name, uuid.UUID(hex=row.id), row.sha256)
                        if row.id == initial.id:
                            self.assertEqual(stored, "<p>Baseline</p>")
                        else:
                            original = next(index for ident, _, index in versions
                                            if ident == row.id)
                            self.assertEqual(stored, f"<p>Parallel {original}</p>")
            finally:
                with self.Session.begin() as session:
                    session.execute(delete(SignatureVersionDB).where(
                        SignatureVersionDB.signature_id == signature_id
                    ))
                    session.execute(delete(SignatureDB).where(
                        SignatureDB.id == signature_id
                    ))


if __name__ == "__main__":
    unittest.main()
