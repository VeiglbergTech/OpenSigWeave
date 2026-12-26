import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from database import Base
from models import DomainDB, SignatureDB, SignatureVersionDB
from signature_catalog import (
    SignatureNotFoundError,
    SignatureVersionNotFoundError,
    add_signature_version,
    create_signature,
    restore_signature_version,
    update_signature,
)
from signature_storage import SignatureFileStore, SignatureStorageError
from signature_sanitizer import sanitize_signature_html


class SignatureCatalogTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.session = self.Session()
        self.tempdir = tempfile.TemporaryDirectory()
        self.store = SignatureFileStore(self.tempdir.name)

    def tearDown(self):
        self.session.close()
        self.engine.dispose()
        self.tempdir.cleanup()

    def test_create_signature_persists_metadata_and_html_file(self):
        signature, version = create_signature(
            self.session,
            self.store,
            name="Default signature",
            domain_id=None,
            html_content="<p>Hello {{ first_name }}</p>",
            created_by="admin@example.org",
        )

        self.assertEqual(signature.scope, "GLOBAL")
        self.assertEqual(signature.mode, "UNUSED")
        self.assertEqual(version.version_number, 1)
        self.assertEqual(
            self.store.read(signature.name, uuid.UUID(hex=version.id), version.sha256),
            "<p>Hello {{ first_name }}</p>",
        )

    def test_create_signature_rejects_duplicate_storage_name(self):
        create_signature(
            self.session, self.store, name="Shared name", domain_id=None,
            html_content="<p>First</p>",
        )
        with self.assertRaises(Exception):
            create_signature(
                self.session, self.store, name="Shared name", domain_id=None,
                html_content="<p>Second</p>",
            )

    def test_create_signature_rejects_case_insensitive_duplicate_name(self):
        create_signature(
            self.session, self.store, name="Corporate", domain_id=None,
            html_content="<p>First</p>",
        )
        with self.assertRaises(ValueError):
            create_signature(
                self.session, self.store, name="corporate", domain_id=None,
                html_content="<p>Second</p>",
            )

    def test_create_signature_rejects_blank_name(self):
        with self.assertRaises(ValueError):
            create_signature(
                self.session, self.store, name="   ", domain_id=None,
                html_content="<p>Signature</p>",
            )

    def test_create_signature_can_start_inactive(self):
        signature, _ = create_signature(
            self.session, self.store, name="Inactive", domain_id=None,
            html_content="<p>Inactive</p>",
            is_active=False,
        )
        self.assertFalse(signature.is_active)

    def test_new_version_increments_version_number(self):
        signature, first = create_signature(
            self.session,
            self.store,
            name="Versioned",
            domain_id=None,
            html_content="<p>Version 1</p>",
        )
        second = add_signature_version(
            self.session,
            self.store,
            signature.id,
            "<p>Version 2</p>",
        )
        self.assertEqual(first.version_number, 1)
        self.assertEqual(second.version_number, 2)
        self.assertEqual(
            self.store.read(signature.name, uuid.UUID(hex=second.id), second.sha256),
            "<p>Version 2</p>",
        )

    def test_restore_signature_version_creates_new_current_without_overwriting_history(self):
        signature, first = create_signature(
            self.session,
            self.store,
            name="Restorable",
            domain_id=None,
            html_content="<p>Version 1</p>",
        )
        second = add_signature_version(
            self.session,
            self.store,
            signature.id,
            "<p>Version 2</p>",
        )

        restored = restore_signature_version(
            self.session,
            self.store,
            signature.id,
            first.id,
            created_by="admin@example.org",
        )

        self.assertEqual(restored.version_number, 3)
        self.assertEqual(restored.created_by, "admin@example.org")
        self.assertEqual(
            self.store.read(signature.name, uuid.UUID(hex=first.id), first.sha256),
            "<p>Version 1</p>",
        )
        self.assertEqual(
            self.store.read(signature.name, uuid.UUID(hex=second.id), second.sha256),
            "<p>Version 2</p>",
        )
        self.assertEqual(
            self.store.read(signature.name, uuid.UUID(hex=restored.id), restored.sha256),
            "<p>Version 1</p>",
        )
        self.assertEqual(
            (Path(self.tempdir.name) / "signatur" / signature.name / "signature.html").read_text(),
            "<p>Version 1</p>",
        )
        versions = self.session.execute(
            select(SignatureVersionDB)
            .where(SignatureVersionDB.signature_id == signature.id)
            .order_by(SignatureVersionDB.version_number)
        ).scalars().all()
        self.assertEqual([version.version_number for version in versions], [1, 2, 3])

        with self.assertRaises(ValueError):
            restore_signature_version(
                self.session,
                self.store,
                signature.id,
                restored.id,
            )

    def test_restore_rejects_corrupted_snapshot_without_creating_a_version(self):
        signature, first = create_signature(
            self.session, self.store, name="Tamper proof", domain_id=None,
            html_content="<p>Original</p>",
        )
        second = add_signature_version(
            self.session, self.store, signature.id, "<p>Current</p>",
        )
        historical_file = Path(self.tempdir.name) / "signatur" / signature.name / ".versions" / (first.id + ".html")
        historical_file.write_text("<p>Tampered</p>", encoding="utf-8")

        with self.assertRaises(SignatureStorageError):
            restore_signature_version(self.session, self.store, signature.id, first.id)

        persisted = self.session.execute(
            select(SignatureVersionDB)
            .where(SignatureVersionDB.signature_id == signature.id)
            .order_by(SignatureVersionDB.version_number)
        ).scalars().all()
        self.assertEqual([version.id for version in persisted], [first.id, second.id])
        self.assertEqual(
            (Path(self.tempdir.name) / "signatur" / signature.name / "signature.html").read_text(),
            "<p>Current</p>",
        )

    def test_restore_signature_version_rejects_version_from_another_signature(self):
        first_signature, first_version = create_signature(
            self.session, self.store, name="First", domain_id=None,
            html_content="<p>First</p>",
        )
        second_signature, _ = create_signature(
            self.session, self.store, name="Second", domain_id=None,
            html_content="<p>Second</p>",
        )
        with self.assertRaises(SignatureVersionNotFoundError):
            restore_signature_version(
                self.session,
                self.store,
                second_signature.id,
                first_version.id,
            )
        self.assertEqual(
            self.session.execute(
                select(SignatureVersionDB).where(SignatureVersionDB.signature_id == second_signature.id)
            ).scalars().all()[0].version_number,
            1,
        )

    def test_missing_signature_raises_not_found(self):
        with self.assertRaises(SignatureNotFoundError):
            add_signature_version(
                self.session,
                self.store,
                uuid.uuid4().hex,
                "<p>Not found</p>",
            )

    def test_update_signature_metadata_and_deactivate(self):
        signature, _ = create_signature(
            self.session, self.store, name="Original", domain_id=None,
            html_content="<p>Signature</p>",
        )
        domain = DomainDB(domain_name="example.org")
        self.session.add(domain)
        self.session.commit()

        updated = update_signature(
            self.session, self.store, signature.id, name="Renamed", domain_id=domain.id,
            is_active=False,
        )
        self.assertEqual(updated.name, "Renamed")
        self.assertEqual(updated.scope, "DOMAIN")
        self.assertEqual(updated.domain_id, domain.id)
        self.assertFalse(updated.is_active)
        version = self.session.execute(
            select(SignatureVersionDB).where(SignatureVersionDB.signature_id == signature.id)
        ).scalar_one()
        self.assertEqual(version.relative_path, f"signatur/Renamed/.versions/{version.id}.html")
        self.assertEqual(self.store.read("Renamed", uuid.UUID(hex=version.id), version.sha256), "<p>Signature</p>")
        self.assertTrue((Path(self.tempdir.name) / "signatur" / "Renamed" / "signature.html").exists())

    def test_rename_restores_all_historical_assets_after_db_commit_failure(self):
        signature, first = create_signature(
            self.session, self.store, name="Original", domain_id=None,
            html_content="<p>First</p>",
        )
        second = add_signature_version(
            self.session, self.store, signature.id, "<p>Second</p>",
        )
        with patch.object(self.session, "commit", side_effect=RuntimeError("DB down")):
            with self.assertRaisesRegex(RuntimeError, "DB down"):
                update_signature(
                    self.session, self.store, signature.id,
                    name="Renamed", is_active=False,
                )
        self.assertTrue((Path(self.tempdir.name) / "signatur" / "Original").is_dir())
        self.assertFalse((Path(self.tempdir.name) / "signatur" / "Renamed").exists())
        self.assertEqual(self.session.get(SignatureDB, signature.id).name, "Original")
        for version, html in ((first, "<p>First</p>"), (second, "<p>Second</p>")):
            saved = self.session.get(SignatureVersionDB, version.id)
            self.assertTrue(saved.relative_path.startswith("signatur/Original/"))
            self.assertEqual(
                self.store.read("Original", uuid.UUID(hex=version.id), saved.sha256),
                html,
            )

    def test_rename_restores_assets_after_intermediate_metadata_error(self):
        signature, version = create_signature(
            self.session, self.store, name="Metadata-error", domain_id=None,
            html_content="<p>Preserved</p>",
        )
        # The failure occurs after an atomic directory rename but before the
        # DB commit. Previously this failure escaped the rollback/restore scope.
        with patch.object(self.session, "query", side_effect=RuntimeError("SQL failed")):
            with self.assertRaisesRegex(RuntimeError, "SQL failed"):
                update_signature(
                    self.session, self.store, signature.id,
                    name="Different", is_active=True,
                )
        self.assertEqual(self.session.get(SignatureDB, signature.id).name, "Metadata-error")
        self.assertTrue((Path(self.tempdir.name) / "signatur" / "Metadata-error").is_dir())
        self.assertFalse((Path(self.tempdir.name) / "signatur" / "Different").exists())
        self.assertEqual(
            self.store.read("Metadata-error", uuid.UUID(hex=version.id), version.sha256),
            "<p>Preserved</p>",
        )

    def test_update_signature_rejects_unknown_domain(self):
        signature, _ = create_signature(
            self.session, self.store, name="Original", domain_id=None,
            html_content="<p>Signature</p>",
        )
        with self.assertRaises(ValueError):
            update_signature(
                self.session, self.store, signature.id, name="Original", domain_id=999,
                is_active=True,
            )

    def test_failed_database_commit_removes_written_file(self):
        with patch.object(self.session, "commit", side_effect=RuntimeError("commit failed")):
            with self.assertRaises(RuntimeError):
                create_signature(
                    self.session,
                    self.store,
                    name="Rollback",
                    domain_id=None,
                            html_content="<p>Rollback</p>",
                )
        self.assertFalse((Path(self.tempdir.name) / "signatur" / "Rollback").exists())
        self.assertEqual(self.session.execute(select(SignatureDB)).scalars().all(), [])

    def test_signature_source_is_preserved_and_sanitized_before_rendering(self):
        source = (
            '<!--[if mso]><xml>Outlook metadata</xml><![endif]-->'
            '<v:rect id="outlook-box"><v:fill color="#ffffff" /></v:rect>'
            '<p style="color: red; position: fixed" onclick="alert(1)">'
            '{{ first_name }}'
            '<img src="https://example.org/logo.png" onerror="alert(1)">'
            '<a href="javascript:alert(1)">link</a>'
            '<script>alert(1)</script>'
            '</p>'
        )
        signature, version = create_signature(
            self.session,
            self.store,
            name="Untrusted template",
            domain_id=None,
            html_content=source,
        )
        stored = self.store.read(signature.name, uuid.UUID(hex=version.id), version.sha256)
        self.assertEqual(stored, source)

        rendered_source = sanitize_signature_html(stored)
        self.assertIn("{{ first_name }}", rendered_source)
        self.assertIn('src="https://example.org/logo.png"', rendered_source)
        self.assertNotIn("<!--[if mso]", rendered_source)
        self.assertNotIn("<v:rect", rendered_source)
        self.assertNotIn("onclick", rendered_source)
        self.assertNotIn("onerror", rendered_source)
        self.assertNotIn("javascript:", rendered_source)
        self.assertNotIn("<script", rendered_source)
        self.assertNotIn("position", rendered_source)

    def test_signature_image_assets_are_content_addressed_and_validated(self):
        payload = b"\x89PNG\r\n\x1a\n" + b"test-image"
        filename = self.store.write_image(payload, "image/png")
        self.assertRegex(filename, r"^[0-9a-f]{64}\.png$")
        self.assertEqual(self.store.image_path(filename).read_bytes(), payload)
        self.assertEqual(self.store.write_image(payload, "image/png"), filename)
        self.assertEqual(self.store.image_media_type(filename), "image/png")
        with self.assertRaises(SignatureStorageError):
            self.store.write_image(b"not-a-png", "image/png")

    def test_new_signature_versions_preserve_source_too(self):
        signature, _ = create_signature(
            self.session, self.store, name="Versioned", domain_id=None,
            html_content="<p>Version 1</p>",
        )
        source = '<div onmouseover="alert(1)">Version 2<script>bad()</script></div>'
        version = add_signature_version(
            self.session, self.store, signature.id, source,
        )
        stored = self.store.read(signature.name, uuid.UUID(hex=version.id), version.sha256)
        self.assertEqual(stored, source)
        sanitized = sanitize_signature_html(stored)
        self.assertIn("Version 2", sanitized)
        self.assertNotIn("onmouseover", sanitized)
        self.assertNotIn("<script", sanitized)


if __name__ == "__main__":
    unittest.main()
