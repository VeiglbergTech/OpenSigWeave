import hashlib
import io
import json
import os
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from admin_import import AdminImportError, apply_admin_import, inspect_admin_import
from models import Base, DomainDB, SignatureDB, SignatureVersionDB
from signature_catalog import (
    add_signature_version,
    create_signature,
    restore_signature_version,
    update_signature,
)
from signature_renderer import (
    SignatureTemplateValidationError,
    prepare_group_placeholders,
    render_signature_template,
    validate_signature_template,
)
from signature_storage import SignatureFileStore


class PlaceholderValidationRendererTests(unittest.TestCase):
    def test_reported_malformed_placeholder_rejected_with_safe_location(self):
        secret = "SUPER_SECRET_TOKEN_98765"
        template = f"<p>Hello {secret}</p>\n<p>{{{{ custom_secret_attr ))</p>"
        with self.assertRaises(SignatureTemplateValidationError) as ctx:
            validate_signature_template(template)
        err = ctx.exception
        self.assertEqual(err.field, "html_content")
        self.assertEqual(err.line, 2)
        self.assertIsNotNone(err.column)
        self.assertNotIn(secret, err.message)
        self.assertNotIn("custom_secret_attr", err.message)
        self.assertIn("}}", err.guidance)

    def test_unclosed_placeholder_block_comment_and_disallowed_filter_rejected(self):
        cases = [
            "<p>{{ first_name</p>",
            "{% if first_name %}<p>{{ first_name }}</p>",
            "{# unclosed comment",
            "<p>{{ group:INVALID_SLUG }}</p>",
            "<p>{{ title|safe }}</p>",
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(SignatureTemplateValidationError):
                    validate_signature_template(case)

    def test_valid_placeholders_groups_html_links_cid_and_literal_text_accepted(self):
        template = (
            '<p>Best regards, {{ first_name }} {{ last_name }} (Team))</p>'
            '{% if phone %}<p><a href="tel:{{ phone }}">{{ phone }}</a></p>{% endif %}'
            '<p><img src="cid:logo@example.org" alt="Logo"></p>'
            '<p>Literal braces } and parens )) are fine.</p>'
            '{{ group:promo-banner }}'
        )
        validate_signature_template(template)
        prepared, slots = prepare_group_placeholders(template)
        self.assertEqual(slots, {"promo-banner": "group_slot_0"})
        rendered = render_signature_template(
            prepared,
            {
                "first_name": "Alex",
                "last_name": "Example",
                "phone": "+49 123",
                "group_slot_0": "Promo",
            },
        )
        self.assertIn("Alex Example", rendered)
        self.assertIn("cid:logo@example.org", rendered)
        self.assertIn("Promo", rendered)


class PlaceholderValidationCatalogTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = SignatureFileStore(Path(self.tmpdir.name))
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

    def tearDown(self):
        self.engine.dispose()
        self.tmpdir.cleanup()

    def test_create_and_add_version_reject_invalid_placeholder_without_persisting(self):
        with self.Session() as db:
            with self.assertRaises(SignatureTemplateValidationError):
                create_signature(
                    db,
                    self.store,
                    name="Broken",
                    html_content="<p>{{ first_name ))</p>",
                    is_active=True,
                )
            self.assertEqual(db.query(SignatureDB).count(), 0)
            self.assertEqual(db.query(SignatureVersionDB).count(), 0)
            self.assertEqual(list(Path(self.tmpdir.name).rglob("*.html")), [])

            sig, v1 = create_signature(
                db,
                self.store,
                name="Valid",
                html_content="<p>{{ first_name }}</p>",
                is_active=True,
            )
            with self.assertRaises(SignatureTemplateValidationError):
                add_signature_version(
                    db,
                    self.store,
                    sig.id,
                    "<p>{{ last_name ))</p>",
                )
            self.assertEqual(
                db.query(SignatureVersionDB)
                .filter(SignatureVersionDB.signature_id == sig.id)
                .count(),
                1,
            )
            self.assertEqual(
                self.store.read(sig.name, uuid.UUID(hex=v1.id), v1.sha256),
                "<p>{{ first_name }}</p>",
            )

    def test_existing_invalid_signature_cannot_activate_but_can_deactivate_and_repair_atomically(self):
        with self.Session() as db:
            # Simulate a legacy invalid signature already present in DB and storage.
            sig_id = uuid.uuid4().hex
            ver_uuid = uuid.uuid4()
            broken_html = "<p>{{ first_name ))</p>"
            stored = self.store.write(ver_uuid, "LegacyBroken", broken_html)
            db.add(
                SignatureDB(
                    id=sig_id,
                    name="LegacyBroken",
                    scope="GLOBAL",
                    is_active=False,
                )
            )
            db.add(
                SignatureVersionDB(
                    id=ver_uuid.hex,
                    signature_id=sig_id,
                    version_number=1,
                    relative_path=stored.relative_path,
                    sha256=stored.sha256,
                    size_bytes=stored.size_bytes,
                )
            )
            db.commit()

            # Activating without repairing must fail and leave DB unchanged.
            with self.assertRaises(SignatureTemplateValidationError):
                update_signature(
                    db,
                    self.store,
                    sig_id,
                    name="LegacyBroken",
                    is_active=True,
                )
            self.assertFalse(db.get(SignatureDB, sig_id).is_active)

            # Deactivating / renaming while inactive must succeed without rewriting content.
            update_signature(
                db,
                self.store,
                sig_id,
                name="LegacyBrokenRenamed",
                is_active=False,
            )
            self.assertEqual(db.get(SignatureDB, sig_id).name, "LegacyBrokenRenamed")
            self.assertEqual(
                self.store.read("LegacyBrokenRenamed", ver_uuid, stored.sha256),
                broken_html,
            )

            # Atomic update with invalid new HTML must not partially rename or activate.
            with self.assertRaises(SignatureTemplateValidationError):
                update_signature(
                    db,
                    self.store,
                    sig_id,
                    name="ShouldNotRename",
                    is_active=True,
                    html_content="<p>{{ email ))</p>",
                )
            refreshed = db.get(SignatureDB, sig_id)
            self.assertEqual(refreshed.name, "LegacyBrokenRenamed")
            self.assertFalse(refreshed.is_active)

            # Atomic repair with valid HTML activates and creates version 2 in one transaction.
            update_signature(
                db,
                self.store,
                sig_id,
                name="RepairedSig",
                is_active=True,
                html_content="<p>{{ first_name }}</p>",
            )
            repaired = db.get(SignatureDB, sig_id)
            self.assertEqual(repaired.name, "RepairedSig")
            self.assertTrue(repaired.is_active)
            versions = (
                db.query(SignatureVersionDB)
                .filter(SignatureVersionDB.signature_id == sig_id)
                .order_by(SignatureVersionDB.version_number.asc())
                .all()
            )
            self.assertEqual(len(versions), 2)

            # Restoring the historical broken version 1 must be rejected.
            with self.assertRaises(SignatureTemplateValidationError):
                restore_signature_version(db, self.store, sig_id, versions[0].id)
            self.assertEqual(
                db.query(SignatureVersionDB)
                .filter(SignatureVersionDB.signature_id == sig_id)
                .count(),
                2,
            )


class PlaceholderValidationImportTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = SignatureFileStore(Path(self.tmpdir.name))
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

    def tearDown(self):
        self.engine.dispose()
        self.tmpdir.cleanup()

    def _build_export_zip(self, html: str) -> bytes:
        from admin_export import EXPORT_FORMAT, EXPORT_VERSION

        raw = html.encode("utf-8")
        asset_path = "assets/signatures/sig1_v1.html"
        manifest = {
            "format": EXPORT_FORMAT,
            "format_version": EXPORT_VERSION,
            "components": ["signatures"],
            "assets": [
                {
                    "path": asset_path,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size_bytes": len(raw),
                }
            ],
            "exported_at": "2026-01-01T00:00:00Z",
            "data": {
                "signatures": [
                    {
                        "id": uuid.uuid4().hex,
                        "name": "ImportedBroken",
                        "scope": "GLOBAL",
                        "is_active": True,
                        "domain_ids": [],
                        "versions": [
                            {
                                "id": uuid.uuid4().hex,
                                "version_number": 1,
                                "asset": asset_path,
                                "sha256": hashlib.sha256(raw).hexdigest(),
                                "size_bytes": len(raw),
                            }
                        ],
                    }
                ]
            },
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr(asset_path, raw)
        return buf.getvalue()

    def test_import_preview_and_apply_reject_malformed_placeholder(self):
        secret = "IMPORT_SECRET_42"
        payload = self._build_export_zip(f"<p>{secret} {{{{ first_name ))</p>")
        with self.Session() as db:
            plan = inspect_admin_import(db, self.store, payload)
            self.assertFalse(plan["can_apply"])
            self.assertTrue(
                any("Invalid signature template" in msg for msg in plan["conflicts"])
            )
            for msg in plan["conflicts"]:
                self.assertNotIn(secret, msg)

            with self.assertRaises(AdminImportError):
                apply_admin_import(db, self.store, payload)
            self.assertEqual(db.query(SignatureDB).count(), 0)
            self.assertEqual(list(Path(self.tmpdir.name).rglob("*.html")), [])


if __name__ == "__main__":
    unittest.main()
