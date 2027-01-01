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


class PlaceholderValidationFalsePositiveAndEngineTests(unittest.TestCase):
    def test_css_literal_braces_jinja_filters_and_comments_have_no_false_positives(self):
        template = (
            "<style>body { color: #222; } @media screen{a{color:red}}</style>"
            "{# internal template note #}"
            '<p style="font-size: 12px;">Hello {{ first_name|default("Team")|upper }}!</p>'
            "<p>Literal braces: { single } and closing }} and parens ))</p>"
            '<p><a href="https://example.org/p?a=1&b=2">Portal</a></p>'
            '<p><img src="cid:brand-logo@example.org" alt="Brand"></p>'
            "{{ group:seasonal-footer }}"
        )
        validate_signature_template(template)
        prepared, slots = prepare_group_placeholders(template)
        self.assertEqual(slots, {"seasonal-footer": "group_slot_0"})
        rendered = render_signature_template(
            prepared, {"first_name": "alex", "group_slot_0": "Footer"}
        )
        self.assertIn("ALEX", rendered)
        self.assertIn("cid:brand-logo@example.org", rendered)
        self.assertIn("Footer", rendered)

    def test_engine_still_fails_closed_on_existing_broken_template(self):
        import asyncio
        from core.engine_contract import normalize_engine_request
        from core.engine_service import SignatureEngineError, SignatureEngineService
        from models import SignatureRuleDB, SignatureRuleConditionDB

        with tempfile.TemporaryDirectory() as tmpdir:
            store = SignatureFileStore(Path(tmpdir))
            engine = create_engine("sqlite:///:memory:")
            Base.metadata.create_all(engine)
            Session = sessionmaker(bind=engine)
            try:
                with Session() as db:
                    domain = DomainDB(domain_name="example.org", is_active=True)
                    db.add(domain)
                    db.flush()

                    sig_id = uuid.uuid4().hex
                    ver_uuid = uuid.uuid4()
                    stored = store.write(ver_uuid, "BrokenRequired", "<p>{{ first_name ))</p>")
                    db.add(
                        SignatureDB(
                            id=sig_id,
                            name="BrokenRequired",
                            domain_id=domain.id,
                            scope="DOMAIN",
                            is_active=True,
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
                    rule = SignatureRuleDB(
                        id=uuid.uuid4().hex,
                        name="Default",
                        priority=1,
                        action_mode="SIGNATURE",
                        signature_id=sig_id,
                        is_enabled=True,
                    )
                    db.add(rule)
                    db.flush()
                    db.add(
                        SignatureRuleConditionDB(
                            rule_id=rule.id,
                            kind="domain_equals",
                            key="",
                            value="example.org",
                        )
                    )
                    db.commit()

                    from identity.attributes import IdentityAttributes

                    async def _resolve_identity(_db, _req, _domain):
                        return IdentityAttributes()

                    service = SignatureEngineService(
                        file_store=store, identity_resolver=_resolve_identity
                    )
                    with self.assertRaises(SignatureEngineError) as ctx:
                        asyncio.run(
                            service.resolve(
                                db,
                                normalize_engine_request("alice@example.org"),
                                commit_selection=True,
                                preview_only=False,
                            )
                        )
                    self.assertEqual(ctx.exception.code, "INVALID_TEMPLATE")
            finally:
                engine.dispose()


class PlaceholderValidationAuthTests(unittest.TestCase):
    def _fake_request(self, user):
        class _Req:
            def __init__(self, session):
                self.session = session

        return _Req({"user": user} if user is not None else {})

    def test_validate_endpoint_allows_signature_editors_including_local_admin(self):
        import time
        from unittest import mock
        import secrets
        from auth_config import hash_local_admin_password
        os.environ.setdefault("SECRET_KEY", secrets.token_urlsafe(32))
        os.environ.setdefault("ENGINE_API_KEY", secrets.token_urlsafe(32))
        os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
        os.environ.setdefault("LOCAL_ADMIN_PASSWORD_HASH", hash_local_admin_password("test-admin-password"))
        import main
        from fastapi import HTTPException
        from core.access_control import Role

        # Real local emergency admin session (has ADMINISTRATOR, not PERSONAL_READ).
        local_admin_req = self._fake_request(
            {
                "email": "admin@example.org",
                "auth_source": "local",
                "groups": ["signature-admins"],
                "session_id": "test-local-admin-session",
                "expires_at": int(time.time()) + 3600,
            }
        )
        self.assertEqual(
            main.validate_signature_endpoint(
                main.SignatureValidateRequest(html_content="<p>{{ first_name }}</p>"),
                local_admin_req,
            ),
            {"valid": True},
        )
        with self.assertRaises(SignatureTemplateValidationError):
            main.validate_signature_endpoint(
                main.SignatureValidateRequest(html_content="<p>{{ first_name ))</p>"),
                local_admin_req,
            )

        base_req = self._fake_request({"email": "user@example.org"})
        for role in (Role.ADMINISTRATOR, Role.SIGNATURE_ADMINISTRATOR, Role.SIGNATURE_USER):
            with self.subTest(allowed_role=role):
                with mock.patch.object(main, "roles_from_session", return_value=frozenset({role})):
                    self.assertEqual(
                        main.validate_signature_endpoint(
                            main.SignatureValidateRequest(html_content="<p>{{ first_name }}</p>"),
                            base_req,
                        ),
                        {"valid": True},
                    )

        for roles in (
            frozenset({Role.AUDITOR}),
            frozenset({Role.BACKUP_ADMINISTRATOR}),
            frozenset(),
        ):
            with self.subTest(denied_roles=roles):
                with mock.patch.object(main, "roles_from_session", return_value=roles):
                    with self.assertRaises(HTTPException) as ctx:
                        main.validate_signature_endpoint(
                            main.SignatureValidateRequest(html_content="<p>{{ first_name }}</p>"),
                            base_req,
                        )
                    self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx:
            main.validate_signature_endpoint(
                main.SignatureValidateRequest(html_content="<p>{{ first_name }}</p>"),
                self._fake_request(None),
            )
        self.assertEqual(ctx.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
