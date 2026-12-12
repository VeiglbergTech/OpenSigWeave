"""Personal image upload and URL-import authorization regressions."""
import asyncio
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "app.example.org")

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from database import Base
from signature_storage import SignatureFileStore
import main


class PersonalEditorAssetTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()
        self.tempdir = tempfile.TemporaryDirectory()
        self.original_store = main.signature_file_store
        main.signature_file_store = SignatureFileStore(self.tempdir.name)
        self.domain = main.DomainDB(domain_name="example.org", is_active=True, allow_overrides=True)
        self.db.add(self.domain)
        self.db.commit()
        self.user = SimpleNamespace(
            session={"user": {"email": "User@EXAMPLE.ORG", "groups": ["signature-users"],
                              "auth_source": "oidc", "auth_provider_id": "test-idp",
                              "oidc_groups": ["TestUsers"], "idp_roles": ["signature_user"]}},
            headers={"content-type": "image/png"},
            url=SimpleNamespace(path="/api/admin/signature-assets/import-url"), method="POST",
            body=AsyncMock(return_value=bytes.fromhex("89504e470d0a1a0a") + b"image"),
        )
        self.admin = SimpleNamespace(session={"user": {"email": "admin@example.org", "groups": ["signature-admins"], "auth_source": "local"}}, url=SimpleNamespace(path="/api/admin/signature-assets"), method="POST")

    def tearDown(self):
        main.signature_file_store = self.original_store
        self.db.close()
        self.engine.dispose()
        self.tempdir.cleanup()

    def test_allowed_upload_uses_immutable_store_and_default_limit(self):
        expected = "a" * 64 + ".png"
        with patch.object(main.signature_file_store, "write_image", return_value=expected) as writer:
            uploaded = asyncio.run(main.upload_personal_signature_asset(self.user, self.db))
        self.assertEqual(uploaded["url"], "/signature-assets/" + expected)
        writer.assert_called_once_with(awaitable_bytes(self.user), "image/png", max_bytes=6 * 1024 * 1024)

    def test_large_upload_setting_is_shared(self):
        from models import BrandingSettingsDB
        self.db.add(BrandingSettingsDB(id=1, large_image_uploads=True))
        self.db.commit()
        with patch.object(main.signature_file_store, "write_image", return_value="b" * 64 + ".png") as writer:
            asyncio.run(main.upload_personal_signature_asset(self.user, self.db))
        self.assertEqual(writer.call_args.kwargs["max_bytes"], 12 * 1024 * 1024)

    def test_rejects_unregistered_inactive_or_restricted_domains(self):
        for active, allow in ((False, True), (True, False)):
            self.domain.is_active = active
            self.domain.allow_overrides = allow
            self.db.commit()
            with self.assertRaises(HTTPException) as denied:
                asyncio.run(main.upload_personal_signature_asset(self.user, self.db))
            self.assertEqual(denied.exception.status_code, 403)
        self.db.delete(self.domain)
        self.db.commit()
        with self.assertRaises(HTTPException) as missing:
            asyncio.run(main.upload_personal_signature_asset(self.user, self.db))
        self.assertEqual(missing.exception.status_code, 403)

    def test_disabled_override_and_unprivileged_account_cannot_import(self):
        self.db.add(main.UserOverrideDB(user_email="user@example.org", html_content="", is_disabled=True))
        self.db.commit()
        payload = main.ImageUrlImportRequest(url="https://example.net/logo.png")
        with patch.object(main, "import_image_from_url") as importer:
            with self.assertRaises(HTTPException) as disabled:
                main.import_personal_signature_asset_url(self.user, payload, self.db)
            self.assertEqual(disabled.exception.status_code, 403)
            importer.assert_not_called()
        self.user.session["user"]["groups"] = []
        with self.assertRaises(HTTPException) as unauthorized:
            asyncio.run(main.upload_personal_signature_asset(self.user, self.db))
        self.assertEqual(unauthorized.exception.status_code, 403)

    def test_url_import_reuses_validated_importer_and_admin_api_stays_admin_only(self):
        payload = main.ImageUrlImportRequest(url="https://example.net/logo.png")
        with patch.object(main, "import_image_from_url", return_value="c" * 64 + ".png") as importer:
            result = main.import_personal_signature_asset_url(self.user, payload, self.db)
            self.assertEqual(result["url"], "/signature-assets/" + "c" * 64 + ".png")
            importer.assert_called_once_with(main.signature_file_store, payload.url, max_bytes=6 * 1024 * 1024)
        with self.assertRaises(HTTPException) as denied:
            main.import_signature_asset_url(self.user, payload, self.db)
        self.assertEqual(denied.exception.status_code, 403)

    def test_routes_expose_both_personal_and_admin_asset_workflows(self):
        routes = {(r.path, method) for r in main.app.routes for method in (getattr(r, "methods", None) or [])}
        for path in ("/api/signature-assets", "/api/admin/signature-assets",
                     "/api/signature-assets/import-url", "/api/admin/signature-assets/import-url"):
            self.assertIn((path, "POST"), routes)


def awaitable_bytes(request):
    return request.body.return_value


if __name__ == "__main__":
    unittest.main()
