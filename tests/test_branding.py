"""Branding validation, persistence, safe public assets and reset regressions."""
import base64
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import zlib

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "signature-test.example.org,app.example.org")
from auth_config import hash_local_admin_password
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
os.environ.setdefault("LOCAL_ADMIN_PASSWORD_HASH", hash_local_admin_password("correct horse battery staple"))

import core.branding as branding
import main
from core.branding import DEFAULT_APP_COLOR, DEFAULT_APP_NAME, branding_context, decode_branding_data_url
from database import Base, get_db
from fastapi import HTTPException
from fastapi.testclient import TestClient
from models import BrandingSettingsDB


def png_chunk(kind: bytes, data: bytes) -> bytes:
    return (len(data).to_bytes(4, "big") + kind + data
            + zlib.crc32(kind + data).to_bytes(4, "big"))


def valid_png() -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    pixels = zlib.compress(b"\x00\xff\x00\x00\xff")
    return (branding.PNG_SIGNATURE + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"IDAT", pixels) + png_chunk(b"IEND", b""))


def valid_ico() -> bytes:
    image = valid_png()
    entry = bytes([1, 1, 0, 0]) + (1).to_bytes(2, "little") + (32).to_bytes(2, "little")
    entry += len(image).to_bytes(4, "little") + (22).to_bytes(4, "little")
    return b"\x00\x00\x01\x00\x01\x00" + entry + image


def data_url(payload: bytes, mime: str = "image/png") -> str:
    return "data:" + mime + ";base64," + base64.b64encode(payload).decode("ascii")


class BrandingTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.db = self.Session()
        self.admin = SimpleNamespace(session={"user": {"groups": ["signature-admins"], "auth_source": "local"}}, url=SimpleNamespace(path="/api/admin/branding"), method="PUT")
        self.normal = SimpleNamespace(session={"user": {"groups": ["signature-users"]}}, url=SimpleNamespace(path="/api/admin/branding"), method="PUT")

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def update(self, **changes):
        payload = {"app_name": "Example Signatures", "app_color": "#123456"}
        payload.update(changes)
        return main.update_admin_branding(main.BrandingUpdateRequest(**payload), self.admin, self.db)


    def test_large_image_toggle_is_persisted_and_resets_to_six_mib(self):
        initial = self.update()
        self.assertFalse(initial["large_image_uploads"])
        self.assertEqual(initial["image_upload_limit_mib"], 6)
        enabled = self.update(large_image_uploads=True)
        self.assertTrue(enabled["large_image_uploads"])
        self.assertEqual(enabled["image_upload_limit_mib"], 12)
        self.db.close()
        self.db = self.Session()
        self.assertTrue(self.db.get(BrandingSettingsDB, 1).large_image_uploads)
        reset = main.reset_admin_branding(self.admin, self.db)
        self.assertFalse(reset["large_image_uploads"])
        self.assertEqual(reset["image_upload_limit_mib"], 6)

    def test_defaults_are_available_without_database_row(self):
        result = branding_context(self.db)
        self.assertEqual(result["app_name"], DEFAULT_APP_NAME)
        self.assertEqual(result["app_color"], DEFAULT_APP_COLOR)
        self.assertFalse(result["has_custom_logo"])
        self.assertFalse(result["has_custom_favicon"])
        self.assertFalse(result["has_custom_dark_logo"])

    def test_valid_png_and_ico_files_are_accepted(self):
        png = valid_png()
        ico = valid_ico()
        self.assertEqual(decode_branding_data_url(data_url(png), allowed_mimes={"image/png"}, max_bytes=512 * 1024), (png, "image/png"))
        self.assertEqual(decode_branding_data_url(data_url(ico, "image/x-icon"), allowed_mimes={"image/x-icon"}, max_bytes=256 * 1024), (ico, "image/x-icon"))
        self.assertEqual(decode_branding_data_url(data_url(ico, "image/vnd.microsoft.icon"), allowed_mimes={"image/vnd.microsoft.icon"}, max_bytes=256 * 1024)[0], ico)

    def test_bad_images_are_rejected_not_just_signature_checked(self):
        png = valid_png()
        invalid = [
            b"not a PNG", branding.PNG_SIGNATURE + b"payload",
            png[:-1], png + b"trailing-data", png[:40], png[:48] + b"evil" + png[52:],
            png[:20] + bytes([png[20] ^ 0xff]) + png[21:],  # corrupt IHDR dimensions/CRC
            (branding.PNG_SIGNATURE + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
             + png_chunk(b"IDAT", b"not zlib") + png_chunk(b"IEND", b"")),
        ]
        for image in invalid:
            with self.subTest(size=len(image)):
                with self.assertRaises(ValueError):
                    decode_branding_data_url(data_url(image), allowed_mimes={"image/png"}, max_bytes=512 * 1024)
        for bad_ico in (b"\x00\x00\x01\x00", b"\x00\x00\x01\x00\x01\x00" + b"\x00" * 16, valid_ico()[:-10], valid_ico()[:22] + b"\x28" + b"\x00" * 39):
            with self.subTest(ico=len(bad_ico)):
                with self.assertRaises(ValueError):
                    decode_branding_data_url(data_url(bad_ico, "image/x-icon"), allowed_mimes={"image/x-icon"}, max_bytes=1024)

    def test_mime_base64_and_size_validation(self):
        png = valid_png()
        cases = [
            (data_url(png, "image/svg+xml"), {"image/png"}, 1024),
            (data_url(png, "image/jpeg"), {"image/png"}, 1024),
            ("data:image/png;base64,AAAA!", {"image/png"}, 1024),
            ("data:image/png;charset=utf8;base64," + base64.b64encode(png).decode("ascii"), {"image/png"}, 1024),
            (data_url(png), {"image/png"}, 10),
            ("data:image/png;base64,", {"image/png"}, 1024),
            (data_url(b""), {"image/png"}, 1024),
        ]
        for input_url, types, limit in cases:
            with self.subTest(url=input_url[:55]):
                with self.assertRaises(ValueError):
                    decode_branding_data_url(input_url, allowed_mimes=types, max_bytes=limit)

    def test_branding_update_persists_reloads_and_resets_each_asset(self):
        logo, icon = valid_png(), valid_ico()
        result = self.update(logo_data_url=data_url(logo), favicon_data_url=data_url(icon, "image/x-icon"))
        self.assertEqual(result["app_name"], "Example Signatures")
        self.assertEqual(result["app_color"], "#123456")
        self.assertTrue(result["has_custom_logo"])
        self.assertTrue(result["has_custom_favicon"])
        self.db.close()
        self.db = self.Session()  # new session as after a new worker/reload
        saved = self.db.get(BrandingSettingsDB, 1)
        self.assertEqual(saved.logo_png, logo)
        self.assertEqual(saved.favicon_data, icon)
        self.assertEqual(saved.favicon_mime, "image/x-icon")
        self.assertEqual(branding_context(self.db)["app_name"], "Example Signatures")
        result = self.update(reset_logo=True)
        self.assertFalse(result["has_custom_logo"])
        self.assertTrue(result["has_custom_favicon"])
        result = self.update(app_name="OpenSigWeave", app_color="#ff7043", reset_favicon=True)
        self.assertFalse(result["has_custom_logo"])
        self.assertFalse(result["has_custom_favicon"])
        self.assertIsNone(self.db.get(BrandingSettingsDB, 1).favicon_mime)

    def test_dark_logo_independent_fallback_and_persistence(self):
        light = valid_png()
        dark = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYPj/HwADAgH/5ncLrgAAAABJRU5ErkJggg=="
        )
        self.update(logo_data_url=data_url(light))
        self.assertEqual(main.branding_logo_dark(self.db).body, light)
        self.assertFalse(branding_context(self.db)["has_custom_dark_logo"])
        self.update(dark_logo_data_url=data_url(dark))
        self.assertTrue(branding_context(self.db)["has_custom_dark_logo"])
        self.assertEqual(self.db.get(BrandingSettingsDB, 1).logo_png, light)
        self.assertEqual(main.branding_logo_dark(self.db).body, dark)
        self.db.close()
        self.db = self.Session()
        self.assertEqual(self.db.get(BrandingSettingsDB, 1).dark_logo_png, dark)
        brand = main.get_admin_branding(self.admin, self.db)
        self.assertTrue(brand["has_custom_dark_logo"])
        self.assertEqual(brand["dark_logo_url"], "/branding/logo-dark.png")
        self.update(reset_logo=True)
        self.assertIsNone(self.db.get(BrandingSettingsDB, 1).logo_png)
        self.assertEqual(main.branding_logo_dark(self.db).body, dark)
        self.update(logo_data_url=data_url(light), reset_dark_logo=True)
        self.assertIsNone(self.db.get(BrandingSettingsDB, 1).dark_logo_png)
        self.assertEqual(main.branding_logo_dark(self.db).body, light)

    def test_full_reset_restores_every_setting_and_survives_new_session(self):
        light = valid_png()
        dark = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYPj/HwADAgH/5ncLrgAAAABJRU5ErkJggg=="
        )
        icon = valid_ico()
        self.update(
            logo_data_url=data_url(light),
            dark_logo_data_url=data_url(dark),
            favicon_data_url=data_url(icon, "image/x-icon"),
        )
        self.assertTrue(branding_context(self.db)["has_custom_dark_logo"])
        self.db.close()
        self.db = self.Session()

        result = main.reset_admin_branding(self.admin, self.db)
        self.assertEqual(result["app_name"], DEFAULT_APP_NAME)
        self.assertEqual(result["app_color"], DEFAULT_APP_COLOR)
        self.assertFalse(result["has_custom_logo"])
        self.assertFalse(result["has_custom_dark_logo"])
        self.assertFalse(result["has_custom_favicon"])
        self.assertEqual(Path(main.branding_logo(self.db).path), branding.BUILTIN_LOGO_PATH)
        self.assertEqual(Path(main.branding_logo_dark(self.db).path), branding.BUILTIN_LOGO_PATH)
        favicon_response = main.branding_favicon(self.db)
        self.assertEqual(Path(favicon_response.path), branding.BUILTIN_FAVICON_PATH
                         if branding.BUILTIN_FAVICON_PATH.is_file() else branding.BUILTIN_LOGO_PATH)
        saved = self.db.get(BrandingSettingsDB, 1)
        self.assertEqual(saved.app_name, DEFAULT_APP_NAME)
        self.assertEqual(saved.app_color, DEFAULT_APP_COLOR)
        for field in ("logo_png", "dark_logo_png", "favicon_data", "favicon_mime"):
            self.assertIsNone(getattr(saved, field), field)

        self.db.close()
        self.db = self.Session()
        self.assertEqual(branding_context(self.db)["app_name"], DEFAULT_APP_NAME)
        self.assertFalse(branding_context(self.db)["has_custom_dark_logo"])
        self.assertEqual(main.reset_admin_branding(self.admin, self.db)["app_color"], DEFAULT_APP_COLOR)

    def test_invalid_updates_are_atomic(self):
        self.update(logo_data_url=data_url(valid_png()))
        original = self.db.get(BrandingSettingsDB, 1).logo_png
        for opts in (
            {"logo_data_url": data_url(branding.PNG_SIGNATURE + b"wrong")},
            {"favicon_data_url": data_url(valid_png(), "image/svg+xml")},
            {"logo_data_url": data_url(valid_png()), "reset_logo": True},
            {"dark_logo_data_url": data_url(valid_png()), "reset_dark_logo": True},
            {"dark_logo_data_url": data_url(branding.PNG_SIGNATURE + b"corrupt")},
            {"dark_logo_data_url": data_url(valid_png(), "image/svg+xml")},
            {"dark_logo_data_url": data_url(valid_png()), "favicon_data_url": data_url(b"broken", "image/png")},
            {"dark_logo_data_url": data_url(valid_png()), "logo_data_url": data_url(b"broken", "image/png")},
            {"favicon_data_url": data_url(valid_ico(), "image/x-icon"), "reset_favicon": True},
            {"app_color": "#xxxzzz"},
            {"app_name": "   "},
            {"app_name": "unsafe\nname"},
        ):
            with self.subTest(opts=str(opts)[:100]):
                with self.assertRaises(HTTPException) as problem:
                    self.update(**opts)
                self.assertEqual(problem.exception.status_code, 422)
                self.db.expire_all()
                self.assertEqual(self.db.get(BrandingSettingsDB, 1).logo_png, original)

    def test_non_admin_cannot_read_or_modify_branding(self):
        with self.assertRaises(HTTPException) as get_denied:
            main.get_admin_branding(self.normal, self.db)
        self.assertEqual(get_denied.exception.status_code, 403)
        with self.assertRaises(HTTPException) as put_denied:
            main.update_admin_branding(main.BrandingUpdateRequest(app_name="X", app_color="#112233"), self.normal, self.db)
        self.assertEqual(put_denied.exception.status_code, 403)
        with self.assertRaises(HTTPException) as reset_denied:
            main.reset_admin_branding(self.normal, self.db)
        self.assertEqual(reset_denied.exception.status_code, 403)

    def test_public_asset_routes_content_types_cache_and_default_fallback(self):
        def db_override():
            yield self.db
        previous = main.app.dependency_overrides.get(get_db)
        main.app.dependency_overrides[get_db] = db_override
        previous_attribute_provider = main.attribute_provider
        try:
            with TestClient(main.app, base_url="http://signature-test.example.org") as client:
                bundled = client.get("/branding/builtin/logo.png")
                self.assertEqual(bundled.status_code, 200)
                self.assertEqual(branding.BUILTIN_LOGO_PATH.name, "logo.svg")
                self.assertEqual(bundled.content, branding.BUILTIN_LOGO_PATH.read_bytes())
                self.assertEqual(bundled.headers["content-type"], "image/svg+xml")
                self.assertIn("sandbox", bundled.headers["content-security-policy"])
                self.assertIn("no-cache", bundled.headers["cache-control"])
                self.assertEqual(bundled.headers["x-content-type-options"], "nosniff")
                # Only a matching content revision may enable immutable caching.
                from core.static_assets import static_asset_revision
                version = static_asset_revision()
                optimized = client.get(
                    "/static/js/portal.js?v=" + version,
                    headers={"Accept-Encoding": "gzip"}
                )
                self.assertEqual(optimized.status_code, 200)
                self.assertIn("public", optimized.headers["cache-control"])
                self.assertIn("immutable", optimized.headers["cache-control"])
                self.assertEqual(optimized.headers.get("content-encoding"), "gzip")
                self.assertIn("accept-encoding", optimized.headers.get("vary", "").lower())
                for url in (
                    "/static/js/portal.js",
                    "/static/js/portal.js?v=stale",
                    "/static/js/portal.js?v=" + version + "&unexpected=1",
                ):
                    self.assertIn("no-cache", client.get(url).headers["cache-control"], url)
                self.assertIn("no-store", client.get("/login").headers["cache-control"])
                self.assertEqual(client.get("/branding/logo.png").content, bundled.content)
                self.assertEqual(client.get("/branding/logo-dark.png").content, bundled.content)
                self.assertEqual(client.get("/branding/logo-dark.png").headers["content-type"], "image/svg+xml")
                default_icon = client.get("/branding/favicon")
                bundled_icon = client.get("/branding/builtin/favicon")
                self.assertEqual(default_icon.content, bundled_icon.content)
                self.assertEqual(default_icon.headers["content-type"], bundled_icon.headers["content-type"])
                if branding.BUILTIN_FAVICON_PATH.is_file():
                    self.assertTrue(default_icon.content.startswith(branding.PNG_SIGNATURE))
                    self.assertEqual(default_icon.headers["content-type"], "image/png")
                else:
                    self.assertEqual(default_icon.content, bundled.content)
                    self.assertEqual(default_icon.headers["content-type"], "image/svg+xml")
                self.assertEqual(client.get("/branding/logo.png", headers={"If-None-Match": bundled.headers["etag"]}).status_code, 304)
                self.assertEqual(client.get("/branding/favicon", headers={"If-None-Match": default_icon.headers["etag"]}).status_code, 304)
                logo, ico = valid_png(), valid_ico()
                self.update(logo_data_url=data_url(logo), favicon_data_url=data_url(ico, "image/x-icon"))
                custom_logo = client.get("/branding/logo.png")
                custom_icon = client.get("/branding/favicon.ico")
                self.assertEqual(custom_logo.content, logo)
                self.assertEqual(custom_logo.headers["content-type"], "image/png")
                self.assertEqual(custom_icon.content, ico)
                self.assertEqual(custom_icon.headers["content-type"], "image/x-icon")
                self.assertIn("no-cache", custom_icon.headers["cache-control"])
                self.assertEqual(client.get("/branding/favicon", headers={"If-None-Match": custom_icon.headers["etag"]}).status_code, 304)
                self.assertEqual(client.get("/branding/builtin/logo.png").content, bundled.content)
                self.assertEqual(client.get("/branding/builtin/favicon").content, bundled_icon.content)
                self.update(reset_logo=True, reset_favicon=True)
                self.assertEqual(client.get("/branding/logo.png").content, bundled.content)
                self.assertEqual(client.get("/branding/favicon").content, bundled_icon.content)
                self.assertEqual(client.get("/api/admin/branding").status_code, 403)
                self.assertEqual(client.get("/branding/../../etc/passwd").status_code, 404)
        finally:
            # App startup disables the legacy bridge; do not leak that global
            # mutation into independent signature API tests in this process.
            main.attribute_provider = previous_attribute_provider
            if previous is None:
                main.app.dependency_overrides.pop(get_db, None)
            else:
                main.app.dependency_overrides[get_db] = previous

    def test_missing_bundled_assets_return_404_not_an_internal_error(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "absent.png"
            with (patch.object(main, "BUILTIN_LOGO_PATH", missing),
                  patch.object(main, "BUILTIN_FAVICON_PATH", missing),
                  patch.object(branding, "BUILTIN_LOGO_PATH", missing),
                  patch.object(branding, "BUILTIN_FAVICON_PATH", missing)):
                self.assertFalse(branding_context(self.db)["has_logo"])
                self.assertFalse(branding_context(self.db)["has_favicon"])
                with self.assertRaises(HTTPException) as logo_error:
                    main.branding_logo(self.db)
                self.assertEqual(logo_error.exception.status_code, 404)
                with self.assertRaises(HTTPException) as dark_error:
                    main.branding_logo_dark(self.db)
                self.assertEqual(dark_error.exception.status_code, 404)
                with self.assertRaises(HTTPException) as icon_error:
                    main.branding_favicon(self.db)
                self.assertEqual(icon_error.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
