"""Purpose-scoped provider slugs and OIDC redirect URIs (Issue #136)."""
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "signature-test.example.org,app.example.org")
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
if "LOCAL_ADMIN_PASSWORD_HASH" not in os.environ:
    from auth_config import hash_local_admin_password
    os.environ["LOCAL_ADMIN_PASSWORD_HASH"] = hash_local_admin_password("correct horse battery staple")

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

import admin_import
import main
from admin_export import build_admin_export
from core import provider_slugs
from database import Base
from identity.registry import IdentityProviderRegistry
from models import (
    DomainDB, IdentityProviderDB, OIDCGroupRoleMappingDB, SystemSetupDB,
)
from signature_storage import SignatureFileStore

ROOT = Path(__file__).resolve().parents[1]
ENGINE_URL = "https://sign.example.org:8443/api/v1/engine/signatures/"
OIDC = {"OIDC_DISCOVERY_URL": "https://idp.example.org/.well-known/openid-configuration",
        "OIDC_CLIENT_ID": "client", "OIDC_CLIENT_SECRET": "synthetic-secret"}
LDAP = {"LDAP_URL": "ldaps://dc.example.org", "LDAP_BASE_DN": "dc=example,dc=org"}
AUTHENTIK = {"AUTHENTIK_URL": "https://auth.example.org", "AUTHENTIK_API_TOKEN": "synthetic-token"}


class ProviderTestCase(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", poolclass=StaticPool,
                                    connect_args={"check_same_thread": False})
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine, expire_on_commit=False)()
        # Resolve platform symlinks: the registry rejects linked path components.
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.registry = IdentityProviderRegistry(Path(self.tmp.name) / ".idp")
        self.registry_patch = patch.object(main, "identity_provider_registry", self.registry)
        self.registry_patch.start()
        self.admin = SimpleNamespace(
            session={"user": {"email": "admin@example.org", "groups": ["signature-admins"],
                              "auth_source": "local"}},
            headers={}, url=SimpleNamespace(path="/api/admin/identity-providers"), method="POST")

    def tearDown(self):
        self.registry_patch.stop()
        self.db.close()
        self.engine.dispose()
        self.tmp.cleanup()

    def payload(self, slug, kind, section, settings, name=None):
        return main.IdentityProviderCreateRequest(
            id=slug, display_name=name or f"{slug} {section}", provider_type=kind,
            settings=settings, configuration_section=section)

    def create(self, slug, kind="oidc", section="web", settings=None):
        if settings is None:
            settings = {**OIDC, "OIDC_REDIRECT_URI": f"https://sign.example.org/auth/{slug}"}
        return main.create_identity_provider(
            self.payload(slug, kind, section, settings), self.admin, self.db)

    def assert_conflict(self, call):
        with self.assertRaises(HTTPException) as error:
            call()
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(error.exception.headers["X-OSW-Error-Code"], "OSW-IDP-013")


class PurposeScopedSlugTests(ProviderTestCase):
    def test_same_slug_is_allowed_across_purposes_in_either_order(self):
        for slug, order in (("one", ("provisioning", "web")), ("two", ("web", "provisioning"))):
            with self.subTest(order=order):
                ids = {}
                for section in order:
                    ids[section] = (self.create(slug) if section == "web" else
                                    self.create(slug, "authentik", section, AUTHENTIK))["id"]
                self.assertNotEqual(ids["web"], ids["provisioning"])
                self.assertEqual(ids[order[0]], slug, "The first provider keeps id == slug")
                self.assertEqual(provider_slugs.web_provider(self.db, slug).id, ids["web"])
                self.assertEqual(self.registry.get_config(ids["web"])["IDP_TYPE"], "oidc")
                self.assertEqual(self.registry.get_config(ids["provisioning"])["IDP_TYPE"], "authentik")

    def test_duplicates_within_each_purpose_are_rejected_without_side_effects(self):
        self.create("web")
        self.create("dir", "ldap", "provisioning", LDAP)
        before = self.registry.list_configs()
        self.assert_conflict(lambda: self.create("web"))
        self.assert_conflict(lambda: self.create("web", "ldap", "web", LDAP))
        self.assert_conflict(lambda: self.create("dir", "authentik", "provisioning", AUTHENTIK))
        self.assertEqual(self.registry.list_configs(), before)
        self.assertEqual(self.db.query(IdentityProviderDB).count(), 2)

    def test_database_rejects_duplicates_that_bypass_the_api(self):
        for key in ("web_slug", "provisioning_slug"):
            self.db.add_all([
                IdentityProviderDB(id=f"{key}-{n}".replace("_", "-"), display_name="X",
                                   provider_type="ldap", is_enabled=True, **{key: "same"})
                for n in range(2)])
            with self.subTest(key=key), self.assertRaises(IntegrityError):
                self.db.flush()
            self.db.rollback()

    def test_concurrent_duplicate_does_not_touch_the_winning_configuration(self):
        self.create("race")
        with patch.object(provider_slugs, "claim"):  # Both requests passed the pre-check.
            self.assert_conflict(lambda: self.create("race"))
        self.assertEqual(self.registry.get_config("race")["OIDC_CLIENT_ID"], "client")

    def test_rejected_settings_leave_no_record_or_directory(self):
        with self.assertRaises(HTTPException) as error:
            self.create("bad", settings={**OIDC, "OIDC_REDIRECT_URI": "http://sign.example.org/auth/bad"})
        self.assertEqual(error.exception.status_code, 422)
        self.assertEqual(self.db.query(IdentityProviderDB).count(), 0)
        self.assertEqual(self.registry.list_configs(), [])

    def test_unused_migrated_claim_is_released_but_a_used_one_is_not(self):
        # As written by migration 0035: an API-only Authentik claims both purposes.
        for slug in ("free", "used"):
            self.registry.save(slug, slug, "authentik", AUTHENTIK)
            self.db.add(IdentityProviderDB(id=slug, display_name=slug,
                                           provider_type="authentik", is_enabled=True))
        self.db.flush()
        self.db.add(OIDCGroupRoleMappingDB(id="a" * 32, provider_id="used",
                                           group_value="Admins", role="administrator"))
        self.db.commit()
        self.assertNotEqual(self.create("free")["id"], "free")
        self.assertEqual(self.db.get(IdentityProviderDB, "free").provisioning_slug, "free")
        self.assert_conflict(lambda: self.create("used"))
        self.assert_conflict(lambda: self.create("free", "ldap", "provisioning", LDAP))

    def released_authentik(self):
        """An OIDC-only Authentik whose unused provisioning claim went to an LDAP provider."""
        settings = {**OIDC, "OIDC_REDIRECT_URI": "https://sign.example.org/auth/corp"}
        self.registry.save("corp", "corp", "authentik", settings)
        self.db.add(IdentityProviderDB(id="corp", display_name="corp",
                                       provider_type="authentik", is_enabled=True))
        self.db.commit()
        directory = self.create("corp", "ldap", "provisioning", LDAP)["id"]
        self.assertIsNone(self.db.get(IdentityProviderDB, "corp").provisioning_slug)
        return settings, directory

    def test_adding_an_api_token_requires_a_free_provisioning_slug(self):
        settings, directory = self.released_authentik()
        update = lambda: main.update_identity_provider(
            "corp", self.payload("corp", "authentik", "provisioning", {**settings, **AUTHENTIK}),
            self.admin, self.db)
        self.assert_conflict(update)
        self.assertFalse(self.registry.get_config("corp").get("AUTHENTIK_API_TOKEN"))
        main.delete_identity_provider(directory, self.admin, self.db)
        update()
        self.assertEqual(self.db.get(IdentityProviderDB, "corp").provisioning_slug, "corp")
        self.assertEqual(provider_slugs.purposes_for("authentik", "web", AUTHENTIK),
                         ("web", "provisioning"))

    def test_using_a_provider_for_another_purpose_requires_its_slug(self):
        _, directory = self.released_authentik()
        self.db.add(DomainDB(id=1, domain_name="example.org"))
        self.db.commit()
        group = main.IdPProvisioningGroupInput(provider_id="corp", group_value="Mail")
        mapping = main.OIDCGroupRoleMappingInput(
            provider_id=directory, group_value="Admins", role="administrator")
        blocked = {
            "profile": lambda: main.assign_domain_identity_provider(
                1, {"identity_provider_id": "corp"}, self.admin, self.db),
            "login": lambda: main.assign_domain_authentication_provider(
                1, {"authentication_provider_id": directory}, self.admin, self.db),
            "edit": lambda: main.update_domain(
                1, main.DomainUpdate(is_active=True, allow_overrides=False, inject_on_replies=True,
                                     trim_whitespace=True, strip_device_signatures=True,
                                     identity_provider_id="corp"), self.admin, self.db),
            "create": lambda: main.create_domain(
                main.DomainCreate(domain_name="example.net", authentication_provider_id=directory),
                self.admin, self.db),
            "group": lambda: main.create_idp_provisioning_group(group, self.admin, self.db),
            "mapping": lambda: main.create_oidc_role_mapping(mapping, self.admin, self.db),
        }
        for name, call in blocked.items():
            with self.subTest(name=name):
                self.assert_conflict(call)
        self.assertIsNone(self.db.get(DomainDB, 1).identity_provider_id)
        # The purposes both providers own stay assignable.
        main.assign_domain_identity_provider(1, {"identity_provider_id": directory}, self.admin, self.db)
        main.assign_domain_authentication_provider(
            1, {"authentication_provider_id": "corp"}, self.admin, self.db)

    def test_using_a_free_slug_for_another_purpose_claims_it(self):
        self.create("dir", "ldap", "web", LDAP)
        self.db.add(DomainDB(id=1, domain_name="example.org"))
        self.db.commit()
        main.assign_domain_identity_provider(1, {"identity_provider_id": "dir"}, self.admin, self.db)
        self.assertEqual(self.db.get(IdentityProviderDB, "dir").provisioning_slug, "dir")
        self.assert_conflict(lambda: self.create("dir", "authentik", "provisioning", AUTHENTIK))

    def test_claim_check_ignores_a_stale_worker_cache(self):
        self.registry.save("corp", "corp", "authentik", AUTHENTIK)
        self.db.add(IdentityProviderDB(id="corp", display_name="corp",
                                       provider_type="authentik", is_enabled=True))
        self.db.commit()
        self.registry.get_config("corp")
        IdentityProviderRegistry(self.registry.root).save("corp", "corp", "authentik", {
            **AUTHENTIK, **OIDC, "OIDC_REDIRECT_URI": "https://sign.example.org/auth/corp"})
        self.assert_conflict(lambda: self.create("corp"))
        self.assertEqual(provider_slugs.web_provider(self.db, "corp").id, "corp")

    def test_failed_creation_removes_files_before_releasing_the_slug(self):
        order = []
        delete, rollback = self.registry.delete, self.db.rollback
        with patch.object(main, "_write_provider_browser_policy",
                          side_effect=HTTPException(status_code=422)), \
             patch.object(self.registry, "delete",
                          side_effect=lambda key: (order.append("delete"), delete(key))), \
             patch.object(self.db, "rollback",
                          side_effect=lambda: (order.append("rollback"), rollback())), \
             self.assertRaises(HTTPException):
            self.create("race")
        self.assertEqual(order[:2], ["delete", "rollback"])
        self.assertEqual(self.registry.list_configs(), [])

    def test_concurrent_creation_for_the_other_purpose_is_retried(self):
        self.create("corp")
        allocate = provider_slugs.allocate_id
        with patch.object(provider_slugs, "allocate_id", side_effect=["corp", allocate(self.db, "corp")]):
            created = self.create("corp", "ldap", "provisioning", LDAP)
        self.assertNotEqual(created["id"], "corp")
        self.assertEqual(created["slug"], "corp")

    def test_older_api_clients_without_section_keep_shared_providers(self):
        self.create("shared", "ldap", None, LDAP)
        row = self.db.get(IdentityProviderDB, "shared")
        self.assertEqual((row.web_slug, row.provisioning_slug), ("shared", "shared"))

    def test_adding_oidc_to_a_provisioning_provider_requires_a_free_web_slug(self):
        self.create("corp", "authentik", "provisioning", AUTHENTIK)
        web = self.create("corp")
        settings = {**AUTHENTIK, **OIDC, "OIDC_REDIRECT_URI": "https://sign.example.org/auth/corp"}
        update = lambda: main.update_identity_provider(
            "corp", self.payload("corp", "authentik", "web", settings), self.admin, self.db)
        self.assert_conflict(update)
        self.assertNotIn("OIDC_CLIENT_ID", self.registry.get_config("corp"))
        main.delete_identity_provider(web["id"], self.admin, self.db)
        self.assertEqual(update()["slug"], "corp")
        self.assertEqual(provider_slugs.web_provider(self.db, "corp").id, "corp")

    def test_shared_slug_update_uses_internal_id_and_public_callback(self):
        self.create("corp", "authentik", "provisioning", AUTHENTIK)
        web = self.create("corp")
        settings = {**OIDC, "OIDC_CLIENT_SECRET": "",
                    "OIDC_REDIRECT_URI": "https://proxy.example.org/auth/corp"}
        main.update_identity_provider(web["id"], self.payload("corp", "oidc", "web", settings),
                                      self.admin, self.db)
        config = self.registry.get_config(web["id"])
        self.assertEqual(config["OIDC_REDIRECT_URI"], "https://proxy.example.org/auth/corp")
        self.assertEqual(config["OIDC_CLIENT_SECRET"], "synthetic-secret")
        listed = {item["id"]: item["slug"] for item in main.list_identity_providers(self.admin, self.db)}
        self.assertEqual(listed, {"corp": "corp", web["id"]: "corp"})


class RedirectUriTests(ProviderTestCase):
    def setUp(self):
        super().setUp()
        self.db.add(SystemSetupDB(id=1, engine_url=ENGINE_URL))
        self.db.commit()

    def test_default_uses_public_engine_origin_and_actual_route(self):
        self.assertEqual(main.oidc_redirect_default(self.admin, self.db),
                         {"redirect_uri_template": "https://sign.example.org:8443/auth/{slug}"})
        created = self.create("corp", settings=OIDC)
        self.assertEqual(self.registry.get_config(created["id"])["OIDC_REDIRECT_URI"],
                         "https://sign.example.org:8443/auth/corp")

    def test_stored_uri_survives_engine_url_changes(self):
        created = self.create("corp", settings=OIDC)
        self.db.get(SystemSetupDB, 1).engine_url = "https://new.example.org/api/v1/engine/signatures/"
        self.db.commit()
        safe = self.registry.describe(created["id"])["settings"]
        main.update_identity_provider(created["id"], self.payload("corp", "oidc", "web", safe),
                                      self.admin, self.db)
        self.assertEqual(self.registry.get_config("corp")["OIDC_REDIRECT_URI"],
                         "https://sign.example.org:8443/auth/corp")

    def test_missing_or_invalid_engine_url_never_generates_a_uri(self):
        for value in ("", "http://sign.example.org", "https://user:pw@sign.example.org"):
            self.db.get(SystemSetupDB, 1).engine_url = value
            self.db.commit()
            with self.subTest(value=value):
                self.assertEqual(main.oidc_redirect_default(self.admin, self.db),
                                 {"redirect_uri_template": ""})
                with self.assertRaises(HTTPException) as error:
                    self.create("corp", settings=OIDC)
                self.assertEqual(error.exception.status_code, 422)

    def test_override_keeps_redirect_security(self):
        for uri in ("http://sign.example.org/auth/corp", "https://sign.example.org/auth/other",
                    "https://sign.example.org/auth/corp?next=x", "https://a:b@sign.example.org/auth/corp",
                    "https://sign.example.org/auth/corp#x", "https://sign.example.org/elsewhere"):
            with self.subTest(uri=uri), self.assertRaises(HTTPException) as error:
                self.create("corp", settings={**OIDC, "OIDC_REDIRECT_URI": uri})
            self.assertEqual(error.exception.status_code, 422)

    def test_default_requires_provider_administration(self):
        user = SimpleNamespace(session={"user": {"email": "u@example.org", "groups": ["signature-users"]}},
                               headers={}, method="GET",
                               url=SimpleNamespace(path="/api/admin/oidc-redirect-default"))
        with self.assertRaises(HTTPException) as error:
            main.oidc_redirect_default(user, self.db)
        self.assertEqual(error.exception.status_code, 403)


class SharedSlugLoginTests(ProviderTestCase, unittest.IsolatedAsyncioTestCase):
    async def test_authorization_and_token_exchange_use_one_redirect_uri(self):
        """Real Authlib client; only IdP metadata and token response are synthetic."""
        self.create("corp", "authentik", "provisioning", AUTHENTIK)
        override = "https://proxy.example.org/auth/corp"
        web_id = self.create("corp", settings={**OIDC, "OIDC_REDIRECT_URI": override})["id"]
        self.db.add(DomainDB(domain_name="example.org", is_active=True,
                             identity_provider_id="corp", authentication_provider_id=web_id))
        self.db.add(OIDCGroupRoleMappingDB(id="b" * 32, provider_id=web_id,
                                           group_value="Staff", role="signature_user"))
        self.db.commit()

        client, config = main.managed_oidc_client(web_id)
        client.load_server_metadata = AsyncMock(return_value={
            "issuer": "https://idp.example.org",
            "authorization_endpoint": "https://idp.example.org/authorize",
            "token_endpoint": "https://idp.example.org/token"})
        client.fetch_access_token = AsyncMock(return_value={"userinfo": {
            "sub": "alice", "email": "alice@example.org", "email_verified": True, "groups": ["Staff"]}})
        session = {}
        finish = lambda request, db: main.RedirectResponse("/", status_code=303)
        with patch.object(main, "managed_oidc_client", return_value=(client, config)) as managed, \
                patch.object(main, "_finish_authenticated_signin", side_effect=finish):
            def request(path, query=""):
                return Request({"type": "http", "method": "GET", "path": path, "headers": [],
                                "query_string": query.encode(), "session": session})

            start = await main.managed_oidc_login("corp", request("/login/oidc/corp"), self.db)
            query = parse_qs(urlsplit(start.headers["location"]).query)
            self.assertEqual(query["redirect_uri"], [override])
            self.assertEqual(session["pending_managed_login"], {"provider_id": web_id})
            callback = request("/auth/corp", urlencode(
                {"code": "synthetic-code", "state": query["state"][0]}))
            response = await main.managed_oidc_callback("corp", callback, db=self.db)
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(client.fetch_access_token.await_args.kwargs["redirect_uri"], override)
        self.assertEqual(session["user"]["auth_provider_id"], web_id)
        managed.assert_called_with(web_id)

    async def test_provisioning_slug_and_internal_id_are_not_login_routes(self):
        self.create("corp", "authentik", "provisioning", AUTHENTIK)
        web_id = self.create("corp")["id"]
        self.create("dir", "authentik", "provisioning", AUTHENTIK)
        for path in ("dir", web_id, "unknown"):
            with self.subTest(path=path):
                request = SimpleNamespace(session={"pending_managed_login": {"provider_id": path}})
                response = await main.managed_oidc_callback(path, request, db=self.db)
                self.assertEqual(response.headers["location"], "/login?error=authentication_failed")
                response = await main.managed_oidc_login(path, SimpleNamespace(session={}), self.db)
                self.assertEqual(response.headers["location"], "/login?error=authentication_failed")


class ImportedSlugTests(unittest.TestCase):
    def test_slug_metadata_is_validated(self):
        self.assertEqual(admin_import._provider_slugs({"id": "old"}), {})
        valid = {"web_slug": "corp", "provisioning_slug": None}
        self.assertEqual(admin_import._provider_slugs({**valid, "provider_type": "oidc"}), valid)
        for row in ({"web_slug": None, "provisioning_slug": None},
                    {"web_slug": "a", "provisioning_slug": "b"},
                    {"web_slug": "../x", "provisioning_slug": None},
                    {"web_slug": 7, "provisioning_slug": None},
                    {"web_slug": [], "provisioning_slug": None},
                    {"web_slug": None, "provisioning_slug": "corp", "provider_type": "oidc"}):
            with self.subTest(row=row), self.assertRaises(admin_import.AdminImportError):
                admin_import._provider_slugs(row)


class SharedSlugTransferTests(ProviderTestCase):
    def test_imported_references_never_take_a_slug_from_another_provider(self):
        self.create("corp", "ldap", None, LDAP)
        self.db.add(DomainDB(domain_name="example.org", authentication_provider_id="corp"))
        self.db.commit()
        store = SignatureFileStore(Path(self.tmp.name) / "signatures")
        archive, _ = build_admin_export(self.db, store, ["domains"])
        self.db.query(DomainDB).delete()
        self.db.commit()
        self.create("corp")  # Releases the unused web claim of the LDAP provider.
        with self.assertRaisesRegex(admin_import.AdminImportError, "already in use for this purpose"):
            admin_import.apply_admin_import(self.db, store, archive)
        self.assertEqual(self.db.query(DomainDB).count(), 0)

    def test_export_and_import_preserve_shared_slugs_and_report_conflicts(self):
        self.create("corp", "authentik", "provisioning", AUTHENTIK)
        web_id = self.create("corp")["id"]
        store = SignatureFileStore(Path(self.tmp.name) / "signatures")
        archive, _ = build_admin_export(self.db, store, ["identity_providers"])

        self.db.query(IdentityProviderDB).delete()
        self.db.commit()
        admin_import.apply_admin_import(self.db, store, archive)
        self.assertEqual(provider_slugs.web_provider(self.db, "corp").id, web_id)
        self.assertEqual(self.db.get(IdentityProviderDB, "corp").provisioning_slug, "corp")
        self.assertIsNone(self.db.get(IdentityProviderDB, "corp").web_slug)
        self.assertTrue(admin_import.inspect_admin_import(self.db, store, archive)["can_apply"],
                        "Re-importing identical metadata reuses both providers")

        self.db.delete(self.db.get(IdentityProviderDB, web_id))
        self.db.flush()
        self.db.add(IdentityProviderDB(id="local", display_name="Local", provider_type="oidc",
                                       is_enabled=True, web_slug="corp"))
        self.db.commit()
        plan = admin_import.inspect_admin_import(self.db, store, archive)
        self.assertFalse(plan["can_apply"])
        self.assertIn("Identity provider slug is already in use for this purpose: corp", plan["conflicts"])


class PurposeSlugMigrationTests(unittest.TestCase):
    def alembic(self, database, *args):
        return subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ROOT / "deploy/alembic.ini"), *args],
            cwd=ROOT, env={**os.environ, "DATABASE_URL": f"sqlite:///{database}"},
            capture_output=True, text=True, check=False)

    def test_existing_providers_and_references_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "osw.db"
            result = self.alembic(database, "upgrade", "0034_adapter_registration")
            self.assertEqual(result.returncode, 0, result.stderr)
            connection = sqlite3.connect(database)
            connection.executemany(
                "INSERT INTO identity_providers (id, display_name, provider_type, is_enabled) VALUES (?,?,?,1)",
                [("login", "Login", "oidc"), ("dir", "Directory", "ldap"), ("auth", "Auth", "authentik")])
            connection.execute("INSERT INTO domains (id, domain_name, identity_provider_id, "
                               "authentication_provider_id) VALUES (1, 'example.org', 'dir', 'login')")
            connection.execute("INSERT INTO oidc_group_role_mappings (id, provider_id, group_value, role, "
                               "is_enabled) VALUES ('m', 'login', 'Admins', 'administrator', 1)")
            connection.commit()
            result = self.alembic(database, "upgrade", "head")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(connection.execute(
                "SELECT id, web_slug, provisioning_slug FROM identity_providers ORDER BY id").fetchall(),
                [("auth", "auth", "auth"), ("dir", "dir", "dir"), ("login", "login", None)])
            self.assertEqual(connection.execute(
                "SELECT identity_provider_id, authentication_provider_id FROM domains").fetchall(),
                [("dir", "login")])
            self.assertEqual(connection.execute(
                "SELECT provider_id FROM oidc_group_role_mappings").fetchall(), [("login",)])

            shared = ("INSERT INTO identity_providers (id, display_name, provider_type, is_enabled, "
                      "provisioning_slug) VALUES ('login-1', 'P', 'ldap', 1, 'login')")
            connection.execute(shared)
            connection.commit()
            refused = self.alembic(database, "downgrade", "0034_adapter_registration")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("share a slug", refused.stderr)
            connection.execute("DELETE FROM identity_providers WHERE id = 'login-1'")
            connection.commit()
            result = self.alembic(database, "downgrade", "0034_adapter_registration")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(connection.execute("SELECT count(*) FROM identity_providers").fetchone(), (3,))
            connection.close()


if __name__ == "__main__":
    unittest.main()
