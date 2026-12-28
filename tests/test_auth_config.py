"""Optional OIDC and standalone local administrator authentication tests."""
import asyncio
import os
import subprocess
import sys
import unittest
from types import SimpleNamespace

from identity.attributes import IdentityAttributes
from urllib.parse import urlencode
from unittest.mock import AsyncMock, Mock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")

from auth_config import (
    hash_local_admin_password,
    is_valid_email,
    is_valid_password_hash,
    verify_local_admin_password,
)
os.environ["APP_ALLOWED_HOSTS"] = "signature-test.example.org,app.example.org"
os.environ["LOCAL_ADMIN_EMAIL"] = "admin@example.org"
os.environ["LOCAL_ADMIN_PASSWORD_HASH"] = hash_local_admin_password("correct horse battery staple")

import main
from database import Base
from models import IdentityCacheDB, IdentityProviderDB, OIDCGroupRoleMappingDB, IdPBrowserSessionPolicyDB


class AuthenticationConfigurationTests(unittest.TestCase):
    def test_local_admin_password_uses_scrypt_hash(self):
        encoded = hash_local_admin_password("correct horse battery staple")
        self.assertTrue(is_valid_password_hash(encoded))
        self.assertTrue(verify_local_admin_password("correct horse battery staple", encoded))
        self.assertFalse(verify_local_admin_password("incorrect password", encoded))
        self.assertFalse(verify_local_admin_password("correct horse battery staple", "not-a-hash"))
        with self.assertRaises(ValueError):
            hash_local_admin_password("short")

    def test_local_admin_email_validation(self):
        self.assertTrue(is_valid_email("admin@example.org"))
        self.assertFalse(is_valid_email("not-an-email"))
        self.assertFalse(is_valid_email("admin@localhost"))

    def test_local_login_establishes_admin_session(self):
        password_hash = hash_local_admin_password("correct horse battery staple")
        request = SimpleNamespace(
            session={"login_csrf": "one-time-token"},
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=AsyncMock(return_value=urlencode({
                "csrf_token": "one-time-token",
                "email": "ADMIN@example.org",
                "password": "correct horse battery staple",
            }).encode("utf-8")),
        )
        with (
            patch.object(main, "LOCAL_ADMIN_EMAIL", "admin@example.org"),
            patch.object(main, "LOCAL_ADMIN_PASSWORD_HASH", password_hash),
            patch.object(main, "LOCAL_ADMIN_CONFIGURED", True),
        ):
            response = asyncio.run(main.login_submit(request))
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(request.session["user"]["email"], "admin@example.org")
        self.assertIn("signature-admins", request.session["user"]["groups"])
        self.assertTrue(request.session.get("csrf_token"))

    def test_local_login_rejects_bad_password_and_rotates_csrf(self):
        password_hash = hash_local_admin_password("correct horse battery staple")
        request = SimpleNamespace(
            session={"login_csrf": "one-time-token"},
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=AsyncMock(return_value=urlencode({
                "csrf_token": "one-time-token",
                "email": "admin@example.org",
                "password": "wrong password",
            }).encode("utf-8")),
        )
        with (
            patch.object(main, "LOCAL_ADMIN_EMAIL", "admin@example.org"),
            patch.object(main, "LOCAL_ADMIN_PASSWORD_HASH", password_hash),
            patch.object(main, "LOCAL_ADMIN_CONFIGURED", True),
        ):
            response = asyncio.run(main.login_submit(request))
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("user", request.session)
        self.assertTrue(request.session.get("login_csrf"))

    def test_local_login_rejects_invalid_csrf(self):
        request = SimpleNamespace(
            session={"login_csrf": "expected"},
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=AsyncMock(return_value=urlencode({
                "csrf_token": "attacker-controlled",
                "email": "admin@example.org",
                "password": "irrelevant",
            }).encode("utf-8")),
        )
        with self.assertRaises(main.HTTPException) as raised:
            asyncio.run(main.login_submit(request))
        self.assertEqual(raised.exception.status_code, 403)

    def test_import_has_no_global_oidc_compatibility_callback(self):
        password_hash = hash_local_admin_password("correct horse battery staple")
        env = os.environ.copy()
        for name in (
            "OIDC_ENABLED", "OIDC_DISCOVERY_URL", "OIDC_REDIRECT_URI",
            "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "CLIENT_ID", "CLIENT_SECRET",
            "AUTHENTIK_SLUG",
        ):
            env.pop(name, None)
        env.update({
            "LOCAL_ADMIN_EMAIL": "admin@example.org",
            "LOCAL_ADMIN_PASSWORD_HASH": password_hash,
            "APP_ALLOWED_HOSTS": "signature-test.example.org",
            "SECRET_KEY": "test-secret-key-with-more-than-thirty-two-characters",
            "ENGINE_API_KEY": "test-engine-api-key-with-more-than-thirty-two-characters",
            "DATABASE_URL": "sqlite:///:memory:",
        })
        code = (
            "import main; "
            "assert not hasattr(main, 'OIDC_ENABLED'); "
            "assert not hasattr(main, 'oauth'); "
            "assert not any(getattr(route, 'path', None) == '/auth' for route in main.app.routes); "
            "assert any(getattr(route, 'path', None) == '/auth/{provider_id}' for route in main.app.routes)"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()


class ManagedLoginRoutingTests(unittest.IsolatedAsyncioTestCase):
    class FakeQuery:
        def __init__(self, result):
            self.result = result

        def filter(self, *args):
            return self

        def first(self):
            return self.result

        def all(self):
            return self.result if isinstance(self.result, list) else [self.result]

    class FakeDatabase:
        def __init__(self, domain, provider):
            self.domain = domain
            self.provider = provider

        def query(self, model):
            if model is OIDCGroupRoleMappingDB:
                # The actual service now requires an explicit provider-scoped
                # grant instead of trusting an LDAP/browser group name.
                return ManagedLoginRoutingTests.FakeQuery([
                    SimpleNamespace(provider_id=self.domain.authentication_provider_id,
                                    group_value="signature-users", role="signature_user",
                                    is_enabled=True)
                ])
            return ManagedLoginRoutingTests.FakeQuery(self.domain)

        def get(self, model, provider_id):
            # Only identity-provider lookup returns the configured test
            # provider. A fresh deployment has no browser-created admin.
            if model is main.LocalAdminDB:
                return None
            if model is IdPBrowserSessionPolicyDB:
                return SimpleNamespace(duration_seconds=3600, offer_remember_me=False,
                                       remember_duration_seconds=28800)
            return self.provider

    def _request(self, email, password=""):
        return SimpleNamespace(
            session={"login_csrf": "one-time-token"},
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=AsyncMock(return_value=urlencode({
                "csrf_token": "one-time-token",
                "email": email,
                "password": password,
            }).encode("utf-8")),
        )

    async def test_login_routes_to_ldap_and_builds_user_session(self):
        domain = SimpleNamespace(authentication_provider_id="ad-main", is_active=True)
        provider = SimpleNamespace(is_enabled=True, provider_type="ldap")
        db = self.FakeDatabase(domain, provider)
        request = self._request("alice@example.org", "directory-password")
        identity = IdentityAttributes(
            first_name="Alice",
            last_name="Example",
            title="Systems Engineer",
            phone="+49 123",
            groups=frozenset({"signature-users"}),
            claims={"distinguishedname": "CN=Alice,OU=Users,DC=example,DC=org"},
        )
        with (
            patch.object(main, "LOCAL_ADMIN_CONFIGURED", False),
            patch.object(main.identity_provider_registry, "authenticate", new=AsyncMock(return_value=identity)) as authenticate,
        ):
            response = await main.login_submit(request, db=db)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/")
        authenticate.assert_awaited_once_with("ad-main", "alice@example.org", "directory-password")
        self.assertEqual(request.session["user"]["auth_source"], "ldap")
        self.assertEqual(request.session["user"]["auth_provider_id"], "ad-main")
        self.assertIn("signature-users", request.session["user"]["groups"])

    async def test_login_starts_domain_assigned_oidc_provider(self):
        domain = SimpleNamespace(authentication_provider_id="auth-main", is_active=True)
        provider = SimpleNamespace(is_enabled=True, provider_type="authentik")
        db = self.FakeDatabase(domain, provider)
        request = self._request("alice@example.org")
        client = SimpleNamespace(authorize_redirect=AsyncMock(return_value=main.RedirectResponse("/provider", status_code=302)))
        config = {"OIDC_REDIRECT_URI": "https://signatures.example.org/auth/auth-main"}
        with (
            patch.object(main, "LOCAL_ADMIN_CONFIGURED", False),
            patch.object(main, "managed_oidc_client", return_value=(client, config)),
        ):
            response = await main.login_submit(request, db=db)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            request.session["pending_managed_login"],
            {"email": "alice@example.org", "provider_id": "auth-main"},
        )
        client.authorize_redirect.assert_awaited_once()

    async def test_login_starts_generic_oidc_provider(self):
        domain = SimpleNamespace(authentication_provider_id="oidc-main", is_active=True)
        provider = SimpleNamespace(is_enabled=True, provider_type="oidc")
        db = self.FakeDatabase(domain, provider)
        request = self._request("alice@example.org")
        client = SimpleNamespace(authorize_redirect=AsyncMock(return_value=main.RedirectResponse("/provider", status_code=302)))
        config = {"OIDC_REDIRECT_URI": "https://signatures.example.org/auth/oidc-main"}
        with (
            patch.object(main, "LOCAL_ADMIN_CONFIGURED", False),
            patch.object(main, "managed_oidc_client", return_value=(client, config)),
        ):
            response = await main.login_submit(request, db=db)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            request.session["pending_managed_login"],
            {"email": "alice@example.org", "provider_id": "oidc-main"},
        )
        client.authorize_redirect.assert_awaited_once()

    async def test_managed_oidc_callback_rechecks_domain_assignment_and_email(self):
        domain = SimpleNamespace(authentication_provider_id="auth-main", is_active=True)
        provider = SimpleNamespace(id="auth-main", is_enabled=True, provider_type="authentik")
        db = self.FakeDatabase(domain, provider)
        request = SimpleNamespace(session={
            "pending_managed_login": {"email": "alice@example.org", "provider_id": "auth-main"}
        })
        token = {"userinfo": {
            "sub": "user-123",
            "email": "alice@example.org",
            "email_verified": True,
            "groups": ["signature-users"],
            "name": "Alice Example",
        }}
        client = SimpleNamespace(authorize_access_token=AsyncMock(return_value=token))
        with patch.object(main.provider_slugs, "web_provider", return_value=provider), \
             patch.object(main, "managed_oidc_client", return_value=(client, {})), \
             patch.object(main, "resolve_provider_roles", return_value=frozenset({main.AccessRole.SIGNATURE_USER})):
            response = await main.managed_oidc_callback("auth-main", request, db=db)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(request.session["user"]["email"], "alice@example.org")
        self.assertEqual(request.session["user"]["auth_provider_id"], "auth-main")



class OIDCCallbackDiagnosticsTests(unittest.TestCase):
    def test_reasons_are_actionable_but_never_contain_user_data(self):
        user = {"sub": "fixed-user-id", "email": "alice@example.org", "email_verified": False, "groups": ["signature-users"]}
        with self.assertRaisesRegex(ValueError, "not verified") as ctx:
            main._valid_oidc_identity(user)
        self.assertEqual(main._oidc_callback_failure_code(ctx.exception), "email_not_verified")
        user["email_verified"] = True
        with self.assertRaises(ValueError) as ctx:
            main._valid_oidc_identity(user, expected_email="different@example.org")
        self.assertEqual(main._oidc_callback_failure_code(ctx.exception), "submitted_email_mismatch")
        user["groups"] = "signature-users"
        with self.assertRaises(ValueError) as ctx:
            main._valid_oidc_identity(user)
        self.assertEqual(main._oidc_callback_failure_code(ctx.exception), "groups_claim_invalid")

    def test_unknown_exception_messages_are_never_logged(self):
        secret = "token-NEVER-LOG-THIS"
        self.assertEqual(main._oidc_callback_failure_code(ValueError(secret)), "oauth_or_token_validation_error")
        self.assertEqual(main._oidc_callback_failure_code(RuntimeError(secret)), "callback_exception")

    def test_specific_domain_and_session_diagnostics(self):
        self.assertEqual(
            main._oidc_callback_failure_code(ValueError("Email domain is no longer assigned to this OIDC provider")),
            "email_domain_not_assigned",
        )
        self.assertEqual(
            main._oidc_callback_failure_code(ValueError("OIDC login state does not match the selected provider")),
            "login_session_or_provider_mismatch",
        )


class ManagedLogoutTests(unittest.TestCase):
    def test_managed_oidc_logout_uses_discovered_end_session_endpoint(self):
        request = SimpleNamespace(session={
            "user": {"auth_source": "oidc", "auth_provider_id": "auth-main"}
        })
        client = SimpleNamespace(load_server_metadata=AsyncMock(return_value={
            "end_session_endpoint": "https://auth.example.org/application/o/app/end-session/"
        }))
        config = {
            "OIDC_REDIRECT_URI": "https://signatures.example.org/auth/auth-main",
            "OIDC_POST_LOGOUT_REDIRECT_URI": "https://signatures.example.org/login",
        }
        with patch.object(main, "managed_oidc_client", return_value=(client, config)):
            response = asyncio.run(main.logout(request))
        self.assertEqual(response["logout_url"].split("?", 1)[0], "https://auth.example.org/application/o/app/end-session/")
        self.assertIn("post_logout_redirect_uri=https%3A%2F%2Fsignatures.example.org%2Flogin", response["logout_url"])
        self.assertEqual(request.session, {})

    def test_local_administrator_logout_returns_to_login_without_provider_redirect(self):
        request = SimpleNamespace(session={
            "user": {"auth_source": "local", "email": "admin@example.org"}
        })
        response = asyncio.run(main.logout(request))
        self.assertEqual(response, {"logout_url": "/login"})
        self.assertEqual(request.session, {})


class ManagedOIDCLoginButtonTests(unittest.IsolatedAsyncioTestCase):
    class ProviderQuery:
        def __init__(self, providers):
            self.providers = providers

        def filter(self, *args):
            return self

        def all(self):
            return self.providers

    class ProviderDatabase:
        def __init__(self, providers, selected):
            self.providers = providers
            self.selected = selected

        def query(self, model):
            return ManagedOIDCLoginButtonTests.ProviderQuery(self.providers)

        def get(self, model, provider_id):
            return self.selected

    async def test_login_page_lists_only_enabled_and_fully_configured_oidc_providers(self):
        providers = [
            SimpleNamespace(id="auth-main", web_slug="auth-main", display_name="Authentik Main"),
            SimpleNamespace(id="auth-incomplete", web_slug="auth-incomplete", display_name="Incomplete Provider"),
        ]
        db = self.ProviderDatabase(providers, None)
        complete = {
            "OIDC_DISCOVERY_URL": "https://auth.example.org/.well-known/openid-configuration",
            "OIDC_CLIENT_ID": "client",
            "OIDC_CLIENT_SECRET": "secret",
            "OIDC_REDIRECT_URI": "https://signatures.example.org/auth/auth-main",
        }
        with patch.object(
            main.identity_provider_registry,
            "get_config",
            side_effect=[complete, {"OIDC_DISCOVERY_URL": "https://auth.example.org/.well-known/openid-configuration"}],
        ):
            result = main.configured_login_providers(db)
        self.assertEqual(result, [{"id": "auth-main", "display_name": "Authentik Main"}])

    def test_managed_oidc_client_accepts_generic_provider_configuration(self):
        config = {
            "IDP_TYPE": "oidc",
            "OIDC_DISCOVERY_URL": "https://idp.example.org/.well-known/openid-configuration",
            "OIDC_CLIENT_ID": "client",
            "OIDC_CLIENT_SECRET": "secret",
            "OIDC_REDIRECT_URI": "https://signatures.example.org/auth/oidc-main",
            "OIDC_SCOPES": "openid email profile groups",
        }
        oidc_client = object()
        oauth_client = SimpleNamespace(register=Mock(), oidc=oidc_client)
        with (
            patch.object(main.identity_provider_registry, "get_config", return_value=config),
            patch.object(main, "OAuth", return_value=oauth_client),
        ):
            result, returned_config = main.managed_oidc_client("oidc-main")
        self.assertIs(result, oidc_client)
        self.assertEqual(returned_config, config)
        oauth_client.register.assert_called_once()

    async def test_login_page_lists_generic_oidc_providers(self):
        providers = [SimpleNamespace(id="oidc-main", web_slug="oidc-main", display_name="Company OIDC")]
        db = self.ProviderDatabase(providers, None)
        config = {
            "OIDC_DISCOVERY_URL": "https://idp.example.org/.well-known/openid-configuration",
            "OIDC_CLIENT_ID": "client",
            "OIDC_CLIENT_SECRET": "secret",
            "OIDC_REDIRECT_URI": "https://signatures.example.org/auth/oidc-main",
        }
        with patch.object(main.identity_provider_registry, "get_config", return_value=config):
            result = main.configured_login_providers(db)
        self.assertEqual(result, [{"id": "oidc-main", "display_name": "Company OIDC"}])

    async def test_generic_oidc_login_button_starts_provider_flow(self):
        provider = SimpleNamespace(id="oidc-main", is_enabled=True, provider_type="oidc")
        db = self.ProviderDatabase([], provider)
        request = SimpleNamespace(session={})
        client = SimpleNamespace(authorize_redirect=AsyncMock(return_value=main.RedirectResponse("/oidc", status_code=302)))
        config = {"OIDC_REDIRECT_URI": "https://signatures.example.org/auth/oidc-main"}
        with patch.object(main.provider_slugs, "web_provider", return_value=provider), \
             patch.object(main, "managed_oidc_client", return_value=(client, config)):
            response = await main.managed_oidc_login("oidc-main", request, db)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(request.session["pending_managed_login"], {"provider_id": "oidc-main"})
        client.authorize_redirect.assert_awaited_once()

    async def test_oidc_button_starts_provider_flow_without_email_preselection(self):
        provider = SimpleNamespace(id="auth-main", is_enabled=True, provider_type="authentik")
        db = self.ProviderDatabase([], provider)
        request = SimpleNamespace(session={})
        client = SimpleNamespace(authorize_redirect=AsyncMock(return_value=main.RedirectResponse("/auth", status_code=302)))
        config = {"OIDC_REDIRECT_URI": "https://signatures.example.org/auth/auth-main"}
        with patch.object(main.provider_slugs, "web_provider", return_value=provider), \
             patch.object(main, "managed_oidc_client", return_value=(client, config)):
            response = await main.managed_oidc_login("auth-main", request, db)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(request.session["pending_managed_login"], {"provider_id": "auth-main"})
        client.authorize_redirect.assert_awaited_once()

    async def test_oidc_button_callback_routes_by_verified_email_domain(self):
        domain = SimpleNamespace(authentication_provider_id="auth-main", is_active=True)
        provider = SimpleNamespace(id="auth-main", is_enabled=True, provider_type="authentik")
        db = ManagedLoginRoutingTests.FakeDatabase(domain, provider)
        request = SimpleNamespace(session={
            "pending_managed_login": {"provider_id": "auth-main"}
        })
        token = {"userinfo": {
            "sub": "user-456",
            "email": "alice@example.org",
            "email_verified": True,
            "groups": ["signature-users"],
            "name": "Alice Example",
        }}
        client = SimpleNamespace(authorize_access_token=AsyncMock(return_value=token))
        with patch.object(main.provider_slugs, "web_provider", return_value=provider), \
             patch.object(main, "managed_oidc_client", return_value=(client, {})), \
             patch.object(main, "resolve_provider_roles", return_value=frozenset({main.AccessRole.SIGNATURE_USER})):
            response = await main.managed_oidc_callback("auth-main", request, db=db)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(request.session["user"]["email"], "alice@example.org")


class GenericOIDCProfileCacheTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.db = self.Session()
        provider = IdentityProviderDB(
            id="oidc-main",
            display_name="Generic OIDC",
            provider_type="oidc",
            is_enabled=True,
        )
        domain = main.DomainDB(
            domain_name="example.org",
            is_active=True,
            identity_provider_id="oidc-main",
            authentication_provider_id="oidc-main",
        )
        self.db.add_all([provider, domain, OIDCGroupRoleMappingDB(
            id="a" * 32, provider_id="oidc-main", group_value="engineering",
            role="signature_user", is_enabled=True,
        ), IdPBrowserSessionPolicyDB(
            provider_id="oidc-main", duration_seconds=3600, offer_remember_me=False,
            remember_duration_seconds=28800,
        )])
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    async def test_verified_userinfo_is_cached_for_signature_profile_lookups(self):
        request = SimpleNamespace(session={
            "pending_managed_login": {
                "provider_id": "oidc-main",
                "email": "alice@example.org",
            }
        })
        token = {
            "access_token": "must-not-be-persisted",
            "userinfo": {
                "sub": "immutable-subject-123",
                "email": "alice@example.org",
                "email_verified": True,
                "name": "Alice Example",
                "given_name": "Alice",
                "family_name": "Example",
                "title": "Systems Engineer",
                "phone_number": "+49 123",
                "groups": ["signature-users", "engineering"],
                "department": "Infrastructure",
                "attributes": {"office": "Munich"},
            },
        }
        client = SimpleNamespace(authorize_access_token=AsyncMock(return_value=token))
        with patch.object(main, "managed_oidc_client", return_value=(client, {})):
            response = await main.managed_oidc_callback("oidc-main", request, db=self.db)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(request.session["user"]["auth_provider_id"], "oidc-main")
        cached = self.db.get(IdentityCacheDB, "oidc-main:alice@example.org")
        self.assertIsNotNone(cached)
        self.assertNotIn("must-not-be-persisted", str(cached.claims))
        profile = await main.get_identity_attributes(
            self.db, "alice@example.org", "oidc-main"
        )
        self.assertEqual(profile.first_name, "Alice")
        self.assertEqual(profile.last_name, "Example")
        self.assertEqual(profile.title, "Systems Engineer")
        self.assertEqual(profile.phone, "+49 123")
        self.assertEqual(profile.groups, frozenset({"signature-users", "engineering"}))
        self.assertEqual(profile.attributes, {"office": "Munich"})
        self.assertTrue(profile.principal_id.startswith("oidc-main:oidc:"))

    async def test_generic_oidc_profile_cache_expires_after_24_hours(self):
        from datetime import datetime, timedelta, timezone
        cached = IdentityCacheDB(
            email="oidc-main:alice@example.org",
            principal_id="oidc-main:oidc:stable",
            first_name="Alice",
            groups=["signature-admins"],
            updated_at=datetime.now(timezone.utc) - timedelta(hours=25),
        )
        self.db.add(cached)
        self.db.commit()
        profile = await main.get_identity_attributes(
            self.db, "alice@example.org", "oidc-main"
        )
        self.assertEqual(profile, IdentityAttributes())

    async def test_generic_oidc_profile_returns_empty_when_no_verified_login_cache_exists(self):
        profile = await main.get_identity_attributes(
            self.db, "alice@example.org", "oidc-main"
        )
        self.assertEqual(profile, IdentityAttributes())

class SessionAuthorizationTests(unittest.TestCase):
    def _request(self, user=None):
        return SimpleNamespace(session={} if user is None else {"user": user},
                               headers={}, url=SimpleNamespace(path="/api/admin/system-status"),
                               method="GET")

    def test_session_user_rejects_missing_or_malformed_identity(self):
        with self.assertRaises(main.HTTPException) as missing:
            main.session_user(self._request())
        self.assertEqual(missing.exception.status_code, 401)

        for email in ("", "not-an-email", "alice@localhost", "alice example.org"):
            with self.subTest(email=email):
                with self.assertRaises(main.HTTPException) as invalid:
                    main.session_user(self._request({"email": email, "groups": ["signature-users"]}))
                self.assertEqual(invalid.exception.status_code, 401)

    def test_signature_portal_requires_an_authorized_group(self):
        for groups in ([], ["unrelated"], "signature-users", None):
            with self.subTest(groups=groups):
                with self.assertRaises(main.HTTPException) as denied:
                    main.require_signature_user(self._request({
                        "email": "alice@example.org",
                        "groups": groups,
                    }))
                self.assertEqual(denied.exception.status_code, 403)

    def test_personal_editor_requires_user_role_not_admin_or_unverified_group(self):
        for user in (
            {"email": "alice@example.org", "groups": ["signature-users"]},
            {"email": "admin@example.org", "groups": ["signature-admins"],
             "auth_source": "local"},
        ):
            with self.subTest(user=user):
                with self.assertRaises(main.HTTPException) as denied:
                    main.require_signature_user(self._request(user))
                self.assertEqual(denied.exception.status_code, 403)
        import time
        now = int(time.time())
        user = {"email": "alice@example.org", "groups": ["signature-users"],
                "auth_source": "oidc", "auth_provider_id": "idp-one",
                "oidc_groups": ["Engineering"], "idp_roles": ["signature_user"],
                "issued_at": now, "auth_expires_at": now + 1800}
        self.assertIs(main.require_signature_user(self._request(user)), user)

    def test_admin_check_requires_exact_admin_group_membership(self):
        self.assertTrue(main.is_admin_user(self._request({
            "email": "admin@example.org", "groups": ["signature-admins"],
            "auth_source": "local"
        })))
        for groups in ([], ["signature-users"], ["signature-admins-extra"], "signature-admins", None):
            with self.subTest(groups=groups):
                self.assertFalse(main.is_admin_user(self._request({
                    "email": "user@example.org", "groups": groups
                })))

