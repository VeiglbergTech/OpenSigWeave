"""Release-2 identity, role, cross-domain and machine-credential regressions.

All HTTP tests use disposable SQLite, signed test sessions and no real IdP.
"""
from __future__ import annotations

import base64
import json
import inspect
import os
from urllib.parse import urlencode
from unittest.mock import AsyncMock
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "signature-test.example.org,app.example.org")

from auth_config import hash_local_admin_password
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
os.environ.setdefault(
    "LOCAL_ADMIN_PASSWORD_HASH",
    hash_local_admin_password("correct horse battery staple"),
)

from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
import rate_limiter
from core.access_control import (
    Capability, Role, PERMISSIONS, allowed, managed_login_still_authorized,
    role_from_session, session_is_active,
)
from database import Base
from models import DomainDB, IdentityProviderDB, OIDCGroupRoleMappingDB


class AuthorizationMatrixTests(unittest.TestCase):
    def test_every_registered_admin_or_domain_handler_has_a_server_guard(self):
        required = ("/api/admin/", "/domains/")
        for route in main.app.routes:
            path = getattr(route, "path", "")
            if not path.startswith(required):
                continue
            with self.subTest(path=path):
                code = inspect.getsource(route.endpoint)
                self.assertTrue(
                    ("is_admin_user(request)" in code or
                     "_require_backup_location_admin(request)" in code or
                     "_oidc_mapping_admin(request)" in code or
                     "_retired_backup_api(request)" in code or
                     "require_capability(request" in code),
                    "Missing server-side guard for " + path,
                )

    def test_explicit_matrix_never_grants_cross_role_admin_or_engine(self):
        self.assertEqual(PERMISSIONS[Role.ANONYMOUS], frozenset())
        self.assertFalse(allowed(Role.SIGNATURE_USER, Capability.ADMIN_READ))
        self.assertFalse(allowed(Role.SIGNATURE_USER, Capability.BACKUP))
        self.assertFalse(allowed(Role.MANAGEMENT, Capability.PERSONAL_WRITE))
        self.assertFalse(allowed(Role.MANAGEMENT, Capability.ENGINE_RESOLVE))
        self.assertFalse(allowed(Role.ENGINE, Capability.ADMIN_READ))
        self.assertFalse(allowed(Role.ADMINISTRATOR, Capability.ENGINE_RESOLVE))
        self.assertTrue(allowed(Role.SIGNATURE_USER, Capability.PERSONAL_PREVIEW))
        self.assertTrue(allowed(Role.ADMINISTRATOR, Capability.IMPORT_EXPORT))
        self.assertTrue(allowed(Role.MANAGEMENT, Capability.SYSTEM_STATUS))
        self.assertTrue(allowed(Role.ENGINE, Capability.ENGINE_RESOLVE))

    def test_tampered_groups_and_expiring_claims_are_denied(self):
        now = 1764870000.0
        base = {"email": "alice@example.test", "groups": ["signature-admins"],
                "oidc_groups": ["Engineering"], "idp_roles": ["administrator"],
                "auth_source": "oidc", "auth_provider_id": "oidc-one",
                "issued_at": now - 20, "auth_expires_at": now + 20}
        self.assertEqual(role_from_session(base, now=now), Role.ADMINISTRATOR)
        for changes in (
            {"auth_expires_at": now - 1},
            {"issued_at": now - 4000},
            {"issued_at": now + 1000},
            {"auth_expires_at": "never"},
            {"auth_expires_at": True},
            {"groups": "signature-admins"},
            {"groups": ["signature-admins"] * 129},
            {"groups": [["signature-admins"]]},
            {"auth_source": "unknown"},
            {"auth_provider_id": None},
            {"idp_roles": None},
            {"oidc_groups": "Engineering"},
            {"oidc_groups": []},
        ):
            with self.subTest(changes=changes):
                self.assertEqual(role_from_session({**base, **changes}, now=now),
                                 Role.ANONYMOUS)

    def test_group_names_must_match_exactly_and_legacy_cookie_lifetime_retained(self):
        for groups in (["signature-admins-extra"], [], "signature-admins", None):
            self.assertEqual(role_from_session({"groups": groups}), Role.ANONYMOUS)
        # Old, already-signed cookies without issued_at expire at Starlette's
        # existing one-hour signed-cookie max_age; do not extend their lifespan.
        self.assertTrue(session_is_active({"groups": ["signature-users"]}))


class AuthorizationHTTPTests(unittest.TestCase):
    COOKIE = os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session")

    def setUp(self):
        self.engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        # Shared rate limiting is intentionally fail-closed in production.
        # The HTTP fixture must point that separate SQL connection at the
        # *same disposable schema*, rather than the runner's default DB.
        self.rate_limiter_patch = patch.object(rate_limiter, "engine", self.engine)
        self.rate_limiter_patch.start()
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.runtime_patch = patch.object(main, "SessionLocal", self.Session)
        self.runtime_patch.start()
        self.app_override = main.app.dependency_overrides.get(main.get_db)

        def get_db():
            with self.Session() as session:
                yield session

        main.app.dependency_overrides[main.get_db] = get_db
        self.client = TestClient(main.app, base_url="https://app.example.org")
        with self.Session.begin() as session:
            session.add_all([
                DomainDB(domain_name="example.test", is_active=True,
                         authentication_provider_id=None, allow_overrides=True),
                DomainDB(domain_name="other.test", is_active=True,
                         authentication_provider_id=None, allow_overrides=True),
            ])

    def tearDown(self):
        if self.app_override is None:
            main.app.dependency_overrides.pop(main.get_db, None)
        else:
            main.app.dependency_overrides[main.get_db] = self.app_override
        self.client.close()
        self.runtime_patch.stop()
        self.rate_limiter_patch.stop()
        self.engine.dispose()

    def signed_session(self, session: dict):
        payload = base64.b64encode(json.dumps(
            session, separators=(",", ":"),
        ).encode("utf-8"))
        signed = TimestampSigner(main.session_secret).sign(payload).decode("utf-8")
        self.client.cookies.set(self.COOKIE, signed)

    def login_cookie(self, email="alice@example.test", groups=None, **extra):
        if groups is None and "auth_source" not in extra:
            with self.Session.begin() as db:
                if db.get(IdentityProviderDB, "web-users") is None:
                    db.add(IdentityProviderDB(
                        id="web-users", display_name="Web users",
                        provider_type="oidc", is_enabled=True))
                    db.add(OIDCGroupRoleMappingDB(
                        id="a" * 32, provider_id="web-users", group_value="WebUsers",
                        role="signature_user", is_enabled=True))
                db.query(DomainDB).filter(
                    DomainDB.domain_name == "example.test"
                ).one().authentication_provider_id = "web-users"
            extra = {**extra, "auth_source": "oidc",
                     "auth_provider_id": "web-users", "oidc_groups": ["WebUsers"],
                     "idp_roles": ["signature_user"],
                     "issued_at": int(time.time()),
                     "auth_expires_at": int(time.time()) + 1800}
        user = {"email": email, "groups": groups if groups is not None else ["signature-users"], **extra}
        self.signed_session({"user": user, "csrf_token": "known-csrf"})

    def test_signed_but_unauthorized_group_is_403_and_expired_identity_is_401(self):
        for groups in ("signature-users", None, ["unknown-group"]):
            with self.subTest(groups=groups):
                self.signed_session({"user": {
                    "email": "alice@example.test", "groups": groups,
                }})
                self.assertEqual(self.client.get("/api/session/status").status_code, 403)
        self.signed_session({"user": {
            "email": "alice@example.test", "groups": ["signature-users"],
            "issued_at": int(time.time()) - 4000,
        }})
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)

    def test_regular_user_cannot_access_admin_data_or_other_domains(self):
        self.login_cookie()
        for path in (
            "/domains/", "/api/admin/signatures", "/api/admin/identity-providers",
            "/api/admin/system-status", "/api/admin/backups/history",
            "/api/admin/backups/locations", "/api/admin/backups/rules",
            "/api/admin/exports", "/api/admin/users/bob@other.test/effective-signature",
            "/api/admin/overrides/other.test", "/api/admin/mail-adapter-setup",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 403, (path, response.text))
        self.assertEqual(
            self.client.post("/api/admin/imports/preview",
                             content=b"not-an-archive",
                             headers={"X-CSRF-Token": "known-csrf",
                                      "Content-Type": "application/zip"}).status_code,
            403,
        )
        # The personal endpoint has no email selector and never reads the
        # admin-only global signature listing.
        self.assertEqual(self.client.get("/api/my-signature").status_code, 200)
        self.assertEqual(self.client.get("/api/session/status").status_code, 204)

    def test_management_key_does_not_authorize_personal_or_engine_endpoints(self):
        machine = "release2-machine-secret-test-credential-longer-than-32"
        with patch.object(main, "MANAGEMENT_API_KEY", machine):
            headers = {"X-Management-Key": machine}
            self.assertEqual(self.client.get(
                "/api/admin/signatures", headers=headers).status_code, 200)
            self.assertEqual(self.client.get(
                "/api/my-signature", headers=headers).status_code, 401)
            self.assertEqual(self.client.get(
                "/api/v1/engine/signatures/alice@example.test", headers=headers
            ).status_code, 401)

    def test_revoked_provider_or_domain_invalidates_existing_signed_cookie(self):
        with self.Session.begin() as db:
            db.add(IdentityProviderDB(
                id="auth-one", display_name="Test OIDC", provider_type="oidc",
                is_enabled=True,
            ))
            db.add(OIDCGroupRoleMappingDB(
                id="b" * 32, provider_id="auth-one", group_value="Engineering",
                role="administrator", is_enabled=True,
            ))
            domain = db.query(DomainDB).filter(
                DomainDB.domain_name == "example.test"
            ).one()
            domain.authentication_provider_id = "auth-one"
        now = int(time.time())
        self.login_cookie(
            groups=["signature-admins", "signature-users"],
            auth_source="oidc", auth_provider_id="auth-one",
            oidc_groups=["Engineering"], idp_roles=["administrator"],
            issued_at=now, auth_expires_at=now + 1800,
        )
        with patch.object(main, "SessionLocal", self.Session):
            self.assertEqual(self.client.get("/api/session/status").status_code, 204)
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 200)
            with self.Session.begin() as db:
                db.get(IdentityProviderDB, "auth-one").is_enabled = False
            denied = self.client.get("/api/admin/system-status")
            self.assertEqual(denied.status_code, 401, denied.text)
            self.assertEqual(self.client.get("/api/session/status").status_code, 401)
            # Local recovery account remains separate from IdP metadata.
            self.login_cookie(email="admin@example.test",
                              groups=["signature-admins"], auth_source="local",
                              issued_at=now)
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 200)

    def test_ldap_provider_failure_denies_login_without_local_fallback(self):
        from identity.providers.base import IdentityProviderUnavailable
        with self.Session.begin() as db:
            db.add(IdentityProviderDB(
                id="ldap-outage", display_name="Offline AD", provider_type="ldap",
                is_enabled=True,
            ))
            db.query(DomainDB).filter(
                DomainDB.domain_name == "example.test"
            ).one().authentication_provider_id = "ldap-outage"
        self.signed_session({"login_csrf": "form-token"})
        form = {
            "csrf_token": "form-token",
            "email": "alice@example.test",
            "password": "no-password-is-shared-with-a-real-provider",
        }
        with patch.object(main.identity_provider_registry, "authenticate",
                          new=AsyncMock(side_effect=IdentityProviderUnavailable("private directory detail"))):
            response = self.client.post(
                "/login", data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                follow_redirects=False,
            )
        self.assertEqual(response.status_code, 401, response.text)
        self.assertNotIn("private directory detail", response.text)
        self.assertNotIn("signature-admins", response.text)

    def test_oidc_expired_token_is_rejected_before_signed_session(self):
        with self.Session.begin() as db:
            db.add(IdentityProviderDB(
                id="oidc-expiry", display_name="OIDC", provider_type="oidc",
                is_enabled=True,
            ))
            db.query(DomainDB).filter(
                DomainDB.domain_name == "example.test"
            ).one().authentication_provider_id = "oidc-expiry"
        self.signed_session({"pending_managed_login": {
            "email": "alice@example.test", "provider_id": "oidc-expiry",
        }})
        token = {
            "expires_at": int(time.time()) - 30,
            "userinfo": {"sub": "u1", "email": "alice@example.test",
                         "email_verified": True, "groups": ["signature-admins"]},
        }
        client = type("OIDC", (), {
            "authorize_access_token": AsyncMock(return_value=token),
        })()
        with patch.object(main, "managed_oidc_client", return_value=(client, {})):
            response = self.client.get("/auth/oidc-expiry", follow_redirects=False)
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(response.headers["location"], "/login?error=authentication_failed")
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)

    def test_reassignment_and_deactivation_revoke_managed_sessions(self):
        with self.Session.begin() as db:
            db.add(IdentityProviderDB(
                id="ldap-one", display_name="AD", provider_type="ldap",
                is_enabled=True,
            ))
            db.query(DomainDB).filter(
                DomainDB.domain_name == "example.test"
            ).one().authentication_provider_id = "ldap-one"
        with self.Session.begin() as db:
            db.add(OIDCGroupRoleMappingDB(
                id="c" * 32, provider_id="ldap-one", group_value="Staff",
                role="signature_user", is_enabled=True))
        with self.Session() as db:
            user = {"email": "alice@example.test", "groups": ["signature-users"],
                    "auth_source": "ldap", "auth_provider_id": "ldap-one",
                    "ldap_groups": ["Staff"], "idp_roles": ["signature_user"],
                    "issued_at": int(time.time())}
            self.assertTrue(managed_login_still_authorized(db, user))
        with self.Session.begin() as db:
            db.query(DomainDB).filter(
                DomainDB.domain_name == "example.test"
            ).one().is_active = False
        with self.Session() as db:
            self.assertFalse(managed_login_still_authorized(db, user))


if __name__ == "__main__":
    unittest.main()
