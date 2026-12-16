"""Regression tests for the two-setting browser session policy and OIDC UI."""
from contextlib import closing
import base64
import json
import os
import re
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
os.environ.setdefault("APP_ALLOWED_HOSTS", "app.example.org")

from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
import rate_limiter
from auth_config import hash_local_admin_password
from core.access_control import session_identity_is_active
from core.browser_session import (
    SESSION_DURATIONS, MAX_SESSION_SECONDS, browser_session_allowed,
    finish_browser_login, read_browser_settings,
)
from database import Base
from models import (
    BrowserSessionSettingsDB, LocalAdminDB, IdentityProviderDB, DomainDB,
    OIDCGroupRoleMappingDB,
)


class BrowserSessionPolicyTests(unittest.IsolatedAsyncioTestCase):
    COOKIE = os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session")

    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                                    poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.old_override = main.app.dependency_overrides.get(main.get_db)
        self.rate_patch = patch.object(rate_limiter, "engine", self.engine)
        self.rate_patch.start()
        self.policy_patch = patch.object(main, "SessionLocal", self.Session)
        self.policy_patch.start()

        def db_dependency():
            with self.Session() as session:
                yield session

        main.app.dependency_overrides[main.get_db] = db_dependency
        with self.Session.begin() as db:
            db.add(LocalAdminDB(id=1, email="admin@example.org",
                                password_hash=hash_local_admin_password("a-test-password-123")))
            db.add(IdentityProviderDB(id="oidc-one", display_name="Authenticator",
                                      provider_type="authentik", is_enabled=True))
            db.add(DomainDB(domain_name="example.org", authentication_provider_id="oidc-one",
                            is_active=True))
            db.add(OIDCGroupRoleMappingDB(id="a"*32, provider_id="oidc-one", role="administrator",
                                          group_value="Engineering", is_enabled=True))
        self.client = TestClient(main.app, base_url="https://app.example.org")

    def tearDown(self):
        self.client.close()
        if self.old_override is None:
            main.app.dependency_overrides.pop(main.get_db, None)
        else:
            main.app.dependency_overrides[main.get_db] = self.old_override
        self.policy_patch.stop()
        self.rate_patch.stop()
        self.engine.dispose()

    def sign_session(self, user, csrf="known-csrf"):
        raw = base64.b64encode(json.dumps({"user": user, "csrf_token": csrf},
                                          separators=(",", ":")).encode())
        cookie = TimestampSigner(main.session_secret).sign(raw).decode()
        # Avoid duplicate host-only and domain-scoped cookies after real logins;
        # otherwise the server may receive a stale CSRF token from another jar entry.
        self.client.cookies.clear()
        self.client.cookies.set(self.COOKIE, cookie)

    def admin(self):
        self.sign_session({"email": "admin@example.org", "groups": ["signature-admins"],
                           "auth_source": "local", "issued_at": int(time.time())})

    def put_settings(self, duration=3600, offer=False):
        return self.client.put("/api/admin/browser-session-settings",
                               json={"duration_seconds":duration, "offer_remember_me":offer},
                               headers={"X-CSRF-Token":"known-csrf"})

    def login(self, remember=False):
        self.client.cookies.clear()
        login_page = self.client.get("/login")
        self.assertEqual(login_page.status_code, 200)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', login_page.text).group(1)
        return login_page, self.client.post("/login", data={
            "csrf_token":csrf, "email":"admin@example.org",
            "password":"a-test-password-123",
            **({"remember_me":"on"} if remember else {}),
        }, follow_redirects=False)

    def test_defaults_durations_admin_only_and_csrf(self):
        self.admin()
        self.assertEqual(self.client.get("/api/admin/browser-session-settings").json(),
                         {"duration_seconds":3600,"offer_remember_me":False})
        for duration in SESSION_DURATIONS:
            with self.subTest(duration=duration):
                response = self.put_settings(duration, True)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()["duration_seconds"], duration)
        self.assertEqual(self.put_settings(12345).status_code, 422)
        self.assertEqual(self.client.put("/api/admin/browser-session-settings",
                         json={"duration_seconds":3600,"offer_remember_me":False}).status_code, 403)
        self.assertEqual(self.put_settings(3600, False).status_code, 200)
        self.sign_session({"email":"user@example.org", "groups":["signature-users"],
                           "issued_at":int(time.time())})
        self.assertEqual(self.client.get("/api/admin/browser-session-settings").status_code, 403)
        self.assertEqual(self.put_settings().status_code, 403)

    def test_session_and_persistent_cookies_and_login_visibility(self):
        page, response = self.login(remember=True)
        self.assertNotIn('id="remember-me"', page.text)
        self.assertEqual(response.status_code, 303, response.text)
        cookie = response.headers.get("set-cookie", "")
        self.assertIn(self.COOKIE+"=", cookie)
        self.assertIn("httponly", cookie.lower())
        self.assertIn("secure", cookie.lower())
        self.assertNotIn("max-age", cookie.lower())
        self.assertEqual(self.client.get("/api/session/status").status_code, 204)

        self.admin()
        self.assertEqual(self.put_settings(604800, True).status_code, 200)
        page, response = self.login(remember=True)
        self.assertIn('id="remember-me"', page.text)
        cookie = response.headers.get("set-cookie", "").lower()
        self.assertIn("max-age=", cookie)
        self.assertEqual(self.client.get("/api/session/status").status_code, 204)
        page, response = self.login(remember=False)
        self.assertNotIn("max-age=", response.headers.get("set-cookie", "").lower())

    def test_remembered_day_survives_new_browser_client(self):
        self.admin()
        self.assertEqual(self.put_settings(86400, True).status_code, 200)
        page, response = self.login(remember=True)
        self.assertEqual(response.status_code, 303)
        self.assertIn('Maximum session: 1 day(s)', page.text)
        self.assertIn('aria-describedby="remember-me-duration"', page.text)
        header = response.headers["set-cookie"]
        maximum = int(re.search(r"Max-Age=(\d+)", header, re.I).group(1))
        self.assertGreaterEqual(maximum, 86390)
        self.assertLessEqual(maximum, 86400)
        persisted = self.client.cookies.get(self.COOKIE)
        with closing(TestClient(main.app, base_url="https://app.example.org")) as reopened:
            reopened.cookies.set(self.COOKIE, persisted)
            self.assertEqual(reopened.get("/api/session/status").status_code, 204)
        raw = TimestampSigner(main.session_secret).unsign(persisted)
        user = json.loads(base64.b64decode(raw))["user"]
        self.assertTrue(browser_session_allowed(user, {"duration_seconds": 86400},
                        now=user["issued_at"] + 86399))
        self.assertFalse(browser_session_allowed(user, {"duration_seconds": 86400},
                         now=user["issued_at"] + 86400))

    def test_session_cannot_extend_and_shorter_policy_is_immediate(self):
        now = int(time.time())
        for duration in SESSION_DURATIONS:
            session = {"user": {"email":"admin@example.org", "groups":["signature-admins"]}}
            finish_browser_login(session, {"duration_seconds":duration,
                                           "offer_remember_me":True}, remember=True, now=now)
            self.assertTrue(browser_session_allowed(session["user"],
                            {"duration_seconds":duration}, now=now+duration-1))
            self.assertFalse(browser_session_allowed(session["user"],
                             {"duration_seconds":duration}, now=now+duration))
            self.assertEqual(session["user"]["session_expires_at"], now+duration)
        session = {"user": {"email":"admin@example.org","groups":["signature-admins"]}}
        finish_browser_login(session, {"duration_seconds":900,
                                       "offer_remember_me":True}, now=now, remember=True)
        self.assertFalse(browser_session_allowed(session["user"],
                         {"duration_seconds":MAX_SESSION_SECONDS}, now=now+901))
        session = {"user": {"email":"admin@example.org","groups":["signature-admins"]}}
        finish_browser_login(session, {"duration_seconds":604800,
                                       "offer_remember_me":True}, now=now-1200, remember=True)
        self.admin()
        self.assertEqual(self.put_settings(900, True).status_code, 200)
        self.sign_session(session["user"])
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)

    def test_expired_preupgrade_cookie_does_not_redirect_login_forever(self):
        # Before the upgrade Starlette expired the signed cookie after one
        # hour. With the new 30-day signature ceiling the application must
        # also reject historic issuance metadata on the login route.
        self.sign_session({
            "email":"admin@example.org", "groups":["signature-admins"],
            "auth_source":"local", "issued_at":int(time.time()) - 4200,
        })
        response = self.client.get("/login", follow_redirects=False)
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="csrf_token"', response.text)

    def test_invalid_signed_sessions_and_logout(self):
        self.sign_session({"email":"admin@example.org","groups":["signature-admins"],
                           "auth_source":"local","issued_at":int(time.time())-4000})
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)
        self.client.cookies.set(self.COOKIE, "forged.payload.signature")
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)
        _, login = self.login()
        self.assertEqual(login.status_code, 303)
        response = self.client.post("/logout", headers={"X-CSRF-Token":
                                    self._session_csrf()})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)

    def _session_csrf(self):
        cookie = self.client.cookies.get(self.COOKIE)
        raw = TimestampSigner(main.session_secret).unsign(cookie)
        return json.loads(base64.b64decode(raw))["csrf_token"]

    async def test_oidc_remember_state_and_provider_token_ceiling(self):
        self.admin()
        self.assertEqual(self.put_settings(604800, True).status_code, 200)
        request = SimpleNamespace(session={"pending_managed_login":{
            "provider_id":"oidc-one","remember_me":True}})
        now = int(time.time())
        user = {"sub":"sub", "email":"alice@example.org", "email_verified":True,
                "groups":["Engineering"]}
        client = SimpleNamespace(authorize_access_token=AsyncMock(
            return_value={"userinfo":user, "expires_at":now+1800}))
        with self.Session() as db, patch.object(main,"managed_oidc_client",
                                                return_value=(client, {})):
            response = await main.managed_oidc_callback("oidc-one", request, db=db)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(request.session["remember_me"], True)
        self.assertLessEqual(request.session["user"]["session_expires_at"], now+1800)
        self.assertLessEqual(request.session["user"]["auth_expires_at"], now+1800)
        self.assertFalse(session_identity_is_active(
            request.session["user"], now=now+1801))
        self.assertNotIn("access_token", request.session)
        self.assertNotIn("refresh_token", request.session)


    def test_parallel_sessions_logout_revokes_only_one_and_copied_cookie(self):
        # A logout is a server-side revocation, not merely a local cookie delete.
        _, first = self.login()
        self.assertEqual(first.status_code, 303, first.text)
        stolen_cookie = self.client.cookies.get(self.COOKIE)
        csrf = self._session_csrf()
        self.assertTrue(stolen_cookie)

        with closing(TestClient(main.app, base_url="https://app.example.org")) as second_client:
            second_login = second_client.get("/login")
            self.assertEqual(second_login.status_code, 200)
            csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', second_login.text)
            self.assertIsNotNone(csrf_match)
            logged_in = second_client.post("/login", data={
                "csrf_token": csrf_match.group(1),
                "email": "admin@example.org",
                "password": "a-test-password-123",
            }, follow_redirects=False)
            self.assertEqual(logged_in.status_code, 303, logged_in.text)
            self.assertNotEqual(stolen_cookie, second_client.cookies.get(self.COOKIE))
            self.assertEqual(second_client.get("/api/session/status").status_code, 204)

            with closing(TestClient(main.app, base_url="https://app.example.org")) as replay_client:
                replay_client.cookies.set(self.COOKIE, stolen_cookie)
                self.assertEqual(replay_client.get("/api/session/status").status_code, 204)
                revoked = self.client.post("/logout", headers={"X-CSRF-Token": csrf})
                self.assertEqual(revoked.status_code, 200, revoked.text)
                self.assertEqual(replay_client.get("/api/session/status").status_code, 401)

            self.assertEqual(second_client.get("/api/session/status").status_code, 204)

    def test_server_side_registry_outage_is_not_an_authorization_bypass(self):
        _, result = self.login()
        self.assertEqual(result.status_code, 303, result.text)
        self.assertEqual(self.client.get("/api/session/status").status_code, 204)
        from sqlalchemy.exc import SQLAlchemyError
        with patch.object(main, "SessionLocal", side_effect=SQLAlchemyError("offline")):
            unavailable = self.client.get("/api/session/status")
        self.assertEqual(unavailable.status_code, 503)
        self.assertNotIn("offline", unavailable.text)


if __name__ == "__main__":
    unittest.main()
