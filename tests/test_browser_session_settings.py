"""Browser and per-IdP session regression suite for Issue #56."""
from contextlib import closing
import base64
import json
import os
import re
import time
import asyncio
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
    finish_browser_login, read_browser_settings, read_provider_session_policy,
)
from core.pending_browser_auth import consume_pending_authentication
from database import Base
from models import (
    BrowserSessionSettingsDB, LocalAdminDB, IdentityProviderDB, DomainDB,
    OIDCGroupRoleMappingDB, IdPBrowserSessionPolicyDB,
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
            db.add(IdPBrowserSessionPolicyDB(provider_id="oidc-one", duration_seconds=28800,
                                              offer_remember_me=True, remember_duration_seconds=86400))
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
        self.client.cookies.clear()
        self.client.cookies.set(self.COOKIE, cookie)

    def admin(self):
        self.sign_session({"email": "admin@example.org", "groups": ["signature-admins"],
                           "auth_source": "local", "issued_at": int(time.time())})

    def put_settings(self, duration=3600, offer=False, extended=None):
        if extended is None:
            extended = next((v for v in SESSION_DURATIONS if v > duration), 28800)
        return self.client.put("/api/admin/local-browser-session-settings",
                               json={"duration_seconds":duration, "offer_remember_me":offer,
                                     "remember_duration_seconds":extended},
                               headers={"X-CSRF-Token":"known-csrf"})

    @staticmethod
    def csrf_in(html):
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def _begin_login(self):
        self.client.cookies.clear()
        page = self.client.get("/login")
        self.assertEqual(page.status_code, 200, page.text)
        response = self.client.post("/login", data={
            "csrf_token":self.csrf_in(page.text), "email":"admin@example.org",
            "password":"a-test-password-123",
        }, follow_redirects=False)
        return page, response

    def _begin_external_login(self):
        # Exercise the actual OIDC callback with a verified mock IdP response,
        # then transfer its signed pending browser state to the HTTPS client.
        request = SimpleNamespace(session={"pending_managed_login":{"provider_id":"oidc-one"}})
        now = int(time.time())
        user = {"sub":"sub", "email":"alice@example.org", "email_verified":True,
                "groups":["Engineering"], "exp":now+300}
        client = SimpleNamespace(authorize_access_token=AsyncMock(
            return_value={"userinfo":user, "expires_at":now+300}))
        with self.Session() as db, patch.object(main,"managed_oidc_client",return_value=(client, {})):
            response = asyncio.run(main.managed_oidc_callback("oidc-one",request,db=db))
        raw = base64.b64encode(json.dumps(request.session,separators=(",",":")).encode())
        self.client.cookies.clear()
        self.client.cookies.set(self.COOKIE,TimestampSigner(main.session_secret).sign(raw).decode(),
                                domain="app.example.org", path="/")
        return response

    def _finish_pending(self, remember):
        chooser = self.client.get("/login/stay-signed-in", follow_redirects=False)
        self.assertEqual(chooser.status_code, 200, chooser.text)
        return chooser, self.client.post("/login/stay-signed-in", data={
            "csrf_token":self.csrf_in(chooser.text),
            "selection":"remember" if remember else "standard",
        }, follow_redirects=False)

    def login(self, remember=False):
        page, response = self._begin_login()
        if response.headers.get("location") == "/login/stay-signed-in":
            _, response = self._finish_pending(remember)
        return page, response

    def _session_csrf(self):
        cookie = self.client.cookies.get(self.COOKIE)
        raw = TimestampSigner(main.session_secret).unsign(cookie)
        return json.loads(base64.b64decode(raw))["csrf_token"]

    def test_local_policy_is_fixed_even_with_legacy_configuration(self):
        with self.Session.begin() as db:
            db.add(BrowserSessionSettingsDB(id=1,duration_seconds=86400,
                    offer_remember_me=True,remember_duration_seconds=604800))
        self.admin()
        self.assertEqual(self.client.get("/api/admin/local-browser-session-settings").json(),
                         {"duration_seconds":3600,"offer_remember_me":False,
                          "remember_duration_seconds":28800})
        for duration in SESSION_DURATIONS:
            for offer in (False,True):
                self.assertIn(self.put_settings(duration,offer).status_code,(403,422))
        self.sign_session({"email":"user@example.org", "groups":["signature-users"],
                           "issued_at":int(time.time())})
        self.assertEqual(self.client.get("/api/admin/local-browser-session-settings").status_code,403)
        self.assertEqual(self.put_settings().status_code,403)
        _, response = self._begin_login()
        self.assertEqual(response.headers.get("location"),"/")
        self.assertEqual(self.client.get("/api/session/status").status_code,204)
        cookie = response.headers["set-cookie"]
        self.assertLessEqual(int(re.search(r"Max-Age=(\d+)",cookie,re.I).group(1)),3600)

    def test_login_stay_signed_in_choice_is_after_authentication(self):
        page, response = self.login()
        self.assertNotIn('id="remember-me"', page.text)
        self.assertNotIn('name="remember_me"', page.text)
        self.assertEqual(response.status_code, 303)
        cookie = response.headers.get("set-cookie", "")
        for attribute in (self.COOKIE+"=", "httponly", "secure", "max-age="):
            self.assertIn(attribute.lower(), cookie.lower())
        self.assertEqual(self.client.get("/api/session/status").status_code, 204)

        with self.Session.begin() as db:
            policy=db.get(IdPBrowserSessionPolicyDB,"oidc-one")
            policy.duration_seconds=3600
            policy.remember_duration_seconds=604800
        pending = self._begin_external_login()
        self.assertEqual(pending.headers.get("location"), "/login/stay-signed-in")
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)
        chooser, result = self._finish_pending(True)
        self.assertIn("Stay signed in?", chooser.text)
        self.assertIn("7 days", chooser.text)
        self.assertIn("1 hour", chooser.text)
        self.assertEqual(result.status_code, 303)
        self.assertIn("max-age=", result.headers["set-cookie"].lower())
        self.assertEqual(self.client.get("/api/session/status").status_code, 204)
        self.assertEqual(self.client.get("/login/stay-signed-in", follow_redirects=False).status_code, 303)

        pending = self._begin_external_login()
        self.assertEqual(pending.headers.get("location"), "/login/stay-signed-in")
        _, standard = self._finish_pending(False)
        self.assertEqual(standard.status_code, 303)
        self.assertIn("max-age=", standard.headers["set-cookie"].lower())

    def test_pending_websocket_denied_and_issued_socket_revoked(self):
        from starlette.websockets import WebSocketDisconnect
        from models import BrowserSessionDB
        origin = {"origin":"https://app.example.org"}
        pending = self._begin_external_login()
        self.assertEqual(pending.headers["location"], "/login/stay-signed-in")
        with self.assertRaises(WebSocketDisconnect) as denied:
            with self.client.websocket_connect("wss://app.example.org/ws/portal", headers=origin):
                self.fail("Pending login acquired a WebSocket")
        self.assertEqual(denied.exception.code, 1008)
        _, result = self._finish_pending(True)
        self.assertEqual(result.status_code, 303)
        with self.client.websocket_connect("wss://app.example.org/ws/portal", headers=origin) as socket:
            self.assertEqual(socket.receive_json()["type"], "ready")
            with self.Session.begin() as db:
                db.query(BrowserSessionDB).delete()
            socket.send_json({"type":"refresh-status"})
            with self.assertRaises(WebSocketDisconnect) as revoked:
                socket.receive_json()
            self.assertEqual(revoked.exception.code,1008)
        self.assertEqual(self.client.get("/api/session/status").status_code,401)

    def test_standard_cookie_survives_browser_restart(self):
        _, result = self.login(remember=False)
        self.assertEqual(result.status_code,303)
        maximum = int(re.search(r"Max-Age=(\d+)",result.headers["set-cookie"],re.I).group(1))
        self.assertGreaterEqual(maximum,3590)
        self.assertLessEqual(maximum,3600)
        with closing(TestClient(main.app,base_url="https://app.example.org")) as reopened:
            reopened.cookies.set(self.COOKIE,self.client.cookies.get(self.COOKIE))
            self.assertEqual(reopened.get("/api/session/status").status_code,204)

    def test_remembered_day_survives_new_browser_client(self):
        self.assertEqual(self._begin_external_login().headers.get("location"),"/login/stay-signed-in")
        _, response = self._finish_pending(True)
        self.assertEqual(response.status_code, 303)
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
        self.assertTrue(browser_session_allowed(user, {"duration_seconds": 3600,
                        "offer_remember_me": True, "remember_duration_seconds": 86400},
                        now=user["issued_at"]+86399))
        self.assertFalse(session_identity_is_active(user, now=user["issued_at"]+86400))

    def test_session_never_extends_and_shorter_policy_is_immediate(self):
        now = int(time.time())
        for duration in SESSION_DURATIONS:
            for remember in (False, True):
                extended = next((v for v in SESSION_DURATIONS if v > duration), duration)
                offered = remember and extended > duration
                settings = {"duration_seconds":duration, "offer_remember_me":offered,
                            "remember_duration_seconds":extended}
                session = {"user": {"auth_source":"local", "email":"admin@example.org",
                                     "groups":["signature-admins"]}}
                finish_browser_login(session, settings, remember=remember, now=now)
                expected = extended if offered else duration
                self.assertEqual(session["user"]["session_expires_at"],now+expected)
                self.assertTrue(browser_session_allowed(session["user"],settings,now=now+expected-1))
                self.assertFalse(browser_session_allowed(session["user"],settings,now=now+expected))
                widened={**settings,"duration_seconds":900,
                         "remember_duration_seconds":2592000}
                self.assertFalse(browser_session_allowed(session["user"],widened,now=now+expected))
        p={"duration_seconds":3600,"offer_remember_me":True,
           "remember_duration_seconds":604800}
        session={"user":{"auth_source":"local","groups":["signature-admins"]}}
        finish_browser_login(session,p,now=now,remember=True)
        self.assertFalse(browser_session_allowed(session["user"],{**p,"offer_remember_me":False},
                        now=now+3600))
        self.assertFalse(browser_session_allowed(session["user"],{**p,"remember_duration_seconds":86400},
                        now=now+86400))
        self.assertFalse(browser_session_allowed(session["user"],{**p,"remember_duration_seconds":2592000},
                        now=now+604800))

    def test_expired_preupgrade_cookie_does_not_redirect_login_forever(self):
        self.sign_session({"email":"admin@example.org", "groups":["signature-admins"],
                           "auth_source":"local", "issued_at":int(time.time())-4200})
        response=self.client.get("/login", follow_redirects=False)
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="csrf_token"',response.text)

    def test_invalid_signed_sessions_and_logout(self):
        self.sign_session({"email":"admin@example.org","groups":["signature-admins"],
                           "auth_source":"local","issued_at":int(time.time())-4000})
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)
        self.client.cookies.set(self.COOKIE, "forged.payload.signature")
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)
        _, response = self.login()
        self.assertEqual(response.status_code, 303)
        logout = self.client.post("/logout", headers={"X-CSRF-Token":self._session_csrf()})
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)

    async def test_oidc_short_lived_token_does_not_cap_osw_session(self):
        request = SimpleNamespace(session={"pending_managed_login":{"provider_id":"oidc-one"}})
        now = int(time.time())
        user = {"sub":"sub", "email":"alice@example.org", "email_verified":True,
                "groups":["Engineering"], "exp":now+300}
        client = SimpleNamespace(authorize_access_token=AsyncMock(
            return_value={"userinfo":user, "expires_at":now+300}))
        with self.Session() as db, patch.object(main,"managed_oidc_client",
                                                return_value=(client, {})):
            response = await main.managed_oidc_callback("oidc-one", request, db=db)
            self.assertEqual(response.status_code, 303)
            self.assertEqual(response.headers.get("location"),"/login/stay-signed-in")
            self.assertNotIn("user",request.session)
            csrf=request.session["pending_browser_csrf"]
            verified,_,remember=consume_pending_authentication(
                request.session,db,main.session_secret,csrf,"remember")
            request.session["user"]=verified
            finish_browser_login(request.session,read_provider_session_policy(db,"oidc","oidc-one"),
                                 db=db,remember=remember,now=now)
        self.assertEqual(request.session["user"]["session_expires_at"],now+86400)
        self.assertTrue(session_identity_is_active(request.session["user"],now=now+301))
        self.assertNotIn("auth_expires_at",request.session["user"])
        self.assertNotIn("access_token",request.session)
        self.assertNotIn("refresh_token",request.session)

    def test_new_provider_saved_with_owned_browser_policy(self):
        self.admin()
        payload = {
            "id": "browser-test-second",
            "display_name": "Second Test Provider",
            "provider_type": "oidc",
            "is_enabled": True,
            "configuration_section": "web",
            "settings": {},
            "browser_session_settings": {
                "duration_seconds": 28800,
                "offer_remember_me": True,
                "remember_duration_seconds": 604800,
            },
        }
        def fake_save(provider_id, display_name, provider_type, settings, is_enabled, *,
                      route_slug=None):
            self.assertEqual(route_slug, payload["id"])
            return {"id": provider_id, "display_name": display_name,
                    "provider_type": provider_type, "is_enabled": is_enabled,
                    "settings": settings}
        with patch.object(main.identity_provider_registry, "save", side_effect=fake_save):
            response = self.client.post("/api/admin/identity-providers", json=payload,
                                        headers={"X-CSRF-Token": "known-csrf"})
        self.assertEqual(response.status_code, 201, response.text)
        with self.Session() as db:
            row = db.get(IdPBrowserSessionPolicyDB, payload["id"])
            self.assertIsNotNone(row)
            self.assertEqual(row.duration_seconds, 28800)
            self.assertEqual(row.remember_duration_seconds, 604800)
            self.assertEqual(read_provider_session_policy(db, "oidc", payload["id"])
                             ["duration_seconds"], 28800)

    def test_disabled_provider_duration_cannot_be_written(self):
        with self.Session() as db:
            policy = main.BrowserSessionSettingsInput(duration_seconds=28800,offer_remember_me=False,
                                                      remember_duration_seconds=604800)
            with self.assertRaises(main.HTTPException) as error:
                main._write_provider_browser_policy(db,"oidc-one",policy)
            self.assertEqual(error.exception.status_code,422)
            db.rollback()
            main._write_provider_browser_policy(db,"oidc-one",
                main.BrowserSessionSettingsInput(duration_seconds=2592000,offer_remember_me=False))
            db.commit()
            row=db.get(IdPBrowserSessionPolicyDB,"oidc-one")
            self.assertFalse(row.offer_remember_me)
            self.assertEqual(row.remember_duration_seconds,86400)

    def test_provider_isolation_and_disablement(self):
        with self.Session.begin() as db:
            db.add(IdentityProviderDB(id="second", display_name="Second", provider_type="ldap",
                                      is_enabled=True))
            db.add(IdPBrowserSessionPolicyDB(provider_id="second",duration_seconds=900,
                                              offer_remember_me=False,remember_duration_seconds=1800))
        with self.Session.begin() as db:
            first=read_provider_session_policy(db,"oidc","oidc-one")
            second=read_provider_session_policy(db,"ldap","second")
            local=read_browser_settings(db)
            self.assertEqual(first["duration_seconds"],28800)
            self.assertEqual(second["duration_seconds"],900)
            self.assertEqual(local["duration_seconds"],3600)
            db.get(IdPBrowserSessionPolicyDB,"oidc-one").duration_seconds=3600
        with self.Session.begin() as db:
            self.assertEqual(read_provider_session_policy(db,"ldap","second")["duration_seconds"],900)
            db.get(IdentityProviderDB,"second").is_enabled=False
        with self.Session() as db:
            with self.assertRaises(ValueError):
                read_provider_session_policy(db,"ldap","second")

    def test_pending_replay_and_csrf(self):
        begin=self._begin_external_login()
        self.assertEqual(begin.headers.get("location"),"/login/stay-signed-in")
        chooser=self.client.get("/login/stay-signed-in")
        csrf=self.csrf_in(chooser.text)
        forged=self.client.post("/login/stay-signed-in",data={
            "csrf_token":"forged","selection":"remember"},follow_redirects=False)
        self.assertEqual(forged.status_code,303)
        self.assertIn("/login",forged.headers["location"])
        self.assertNotEqual(self.client.get("/api/session/status").status_code,204)
        # Re-authentication is mandatory after pending state is invalidated.
        begin=self._begin_external_login()
        self.assertEqual(begin.headers.get("location"),"/login/stay-signed-in")
        _,good=self._finish_pending(True)
        self.assertEqual(good.headers.get("location"),"/")
        self.assertEqual(self.client.get("/api/session/status").status_code,204)

    def test_parallel_sessions_logout_revokes_only_one_and_copied_cookie(self):
        _, first = self.login()
        self.assertEqual(first.status_code,303)
        stolen_cookie=self.client.cookies.get(self.COOKIE)
        csrf=self._session_csrf()
        with closing(TestClient(main.app,base_url="https://app.example.org")) as second_client:
            second_login=second_client.get("/login")
            csrf_match=self.csrf_in(second_login.text)
            logged_in=second_client.post("/login",data={
                "csrf_token":csrf_match,"email":"admin@example.org",
                "password":"a-test-password-123"},follow_redirects=False)
            self.assertEqual(logged_in.status_code,303)
            self.assertNotEqual(stolen_cookie,second_client.cookies.get(self.COOKIE))
            self.assertEqual(second_client.get("/api/session/status").status_code,204)
            with closing(TestClient(main.app,base_url="https://app.example.org")) as replay_client:
                replay_client.cookies.set(self.COOKIE,stolen_cookie)
                self.assertEqual(replay_client.get("/api/session/status").status_code,204)
                revoked=self.client.post("/logout",headers={"X-CSRF-Token":csrf})
                self.assertEqual(revoked.status_code,200,revoked.text)
                self.assertEqual(replay_client.get("/api/session/status").status_code,401)
            self.assertEqual(second_client.get("/api/session/status").status_code,204)

    def test_server_side_registry_outage_is_not_an_authorization_bypass(self):
        _, result=self.login()
        self.assertEqual(result.status_code,303)
        self.assertEqual(self.client.get("/api/session/status").status_code,204)
        from sqlalchemy.exc import SQLAlchemyError
        with patch.object(main,"SessionLocal",side_effect=SQLAlchemyError("offline")):
            unavailable=self.client.get("/api/session/status")
        self.assertEqual(unavailable.status_code,503)
        self.assertNotIn("offline",unavailable.text)


if __name__=="__main__":
    unittest.main()
