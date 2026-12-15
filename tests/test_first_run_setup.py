"""Secure browser bootstrap and adapter setup API integration tests."""
import hashlib
import os
import re
import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, AsyncMock

os.environ.setdefault("SECRET_KEY", "a-secret-key-longer-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "a-different-engine-key-longer-than-thirty-two-characters")
os.environ["APP_ALLOWED_HOSTS"] = "signature-test.example.org,app.example.org"

from auth_config import hash_local_admin_password
os.environ["LOCAL_ADMIN_EMAIL"] = "admin@example.org"
os.environ["LOCAL_ADMIN_PASSWORD_HASH"] = hash_local_admin_password("correct horse battery staple")

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
import rate_limiter
from database import Base
from models import LocalAdminDB, RateLimitBucketDB, SystemSetupDB


class BrowserBootstrapTests(unittest.TestCase):
    def create_test_engine(self):
        return create_engine(
            "sqlite://", connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

    def setUp(self):
        self.engine = self.create_test_engine()
        # unittest runs addCleanup even if setUp or a test raises.
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

        def db_override():
            with self.Session() as session:
                yield session

        self.previous = main.app.dependency_overrides.get(main.get_db)
        self.addCleanup(self._restore_db_dependency)
        main.app.dependency_overrides[main.get_db] = db_override
        self.client = TestClient(main.app, base_url="https://app.example.org",
                                 follow_redirects=False)
        self.addCleanup(self.client.close)
        self.token = "local-web-setup-secret-token-" + "x" * 48
        self.patches = [
            patch.object(main, "SessionLocal", self.Session),
            # Keep the actual rate-limit middleware active, but point its
            # separately imported engine at the same per-test SQLite fixture.
            patch.object(rate_limiter, "engine", self.engine),
            patch.object(main, "LOCAL_ADMIN_CONFIGURED", False),
            patch.object(main, "LOCAL_ADMIN_BOOTSTRAP_HASH",
                         hashlib.sha256(self.token.encode()).hexdigest()),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _restore_db_dependency(self):
        if self.previous is None:
            main.app.dependency_overrides.pop(main.get_db, None)
        else:
            main.app.dependency_overrides[main.get_db] = self.previous

    def csrf(self, response):
        match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
        self.assertIsNotNone(match, response.text[:500])
        return match.group(1)

    def test_browser_setup_refuses_plain_http_even_with_correct_bootstrap_token(self):
        insecure = TestClient(main.app, base_url="http://app.example.org",
                              follow_redirects=False)
        try:
            page = insecure.get("/setup")
            self.assertEqual(page.status_code, 403)
            self.assertIn("HTTPS", page.text)
            reply = insecure.post("/setup", data={
                "csrf_token": "untrusted", "setup_token": self.token,
                "email": "newadmin@example.org",
                "password": "another correct horse battery",
                "confirm_password": "another correct horse battery",
            })
            self.assertEqual(reply.status_code, 403)
        finally:
            insecure.close()
        with self.Session() as session:
            self.assertIsNone(session.get(LocalAdminDB, 1))
        self.assertEqual(self.client.get("/setup").status_code, 200,
                         "A trusted HTTPS reverse proxy remains supported")

    def test_setup_token_required_and_one_time(self):
        login = self.client.get("/login")
        if (login.status_code, login.headers.get("location")) != (303, "/setup"):
            # CI-safe diagnostic: no raw identities, cookies, credentials or hash keys.
            import hmac

            with self.Session() as session:
                local_admin_exists = session.get(LocalAdminDB, 1) is not None
                bootstrap_pending = main._web_admin_setup_pending(session)
            limiter_database = rate_limiter.engine.url
            try:
                digest = hmac.new(
                    rate_limiter._rate_limit_hash_key(),
                    b"login:testclient",
                    hashlib.sha256,
                ).hexdigest()
                with rate_limiter.engine.connect() as connection:
                    bucket = connection.execute(
                        select(RateLimitBucketDB.request_count, RateLimitBucketDB.window_start)
                        .where(RateLimitBucketDB.bucket_key == digest)
                    ).first()
                bucket_state = ("missing" if bucket is None else
                                f"count={bucket.request_count}, window_start={bucket.window_start}")
            except Exception as exc:
                bucket_state = f"unavailable ({type(exc).__name__})"
            self.fail(
                f"Expected /login HTTP 303 -> /setup; actual status={login.status_code}, "
                f"location={login.headers.get('location')!r}, "
                f"retry_after={login.headers.get('retry-after')!r}, "
                f"response_type={login.headers.get('content-type')!r}, "
                f"configured={main.LOCAL_ADMIN_CONFIGURED}, "
                f"bootstrap_hash_set={bool(main.LOCAL_ADMIN_BOOTSTRAP_HASH)}, "
                f"bootstrap_pending={bootstrap_pending}, local_admin_exists={local_admin_exists}, "
                f"rate_db_dialect={limiter_database.get_backend_name()}, "
                f"rate_db_name={limiter_database.database!r}, rate_bucket={bucket_state}"
            )
        start = self.client.get("/setup")
        self.assertEqual(start.status_code, 200)
        fields = {
            "csrf_token": self.csrf(start), "setup_token": "invalid" * 7,
            "email": "newadmin@example.org",
            "password": "another correct horse battery",
            "confirm_password": "another correct horse battery",
        }
        bad = self.client.post("/setup", data=fields)
        self.assertEqual(bad.status_code, 400)
        with self.Session() as db:
            self.assertIsNone(db.get(LocalAdminDB, 1))
        fields["csrf_token"] = self.csrf(bad)
        fields["setup_token"] = self.token
        ok = self.client.post("/setup", data=fields)
        self.assertEqual(ok.status_code, 303, ok.text)
        self.assertEqual(ok.headers.get("location"), "/admin/system")
        with self.Session() as db:
            admin = db.get(LocalAdminDB, 1)
            self.assertEqual(admin.email, "newadmin@example.org")
            self.assertNotEqual(admin.password_hash, fields["password"])
        self.assertEqual(self.client.get("/setup").headers.get("location"), "/login")
        # A second unauthenticated browser cannot reuse the bootstrap token,
        # even if it supplies the original (now invalidated) form fields.
        replay_client = TestClient(main.app, base_url="https://app.example.org",
                                   follow_redirects=False)
        try:
            self.assertEqual(replay_client.post("/setup", data=fields).status_code, 404)
        finally:
            replay_client.close()
        with self.Session() as session:
            self.assertEqual(session.get(LocalAdminDB, 1).email, "newadmin@example.org")

    def test_login_rate_limit_enforces_ten_requests(self):
        for _ in range(10):
            response = self.client.get("/login")
            self.assertEqual((response.status_code, response.headers.get("location")),
                             (303, "/setup"))
        blocked = self.client.get("/login")
        self.assertEqual(blocked.status_code, 429)
        self.assertIsNone(blocked.headers.get("location"))
        self.assertEqual(blocked.json(), {"detail": "Too many requests"})
        self.assertGreaterEqual(int(blocked.headers["retry-after"]), 1)
        self.assertLessEqual(int(blocked.headers["retry-after"]), 300)
        # Rate limiting /login must not disable the secure setup endpoint.
        self.assertEqual(self.client.get("/setup").status_code, 200)

    def test_login_rate_limit_fails_closed_on_database_error(self):
        # A separate, deliberately uninitialized database makes the real
        # middleware's SQL insert fail without mocking out request protection.
        inaccessible_engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        self.addCleanup(inaccessible_engine.dispose)
        with patch.object(rate_limiter, "engine", inaccessible_engine):
            response = self.client.get("/login")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.headers.get("retry-after"), "5")
        self.assertEqual(response.json(), {
            "detail": "Request protection is temporarily unavailable"
        })
        restored = self.client.get("/login")
        self.assertEqual((restored.status_code, restored.headers.get("location")),
                         (303, "/setup"))

    def test_login_rate_limit_state_is_isolated_across_databases(self):
        def count(bind):
            with bind.connect() as connection:
                return connection.execute(
                    select(RateLimitBucketDB.request_count)
                ).scalar_one_or_none()

        self.assertIsNone(count(self.engine))
        for _ in range(10):
            self.assertEqual(self.client.get("/login").status_code, 303)
        self.assertEqual(count(self.engine), 10)

        another_engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        self.addCleanup(another_engine.dispose)
        RateLimitBucketDB.__table__.create(another_engine)
        with patch.object(rate_limiter, "engine", another_engine):
            response = self.client.get("/login")
            self.assertEqual((response.status_code, response.headers.get("location")),
                             (303, "/setup"))
            self.assertEqual(count(another_engine), 1)
        self.assertEqual(count(self.engine), 10)
        self.assertEqual(self.client.get("/login").status_code, 429)

    def test_existing_database_admin_blocks_second_bootstrap(self):
        with self.Session() as session:
            session.add(LocalAdminDB(
                id=1, email="existing@example.org",
                password_hash=hash_local_admin_password("another correct horse battery"),
            ))
            session.commit()
        with self.Session() as session:
            self.assertFalse(main._web_admin_setup_pending(session))
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        denied = self.client.get("/setup")
        self.assertEqual((denied.status_code, denied.headers.get("location")),
                         (303, "/login"))
        retry = self.client.post("/setup", data={
            "setup_token": self.token,
            "email": "newadmin@example.org",
            "password": "another correct horse battery",
            "confirm_password": "another correct horse battery",
        })
        self.assertEqual(retry.status_code, 404)
        with self.Session() as session:
            self.assertEqual(session.get(LocalAdminDB, 1).email, "existing@example.org")

    def test_local_admin_keeps_administration_without_personal_user_role(self):
        # A local recovery administrator does not receive User automatically.
        # Prior legacy admin landing-page expectations are intentionally retired.
        with patch.object(main, "LOCAL_ADMIN_CONFIGURED", True):
            login = self.client.get("/login")
            self.assertEqual(login.status_code, 200)
            result = self.client.post("/login", data={
                "csrf_token": self.csrf(login),
                "email": "admin@example.org",
                "password": "correct horse battery staple",
            })
            self.assertEqual(result.status_code, 303)
            redirect = self.client.get("/")
            self.assertEqual(redirect.status_code, 303)
            self.assertEqual(redirect.headers["location"], "/admin/system")
            self.assertEqual(self.client.get("/user").status_code, 403)
            response = self.client.get("/admin/system")
            self.assertEqual(response.status_code, 200)
            self.assertIn('data-mail-setup-required="false"', response.text)

    def test_public_liveness_and_dependency_readiness(self):
        self.assertEqual(self.client.get("/livez").json()["status"], "alive")
        with tempfile.TemporaryDirectory() as directory:
            signatures = Path(directory) / "signatures"
            assets = Path(directory) / "assets"
            signatures.mkdir()
            assets.mkdir()
            store = SimpleNamespace(signatures_root=signatures, assets_root=assets)
            with patch.object(main, "SessionLocal", self.Session), patch.object(
                    main, "signature_file_store", store):
                ready = self.client.get("/readyz")
                self.assertEqual(ready.status_code, 200, ready.text)
                self.assertEqual(ready.json()["status"], "ready")
                assets.rmdir()
                missing = self.client.get("/readyz")
                self.assertEqual(missing.status_code, 503)
                self.assertEqual(missing.json()["status"], "not_ready")

    def test_manual_adapter_check_protected_and_truthful(self):
        self.assertEqual(self.client.post("/api/admin/mail-adapter-check").status_code, 403)
        with patch.object(main, "LOCAL_ADMIN_CONFIGURED", True):
            response = self.client.get("/login")
            token = self.csrf(response)
            result = self.client.post("/login", data={
                "csrf_token": token, "email": "admin@example.org",
                "password": "correct horse battery staple",
            })
            self.assertEqual(result.status_code, 303)
            csrf = re.search(r'data-csrf-token="([^"]+)"', self.client.get("/admin/system").text).group(1)
            saved = self.client.put("/api/admin/mail-adapter-setup", json={
                "mail_server": "rspamd", "monitoring_enabled": False,
                "monitoring_interval": 60, "controller_url": "http://10.35.12.29:11334"
            }, headers={"X-CSRF-Token": csrf})
            self.assertEqual(saved.status_code, 200, saved.text)
            with patch.object(main, "SessionLocal", self.Session), patch(
                    "core.monitor_scheduler.probe", return_value={
                        "status": "configured", "detail": "Both OpenSigWeave symbols are registered"
                    }) as checked:
                result = self.client.post("/api/admin/mail-adapter-check",
                                          headers={"X-CSRF-Token": csrf})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["last_monitor_status"], "configured")
            self.assertIsNotNone(result.json()["last_monitored_at"])
            checked.assert_called_once()


    def _login_and_configure_for_activity(self):
        start = self.client.get("/setup")
        fields = {
            "csrf_token": self.csrf(start), "setup_token": self.token,
            "email": "newadmin@example.org",
            "password": "another correct horse battery",
            "confirm_password": "another correct horse battery",
        }
        self.assertEqual(self.client.post("/setup", data=fields).status_code, 303)
        response = self.client.get("/admin/system")
        csrf = re.search(r'data-csrf-token="([^"]+)"', response.text).group(1)
        payload = {
            "mail_server": "rspamd", "monitoring_enabled": False,
            "monitoring_interval": 300, "controller_url": "",
            "engine_url": "https://app.example.org/api/v1/engine/signatures/",
        }
        saved = self.client.put("/api/admin/mail-adapter-setup",
                                json=payload, headers={"X-CSRF-Token": csrf})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertFalse(saved.json()["setup_completed"])
        return csrf, payload

    def test_mailcow_validation_is_structured_and_redacts_values(self):
        csrf, payload = self._login_and_configure_for_activity()
        path = "/api/admin/mail-adapter-setup"
        payload.update(mail_server="mailcow_rspamd", bootstrap={"root": "/opt/../bad"},
                       engine_url="https://user:never-reflect@engine.example.org",
                       controller_url="http://rspamd:11334", monitoring_interval=15, monitoring_enabled=True)
        self.assertEqual(self.client.put(path, json=payload).json()["code"], "csrf_failed")
        def save():
            return self.client.put(path, json=payload, headers={"X-CSRF-Token": csrf})
        bad = save()
        self.assertEqual(bad.status_code, 422)
        self.assertNotIn("never-reflect", bad.text)
        self.assertEqual({e["field"] for e in bad.json()["errors"]},
                         {"bootstrap.root", "monitoring_interval", "controller_url", "engine_url"})
        payload.update(engine_url="", bootstrap={}, controller_url="", monitoring_interval=300)
        self.assertEqual([e["code"] for e in save().json()["errors"]], ["required", "required"])
        payload.update(engine_url="https://app.example.org", bootstrap={"root": "/opt/mailcow/"},
                       monitoring_enabled=False, controller_url="http://invalid-host", monitoring_interval=1)
        with patch("scripts.adapter_distribution.download", side_effect=AssertionError("network on PUT")):
            saved = save()
            self.assertEqual(saved.status_code, 200)
            self.assertEqual(saved.json()["bootstrap"]["root"], "/opt/mailcow")
            self.assertEqual(saved.json()["host_report"]["status"], "not_reported")
            self.assertEqual(saved.json()["controller_url"], "")
            self.assertEqual(saved.json()["monitoring_interval"], 300)
        with patch.object(self.Session.class_, "commit", side_effect=main.SQLAlchemyError("never-reflect")):
            result = save()
            self.assertEqual(result.status_code, 503)
            self.assertNotIn("never-reflect", result.text)
            self.assertEqual(result.json()["code"], "database_error")
            self.assertRegex(result.json()["correlation_id"], "^[0-9a-f]{32}$")

    def test_unsafe_stored_urls_never_reach_the_browser(self):
        self._login_and_configure_for_activity()
        with self.Session() as db:
            row = db.get(SystemSetupDB, 1)
            row.engine_url = row.controller_url = "https://user:never-reflect@engine.example.org"
            db.commit()
        data = self.client.get("/api/admin/mail-adapter-setup")
        self.assertEqual(data.status_code, 200)
        self.assertNotIn("never-reflect", data.text)
        self.assertEqual(data.json()["review_fields"], ["engine_url", "controller_url"])

    def test_legacy_partial_identity_preserves_host_settings_only(self):
        csrf, payload = self._login_and_configure_for_activity()
        path = "/api/admin/mail-adapter-setup"
        with self.Session() as db:
            row = db.get(SystemSetupDB, 1)
            row.mail_server = payload["mail_server"] = "mailcow_rspamd"
            row.adapter_bootstrap = {"root": "/opt/existing/", "version": "legacy",
                                     "publisher_key_id": "untrusted", "action": "update",
                                     "policy_sync_interval_seconds": 60}
            db.commit()
        for _ in range(2):
            data = self.client.put(path, json=payload, headers={"X-CSRF-Token": csrf}).json()
            self.assertEqual(data["bootstrap"]["root"], "/opt/existing")
            self.assertEqual(data["bootstrap"]["policy_sync_interval_seconds"], 60)
            self.assertNotIn("action", data["bootstrap"])
            self.assertNotIn("publisher_key_id", data["bootstrap"])
        with self.Session() as db:
            self.assertNotIn("untrusted", str(db.get(SystemSetupDB, 1).adapter_bootstrap))

    def test_only_successful_authenticated_engine_call_verifies_setup(self):
        from core.mail_activity import reset_activity_cache
        reset_activity_cache()
        csrf, payload = self._login_and_configure_for_activity()
        with patch.object(main, "SessionLocal", self.Session), patch.object(
                main, "resolve_signature_engine", new_callable=AsyncMock) as resolver:
            resolver.return_value = SimpleNamespace(
                to_payload=lambda: {"html": "", "inject_on_replies": False})
            endpoint = "/api/v1/engine/signatures/sender@example.org"
            bad = self.client.get(endpoint, headers={"X-Engine-Key": "wrong"})
            self.assertEqual(bad.status_code, 401)
            self.assertEqual(self.client.get("/api/admin/mail-adapter-setup").json()
                             ["connection_status"], "Unverified")
            good = self.client.get(endpoint, headers={"X-Engine-Key": main.ENGINE_API_KEY})
            self.assertEqual(good.status_code, 200, good.text)
        verified = self.client.get("/api/admin/mail-adapter-setup").json()
        self.assertTrue(verified["setup_completed"])
        self.assertFalse(verified["smtp_verified"])
        self.assertEqual(verified["verification_scope"], "authenticated-engine-request-only")
        self.assertEqual(verified["connection_status"], "Active")
        self.assertIsNotNone(verified["last_authenticated_at"])
        with self.Session() as reopened:
            self.assertTrue(reopened.get(SystemSetupDB, 1).setup_completed)
        self.assertEqual(self.client.get("/admin/system").status_code, 200)

        payload["monitoring_enabled"] = True
        payload["controller_url"] = "http://10.35.12.29:11334"
        updated = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                  headers={"X-CSRF-Token": csrf})
        self.assertTrue(updated.json()["setup_completed"])
        payload["engine_url"] = "https://other.example.org/api/v1/engine/signatures/"
        updated = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                  headers={"X-CSRF-Token": csrf})
        self.assertFalse(updated.json()["setup_completed"])
        self.assertEqual(updated.json()["connection_status"], "Unverified")
        self.assertEqual(updated.json()["last_authenticated_at"], None)

    def test_failure_policy_choices_persist_and_legacy_api_clients_preserve_selection(self):
        csrf, payload = self._login_and_configure_for_activity()
        self.assertEqual(self.client.get("/api/admin/mail-adapter-setup").json()
                         ["failure_policy"], "enabled")
        payload["failure_policy"] = "disabled"
        saved = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                headers={"X-CSRF-Token": csrf})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()["failure_policy"], "disabled")
        self.assertEqual(self.client.get("/api/admin/mail-adapter-setup").json()
                         ["failure_policy"], "disabled")
        payload.pop("failure_policy")
        old_client = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                     headers={"X-CSRF-Token": csrf})
        self.assertEqual(old_client.status_code, 200)
        self.assertEqual(old_client.json()["failure_policy"], "disabled")
        payload["failure_policy"] = "strict"
        invalid = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                  headers={"X-CSRF-Token": csrf})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.client.get("/api/admin/mail-adapter-setup").json()
                         ["failure_policy"], "disabled")

    def test_remote_https_endpoint_validation_and_advanced_status(self):
        csrf, payload = self._login_and_configure_for_activity()
        payload["engine_url"] = "http://remote.example.org/api/v1/engine/signatures/"
        invalid = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                  headers={"X-CSRF-Token": csrf})
        self.assertEqual(invalid.status_code, 422)
        payload["engine_url"] = "https://remote.example.org"
        valid = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                headers={"X-CSRF-Token": csrf})
        self.assertEqual(valid.status_code, 200, valid.text)
        self.assertEqual(valid.json()["engine_url"],
                         "https://remote.example.org/api/v1/engine/signatures/")
        from datetime import datetime, timezone
        from main import _public_system_settings
        with self.Session() as db:
            row = db.get(SystemSetupDB, 1)
            row.monitoring_enabled = True
            row.last_monitor_status = "unknown"
            row.last_monitored_at = datetime.now(timezone.utc)
            self.assertEqual(_public_system_settings(row)["connection_status"], "Unverified")
            row.last_monitor_status = "missing"
            self.assertEqual(_public_system_settings(row)["connection_status"], "Error")
            row.monitoring_enabled = False
            self.assertEqual(_public_system_settings(row)["connection_status"], "Unverified")

    def test_websocket_reconnect_replays_authorized_status_snapshot(self):
        self._login_and_configure_for_activity()
        # Starlette's TestClient constructs ws://testserver internally and
        # therefore cannot automatically attach the Secure __Host- cookie.
        # Supply the already-issued cookie to emulate a same-origin WSS browser.
        session_cookie_name = os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session")
        session_cookie = self.client.cookies.get(session_cookie_name)
        self.assertTrue(session_cookie)
        with patch.object(main, "SessionLocal", self.Session):
            for _ in range(2):
                with self.client.websocket_connect("/ws/portal", headers={
                        "Origin": "https://app.example.org",
                        "Host": "app.example.org",
                        "Cookie": f"{session_cookie_name}={session_cookie}"}) as socket:
                    hello = socket.receive_json()
                    self.assertEqual(hello["type"], "ready")
                    self.assertTrue(hello["status_available"])
                    socket.send_json({"type": "subscribe-status"})
                    snapshot = socket.receive_json()
                    self.assertEqual(snapshot["type"], "system-status")
                    self.assertEqual(snapshot["data"]["mail_adapter"]["connection_status"],
                                     "Unverified")

    def test_monitoring_preferences_require_admin(self):
        self.assertEqual(self.client.get("/api/admin/mail-adapter-setup").status_code, 403)

    def test_web_admin_can_configure_adapter_in_system(self):
        start = self.client.get("/setup")
        fields = {
            "csrf_token": self.csrf(start), "setup_token": self.token,
            "email": "newadmin@example.org",
            "password": "another correct horse battery",
            "confirm_password": "another correct horse battery",
        }
        self.assertEqual(self.client.post("/setup", data=fields).status_code, 303)
        redirect = self.client.get("/")
        self.assertEqual(redirect.status_code, 303)
        self.assertEqual(redirect.headers["location"], "/admin/system")
        response = self.client.get("/admin/system")
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertIn('data-mail-setup-required="true"', response.text)
        match = re.search(r'data-csrf-token="([^"]+)"', response.text)
        self.assertIsNotNone(match)
        csrf = match.group(1)
        payload = {
            "mail_server": "mailcow_rspamd",
            "monitoring_enabled": True, "monitoring_interval": 60,
            "controller_url": "http://10.35.12.29:11334",
        }
        saved = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                headers={"X-CSRF-Token": csrf})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertFalse(saved.json()["setup_completed"])
        self.assertTrue(saved.json()["instructions"]["supported"])
        with self.Session() as db:
            row = db.get(SystemSetupDB, 1)
            self.assertTrue(row.monitoring_enabled)
            self.assertEqual(row.monitoring_interval, 60)

        payload["controller_url"] = "http://8.8.8.8:11334"
        invalid = self.client.put("/api/admin/mail-adapter-setup", json=payload,
                                  headers={"X-CSRF-Token": csrf})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.client.get("/api/admin/mail-adapter-setup").json()
                         ["controller_url"], "http://10.35.12.29:11334")


if __name__ == "__main__":
    unittest.main()
