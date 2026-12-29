"""Regression coverage for portal sessions and stale-tab navigation."""
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
import asyncio
from unittest.mock import Mock

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")

import main

ROOT = Path(__file__).resolve().parents[1]


class PortalSessionTests(unittest.TestCase):
    def test_expired_session_is_unauthorized(self):
        with self.assertRaises(main.HTTPException) as error:
            main.portal_session_status(SimpleNamespace(session={}))
        self.assertEqual(error.exception.status_code, 401)

    def test_portal_role_is_required(self):
        request = SimpleNamespace(session={"user": {
            "email": "user@example.org", "groups": [],
        }})
        with self.assertRaises(main.HTTPException) as error:
            main.portal_session_status(request)
        self.assertEqual(error.exception.status_code, 403)

    def test_authenticated_portal_user_gets_non_cacheable_status(self):
        import time
        now = int(time.time())
        for role in ("signature_user", "administrator", "auditor"):
            with self.subTest(role=role):
                group = ("signature-users" if role == "signature_user" else
                         "signature-admins" if role == "administrator" else None)
                request = SimpleNamespace(session={"user": {
                    "email": "user@example.org", "groups": [group] if group else [],
                    "auth_source": "oidc", "auth_provider_id": "idp-one",
                    "oidc_groups": ["Engineering"], "idp_roles": [role],
                    "issued_at": now, "auth_expires_at": now + 1800,
                }})
                response = main.portal_session_status(request)
                self.assertEqual(response.status_code, 204)
                self.assertEqual(response.headers["cache-control"], "no-store, private")

    def test_canonical_paths_and_legacy_query_links(self):
        def request(path, query, groups):
            return SimpleNamespace(
                url=SimpleNamespace(path=path), method="GET",
                query_params=query,
                session={"user": {"email": "operator@example.org", "groups": groups,
                                  "auth_source": "local"}},
            )

        for query, expected in (
            ({}, "/admin/system"),
            ({"view": "personal"}, "/admin/system"),
            ({"view": "admin", "section": "signatures"}, "/admin/signatures"),
            ({"view": "admin", "section": "imports"}, "/admin/import-export"),
            ({"view": "admin", "section": "scheduling"}, "/admin/rules"),
        ):
            with self.subTest(query=query):
                response = asyncio.run(main.read_root(
                    request("/", query, ["signature-admins"]), db=Mock()))
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers["location"], expected)

        # A local user without an administrator role receives a rendered 403
        # error page. An unknown section for an administrator raises 404.
        denied = asyncio.run(main.read_root(
            request("/admin/signatures", {}, ["signature-users"]), db=Mock(),
            section="signatures",
        ))
        self.assertEqual(denied.status_code, 403)
        with self.assertRaises(main.HTTPException) as error:
            asyncio.run(main.read_root(
                request("/admin/unknown", {}, ["signature-admins"]), db=Mock(),
                section="unknown",
            ))
        self.assertEqual(error.exception.status_code, 404)

    def test_websocket_origin_and_authentication_contract(self):
        def fake(origin, host="signature.example.test"):
            return SimpleNamespace(headers={"origin": origin, "host": host})
        self.assertTrue(main._portal_websocket_same_origin(
            fake("https://signature.example.test")))
        self.assertTrue(main._portal_websocket_same_origin(
            fake("http://localhost:8085", "localhost:8085")))
        for origin in ("", "null", "https://evil.example.test",
                       "https://signature.example.test.evil.test",
                       "https://signature.example.test:8443",
                       "https://signature.example.test/path"):
            with self.subTest(origin=origin):
                self.assertFalse(main._portal_websocket_same_origin(fake(origin)))

        source = (ROOT / "src/main.py").read_text(encoding="utf-8")
        self.assertIn('@app.websocket("/ws/portal")', source)
        self.assertIn("require_portal_user(websocket)", source)
        self.assertIn('if not _portal_websocket_same_origin(websocket)', source)
        self.assertIn("can_system = has_permission(ws_roles, AccessCapability.SYSTEM_STATUS)", source)
        self.assertNotIn('is_admin = "signature-admins" in user.get("groups", [])', source)
        self.assertIn("and can_system:", source)

    def test_websocket_origin_uses_only_trusted_forwarded_authority(self):
        origin = "https://app.example.org:45123"
        rewritten_host = "app.example.org:8443"

        def fake(state=None, forwarded_header=None, scheme="wss"):
            headers = {"origin": origin, "host": rewritten_host}
            if forwarded_header is not None:
                headers["x-forwarded-host"] = forwarded_header
            return SimpleNamespace(headers=headers, scope={"scheme": scheme, "state": state or {}})

        normalized_default_port = SimpleNamespace(
            headers={"origin": "https://app.example.org", "host": "APP.EXAMPLE.ORG.:443"},
            scope={"scheme": "wss", "state": {}},
        )
        self.assertTrue(main._portal_websocket_same_origin(normalized_default_port))
        self.assertFalse(main._portal_websocket_same_origin(fake()))
        self.assertFalse(main._portal_websocket_same_origin(
            fake(forwarded_header=origin.removeprefix("https://"))))
        self.assertTrue(main._portal_websocket_same_origin(fake({
            "trusted_forwarded_host": origin.removeprefix("https://"),
        })))
        self.assertFalse(main._portal_websocket_same_origin(fake({
            "trusted_forwarded_host": "evil.example.org:45123",
        })))
        self.assertFalse(main._portal_websocket_same_origin(fake({
            "trusted_forwarded_host": origin.removeprefix("https://"),
        }, scheme="ws")))

    def test_realtime_status_and_backup_avoid_browser_polling(self):
        portal = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        template = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        self.assertIn('new WebSocket(scheme + "//" + window.location.host + "/ws/portal")', portal)
        self.assertIn('send("subscribe-status")', portal)
        self.assertIn('send("subscribe-backups")', portal)
        self.assertIn('portalRealtime.refreshStatus()', portal)
        self.assertIn('applyStatus(data)', portal)
        self.assertIn('message.type === "heartbeat"', portal)
        self.assertIn('void checkPortalSession(true).finally', portal)
        self.assertIn('get statusFreshness()', portal)
        self.assertIn('return this.statusClock - this.statusConfirmedAt <= 60000 ? "Current" : "Stale";', portal)
        self.assertNotIn('setInterval(', portal)
        self.assertEqual(portal.count('fetch("/api/admin/system-status"'), 1)
        self.assertIn('if (this.statusRequestPending) return false;', portal)
        self.assertIn('Live via WebSocket', template)
        self.assertIn('osw-system-status-freshness', template)
        proxy_docs = (ROOT / "docs/API.md").read_text(encoding="utf-8")
        self.assertIn("proxy_http_version 1.1", proxy_docs)
        self.assertIn("proxy_set_header Host $http_host", proxy_docs)
        self.assertIn("proxy_set_header Connection", proxy_docs)
        self.assertIn("proxy_read_timeout 75s", proxy_docs)
        self.assertIn('portalTabData.register("backups", this, "fetchAll")', portal)
        self.assertIn('"osw-live-backups": ["backups"]', portal)
        self.assertNotIn('@osw-live-backups.window="fetchAll()"', template)

    def test_inactive_admin_panels_do_not_eagerly_fetch(self):
        portal = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        template = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        for section, manager, method in (
            ("identity-providers", "identityProviderManager", "fetchAll"),
            ("domains", "domainManager", "fetchDomains"),
            ("signatures", "signatureManager", "fetchAll"),
            ("signature-groups", "signatureGroupManager", "fetchAll"),
            ("rules", "ruleManager", "fetchAll"),
            ("branding", "brandingManager", "fetchSettings"),
            ("backups", "backupManager", "fetchAll"),
            ("system", "systemStatusManager", "loadAdapterSettings"),
        ):
            with self.subTest(section=section):
                if section == "system":
                    self.assertIn('portalTabData.register("system", this,', portal)
                    self.assertIn('readOnlySystemStatus', portal)
                else:
                    self.assertIn(
                        f'portalTabData.register("{section}", this, "{method}")', portal)
                self.assertIn(f'x-data="{manager}"', template)
                self.assertNotIn(f'x-data="{manager}" x-init=', template)
        self.assertIn('if (window.location.pathname === "/user") void ensurePersonalEditor()', portal)

    def test_navigation_and_api_failures_check_session(self):
        portal = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        template = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        self.assertIn('originalFetch("/api/session/status"', portal)
        self.assertIn('window.location.replace("/login")', portal)
        self.assertIn("async setAdminTab(section)", portal)
        self.assertIn("async openPersonal()", portal)
        self.assertIn("async openAdmin()", portal)
        self.assertIn('window.addEventListener("popstate", async', portal)
        self.assertIn('response.status === 401 || response.status === 403', portal)
        self.assertIn('void checkPortalSession(true)', portal)
        self.assertIn('portalSessionCheckInFlight', portal)
        self.assertIn('portalSessionCheckIntervalMs', portal)
        self.assertNotIn('await checkPortalSession()', portal)
        self.assertIn('window.location.reload()', portal)
        # Cache-busting versions change with fixes; the security check must
        # assert the guarded script is loaded, not a specific release string.
        self.assertIn('<script src="/static/js/portal.js?v=', template)


if __name__ == "__main__":
    unittest.main()
