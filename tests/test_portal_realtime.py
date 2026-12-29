"""Realtime event bus, WebSocket scope and no-browser-poll regression tests."""
import asyncio
import os
import threading
import time
import unittest
from unittest.mock import patch

from core.portal_realtime import PortalRealtimeHub


class PortalRealtimeTests(unittest.TestCase):
    def test_change_events_delivered_from_another_thread_and_unsubscribe(self):
        async def exercise():
            hub = PortalRealtimeHub()
            subscription = hub.subscribe()
            worker = threading.Thread(target=lambda: hub.publish("/api/admin/signatures"), daemon=True)
            worker.start()
            worker.join(timeout=2)
            event = await asyncio.wait_for(subscription.get(), timeout=1)
            self.assertEqual(event, {
                "type": "resource-changed", "path": "/api/admin/signatures"
            })
            hub.unsubscribe(subscription)
            hub.publish("/api/admin/signature-groups")
            await asyncio.sleep(0)
            self.assertTrue(subscription.empty())
        asyncio.run(exercise())

    def test_pending_events_are_bounded(self):
        async def exercise():
            hub = PortalRealtimeHub()
            subscription = hub.subscribe()
            for i in range(60):
                hub.enqueue(subscription, {"type": "resource-changed", "path": f"/api/admin/{i}"})
            self.assertEqual(subscription.qsize(), 32)
            self.assertEqual(subscription.get_nowait()["path"], "/api/admin/28")
            hub.unsubscribe(subscription)
        asyncio.run(exercise())

    def test_invalid_non_absolute_change_is_not_broadcast(self):
        async def exercise():
            hub = PortalRealtimeHub()
            subscription = hub.subscribe()
            hub.publish("api/admin/signatures")
            await asyncio.sleep(0)
            self.assertTrue(subscription.empty())
            hub.unsubscribe(subscription)
        asyncio.run(exercise())

    def test_unchanged_status_stream_sends_a_keepalive_heartbeat(self):
        # Importing main needs the same non-secret placeholders as the other
        # application tests. Keep this route-level test independent of the
        # synchronous TestClient WebSocket transport.
        os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
        os.environ.setdefault("ENGINE_API_KEY", "test-engine-key-with-more-than-thirty-two-characters")
        os.environ.setdefault("APP_ALLOWED_HOSTS", "app.example.org")
        os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
        if not os.environ.get("LOCAL_ADMIN_PASSWORD_HASH"):
            from auth_config import hash_local_admin_password
            os.environ["LOCAL_ADMIN_PASSWORD_HASH"] = hash_local_admin_password("test-password-only-local")

        import main
        from starlette.websockets import WebSocketDisconnect

        class FakeWebSocket:
            headers = {"origin": "https://app.example.org", "host": "app.example.org"}

            def __init__(self):
                self.frames = []
                self.status_sent_at = None
                self.heartbeat_sent_at = None
                self.disconnect = asyncio.Event()
                self.subscribed = False

            async def accept(self):
                pass

            async def send_json(self, frame):
                self.frames.append(frame)
                if frame.get("type") == "system-status":
                    self.status_sent_at = time.monotonic()
                if frame.get("type") == "heartbeat":
                    self.heartbeat_sent_at = time.monotonic()
                    self.disconnect.set()
                await asyncio.sleep(0)

            async def receive_json(self):
                if not self.subscribed:
                    self.subscribed = True
                    return {"type": "subscribe-status"}
                try:
                    await asyncio.wait_for(self.disconnect.wait(), timeout=0.1)
                except asyncio.TimeoutError:
                    raise WebSocketDisconnect(code=1000)
                raise WebSocketDisconnect(code=1000)

            async def close(self, code=1000):
                self.close_code = code

        async def exercise():
            hub = PortalRealtimeHub()
            websocket = FakeWebSocket()
            user = {"email": "admin@example.org", "groups": ["signature-admins"], "auth_source": "local"}
            status = {"status": "healthy", "checked_at": "2026-12-29T00:00:00+00:00"}

            async def inline_to_thread(function, *args, **kwargs):
                return function(*args, **kwargs)

            with patch.object(main, "portal_realtime_hub", hub), \
                 patch.object(main, "PORTAL_REALTIME_SAMPLE_INTERVAL_SECONDS", 0.05), \
                 patch.object(main.asyncio, "to_thread", inline_to_thread), \
                 patch.object(main, "_portal_websocket_same_origin", return_value=True), \
                 patch.object(main, "require_portal_user", return_value=user), \
                 patch.object(main, "roles_from_session", return_value={main.AccessRole.ADMINISTRATOR}), \
                 patch.object(main, "has_permission", return_value=True), \
                 patch.object(main, "session_identity_is_active", return_value=True), \
                 patch.object(main, "_portal_status_for_stream", return_value=status):
                await main.portal_realtime_socket(websocket)
            return websocket

        websocket = asyncio.run(exercise())
        frames = websocket.frames
        self.assertIn("system-status", [frame["type"] for frame in frames])
        self.assertIn("heartbeat", [frame["type"] for frame in frames])
        heartbeat = next(frame for frame in frames if frame["type"] == "heartbeat")
        self.assertEqual(heartbeat["status_checked_at"], "2026-12-29T00:00:00+00:00")
        self.assertEqual(main.PORTAL_REALTIME_SAMPLE_INTERVAL_SECONDS, 20)
        self.assertGreaterEqual(websocket.heartbeat_sent_at - websocket.status_sent_at, 0.04)

    def test_websocket_authentication_failure_closes_before_accept(self):
        os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
        os.environ.setdefault("ENGINE_API_KEY", "test-engine-key-with-more-than-thirty-two-characters")
        os.environ.setdefault("APP_ALLOWED_HOSTS", "app.example.org")
        os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
        if not os.environ.get("LOCAL_ADMIN_PASSWORD_HASH"):
            from auth_config import hash_local_admin_password
            os.environ["LOCAL_ADMIN_PASSWORD_HASH"] = hash_local_admin_password("test-password-only-local")

        import main
        from fastapi import HTTPException

        class FakeWebSocket:
            headers = {"origin": "https://app.example.org", "host": "app.example.org"}

            def __init__(self):
                self.accepted = False
                self.close_code = None

            async def accept(self):
                self.accepted = True

            async def close(self, code=1000):
                self.close_code = code

        async def exercise():
            websocket = FakeWebSocket()
            with patch.object(main, "_portal_websocket_same_origin", return_value=True), \
                 patch.object(main, "require_portal_user", side_effect=HTTPException(status_code=401)):
                await main.portal_realtime_socket(websocket)
            return websocket

        websocket = asyncio.run(exercise())
        self.assertFalse(websocket.accepted)
        self.assertEqual(websocket.close_code, 1008)

    def test_preaccept_rejection_logs_are_sanitized_and_classified(self):
        os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
        os.environ.setdefault("ENGINE_API_KEY", "test-engine-key-with-more-than-thirty-two-characters")
        os.environ.setdefault("APP_ALLOWED_HOSTS", "app.example.org")
        os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
        if not os.environ.get("LOCAL_ADMIN_PASSWORD_HASH"):
            from auth_config import hash_local_admin_password
            os.environ["LOCAL_ADMIN_PASSWORD_HASH"] = hash_local_admin_password("test-password-only-local")

        import main
        from fastapi import HTTPException

        class FakeWebSocket:
            scope = {"scheme": "wss", "state": {}}

            def __init__(self, origin="https://app.example.org"):
                self.headers = {
                    "origin": origin,
                    "host": "app.example.org",
                    "cookie": "opaque-session-cookie-value",
                }
                self.accepted = False
                self.close_code = None

            async def accept(self):
                self.accepted = True

            async def close(self, code=1000):
                self.close_code = code

        async def exercise_origin_rejection():
            websocket = FakeWebSocket(
                "https://operator:origin-secret@app.example.org/private?token=origin-token",
            )
            await main.portal_realtime_socket(websocket)
            return websocket

        with self.assertLogs(main.logger, level="WARNING") as captured:
            rejected = asyncio.run(exercise_origin_rejection())
        diagnostic = "\n".join(captured.output)
        self.assertFalse(rejected.accepted)
        self.assertEqual(rejected.close_code, 1008)
        self.assertIn("reason=origin_check_failed", diagnostic)
        self.assertIn("origin_authority_valid=False", diagnostic)
        self.assertIn("origin_matches_effective_host=False", diagnostic)
        self.assertIn("trusted_forwarded_authority_present=False", diagnostic)
        self.assertIn("cookie_present=True", diagnostic)
        for secret in ("operator", "origin-secret", "private", "origin-token", "opaque-session-cookie-value"):
            self.assertNotIn(secret, diagnostic)

        async def exercise_auth_rejection():
            websocket = FakeWebSocket()
            with patch.object(main, "require_portal_user",
                              side_effect=HTTPException(status_code=401, detail="private auth detail")):
                await main.portal_realtime_socket(websocket)
            return websocket

        with self.assertLogs(main.logger, level="WARNING") as captured:
            rejected = asyncio.run(exercise_auth_rejection())
        diagnostic = "\n".join(captured.output)
        self.assertEqual(rejected.close_code, 1008)
        self.assertIn("reason=portal_session_rejected", diagnostic)
        self.assertIn("status=401", diagnostic)
        self.assertNotIn("private auth detail", diagnostic)


if __name__ == "__main__":
    unittest.main()
