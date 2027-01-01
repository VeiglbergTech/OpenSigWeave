"""Trusted forwarded authority handling for HTTPS proxy deployments."""
import asyncio
import unittest

from core.trusted_proxy import TrustedProxyHeadersMiddleware


class TrustedProxyHeaderTests(unittest.TestCase):
    def run_middleware(self, scope, trusted="127.0.0.1/32"):
        captured = {}

        async def app(received_scope, receive, send):
            captured.update(received_scope)

        async def receive():
            return {"type": "websocket.disconnect", "code": 1000}

        async def send(message):
            pass

        asyncio.run(TrustedProxyHeadersMiddleware(app, trusted_hosts=trusted)(scope, receive, send))
        return captured

    @staticmethod
    def websocket_scope(client, headers, scheme="ws"):
        return {
            "type": "websocket",
            "client": client,
            "scheme": scheme,
            "headers": [(name.encode("ascii"), value.encode("latin1")) for name, value in headers],
        }

    def test_trusted_proxy_host_and_scheme_are_normalized_before_routes(self):
        scope = self.websocket_scope(("127.0.0.1", 49100), [
            ("host", "portal.internal:8443"),
            ("origin", "https://portal.example.test"),
            ("x-forwarded-host", "portal.example.test"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-for", "198.51.100.20"),
        ])

        result = self.run_middleware(scope)
        self.assertIn((b"host", b"portal.example.test"), result["headers"])
        self.assertEqual(result["state"]["trusted_forwarded_host"], "portal.example.test")
        self.assertEqual(result["state"]["upstream_host"], "portal.internal:8443")
        self.assertEqual(result["scheme"], "wss")
        self.assertEqual(result["client"], ("198.51.100.20", 0))

    def test_untrusted_or_ambiguous_forwarded_host_is_ignored(self):
        untrusted = self.run_middleware(self.websocket_scope(("198.51.100.8", 49100), [
            ("host", "portal.internal:8443"),
            ("x-forwarded-host", "portal.example.test"),
            ("x-forwarded-proto", "https"),
        ]))
        self.assertIn((b"host", b"portal.internal:8443"), untrusted["headers"])
        self.assertNotIn("trusted_forwarded_host", untrusted.get("state", {}))
        self.assertEqual(untrusted["scheme"], "ws")

        ambiguous = self.run_middleware(self.websocket_scope(("127.0.0.1", 49100), [
            ("host", "portal.internal:8443"),
            ("x-forwarded-host", "portal.example.test"),
            ("x-forwarded-host", "evil.example.test"),
        ]))
        self.assertIn((b"host", b"portal.internal:8443"), ambiguous["headers"])
        self.assertEqual(ambiguous["state"]["trusted_forwarded_host"], "")


if __name__ == "__main__":
    unittest.main()
