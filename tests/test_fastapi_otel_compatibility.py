"""Early regression for FastAPI and OpenTelemetry ASGI API compatibility.

FastAPI 0.165.0 calls get_logger with positional version/schema. The
OpenTelemetry API 1.46.0 removed that calling convention, so HTTP handlers
fail before entering application code.
"""
import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry import _logs


class FastAPITelemetryCompatibilityTests(unittest.TestCase):
    def test_fastapi_logger_call_shape_remains_supported(self):
        logger = _logs.get_logger(
            "fastapi", "0.165.0", schema_url="https://opentelemetry.io/schemas/1.39.0"
        )
        self.assertIsNotNone(logger)

    def test_real_testclient_request_is_not_blocked_by_telemetry(self):
        app = FastAPI()

        @app.get("/health")
        def health():
            return {"status": "ok"}

        with TestClient(app) as client:
            response = client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})


if __name__ == "__main__":
    unittest.main()
