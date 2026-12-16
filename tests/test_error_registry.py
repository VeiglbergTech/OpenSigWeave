import unittest

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from core.error_registry import ApiErrorReferenceMiddleware, HTTP_CODES, http_error_code
from core.adapter_setup_errors import error


class ErrorRegistryTests(unittest.TestCase):
    def test_api_reference_preserves_response_and_redacts_logs(self):
        app = FastAPI()
        app.add_middleware(ApiErrorReferenceMiddleware)

        @app.get("/api/fail")
        def fail():
            raise HTTPException(409, "existing detail")

        @app.get("/api/adapter")
        def adapter():
            return error("target_changed", "Review target.", 409)

        @app.get("/outside")
        def outside():
            raise HTTPException(404)

        client = TestClient(app)
        with self.assertLogs("core.error_registry", level="WARNING") as logs:
            response = client.get("/api/fail?secret=do-not-log")
        self.assertEqual(response.json(), {"detail": "existing detail"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.headers["x-osw-error-code"], "OSW-REQ-004")
        reference = response.headers["x-osw-correlation-id"]
        self.assertRegex(reference, r"^[a-f0-9]{32}$")
        self.assertIn(reference, logs.output[0])
        self.assertNotIn("do-not-log", logs.output[0])
        self.assertNotIn("existing detail", logs.output[0])
        specific = client.get("/api/adapter")
        self.assertEqual(specific.headers["x-osw-error-code"], "OSW-ADP-004")
        self.assertEqual(specific.headers["x-osw-correlation-id"], specific.json()["correlation_id"])
        self.assertNotIn("x-osw-error-code", client.get("/outside").headers)

    def test_status_mapping(self):
        self.assertEqual(len(set(HTTP_CODES.values())), len(HTTP_CODES))
        self.assertEqual(http_error_code(500), "OSW-SYS-002")
        self.assertEqual(http_error_code(418), "OSW-REQ-001")
