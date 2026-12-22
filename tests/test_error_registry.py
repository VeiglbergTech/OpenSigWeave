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


    def test_domain_and_engine_codes_are_registered_and_unique(self):
        from core.error_registry import DOMAIN_ERRORS, ENGINE_CODES, ALL_CODES, PUBLIC_CODES, EXTERNAL_CODES
        self.assertFalse(set(DOMAIN_ERRORS) & (set(PUBLIC_CODES.values()) | set(HTTP_CODES.values()) | EXTERNAL_CODES))
        self.assertTrue(set(ENGINE_CODES.values()) <= ALL_CODES)
        self.assertTrue(all(__import__("re").fullmatch(r"OSW-[A-Z]+-[0-9]{3}", code) for code in ALL_CODES))

    def test_explicit_code_and_invalid_reference(self):
        from core.error_registry import diagnostic_headers
        app = FastAPI()
        app.add_middleware(ApiErrorReferenceMiddleware)

        @app.get("/domains/fail")
        def fail():
            raise HTTPException(404, "Domain not found", headers={
                **diagnostic_headers("OSW-DOM-002"),
                "X-OSW-Correlation-ID": "secret-reference",
            })

        with self.assertLogs("core.error_registry", level="WARNING") as logs:
            response = TestClient(app).get("/domains/fail")
        self.assertEqual(response.json(), {"detail": "Domain not found"})
        self.assertEqual(response.headers["x-osw-error-code"], "OSW-DOM-002")
        self.assertRegex(response.headers["x-osw-correlation-id"], r"^[a-f0-9]{32}$")
        self.assertIn(response.headers["x-osw-correlation-id"], logs.output[0])
        self.assertNotIn("secret-reference", logs.output[0])

    def test_unexpected_api_failure_does_not_expose_exception(self):
        from sqlalchemy.exc import SQLAlchemyError
        app = FastAPI()
        app.add_middleware(ApiErrorReferenceMiddleware)

        @app.get("/api/fail/{kind}")
        def fail(kind: str):
            if kind == "db":
                raise SQLAlchemyError("secret-database-url")
            raise RuntimeError("secret-runtime-value")

        client = TestClient(app)
        for kind, code in (("db", "OSW-DB-001"), ("other", "OSW-SYS-002")):
            with self.assertLogs("core.error_registry", level="WARNING") as logs:
                response = client.get("/api/fail/" + kind)
            self.assertEqual(response.status_code, 500)
            self.assertEqual(response.text, "Internal Server Error")
            self.assertEqual(response.headers["x-osw-error-code"], code)
            self.assertIn(response.headers["x-osw-correlation-id"], logs.output[0])
            self.assertNotIn("secret-", " ".join(logs.output))
            self.assertIn("no-store", response.headers["cache-control"])
            self.assertEqual(response.headers["x-content-type-options"], "nosniff")

    def test_adapter_replaces_untrusted_reference(self):
        with self.assertLogs("core.adapter_setup_errors", level="WARNING") as logs:
            response = error("target_changed", "Review target.", 409, correlation_id="secret-value")
        self.assertRegex(response.headers["x-osw-correlation-id"], r"^[a-f0-9]{32}$")
        self.assertNotIn("secret-value", str(response.body) + " ".join(logs.output))


    def test_browser_registry_matches_server_registry(self):
        import json
        import re
        from pathlib import Path
        from core.error_registry import ALL_CODES
        source = (Path(__file__).resolve().parents[1] / "static/js/portal.js").read_text()
        match = re.search(r"const OSW_KNOWN_CODES = new Set\((\[[^\n]+\])\);", source)
        self.assertIsNotNone(match)
        self.assertEqual(set(json.loads(match.group(1))), ALL_CODES)

    def test_engine_lifecycle_recovery_code_is_registered_and_documented(self):
        from pathlib import Path
        from core.error_registry import ALL_CODES, EXTERNAL_CODES
        code = "OSW-LIF-001"
        docs = (Path(__file__).resolve().parents[1] / "docs/ERROR_CODES.md").read_text()
        self.assertIn(code, ALL_CODES)
        self.assertIn(code, EXTERNAL_CODES)
        self.assertEqual(sum(line.startswith(f"| {code} |") for line in docs.splitlines()), 1)
