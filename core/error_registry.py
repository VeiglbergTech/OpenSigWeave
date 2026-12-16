"""Stable error identifiers for HTTP operations; never log request data."""
import logging
import uuid

PUBLIC_CODES = {
    "invalid_settings": "OSW-ADP-001",
    "configuration_changed": "OSW-ADP-002",
    "command_unavailable": "OSW-ADP-003",
    "target_changed": "OSW-ADP-004",
    "https_required": "OSW-ADP-005",
    "command_integrity": "OSW-ADP-006",
    "forbidden": "OSW-AUTH-001",
    "csrf_failed": "OSW-AUTH-002",
    "session_expired": "OSW-AUTH-003",
    "session_unavailable": "OSW-AUTH-004",
    "database_error": "OSW-SYS-001",
    "internal_error": "OSW-SYS-002",
}

HTTP_CODES = {
    400: "OSW-REQ-001", 401: "OSW-AUTH-003", 403: "OSW-AUTH-001",
    404: "OSW-REQ-002", 405: "OSW-REQ-003", 409: "OSW-REQ-004",
    413: "OSW-REQ-005", 415: "OSW-REQ-006", 422: "OSW-REQ-007",
    429: "OSW-REQ-008", 502: "OSW-SYS-003", 503: "OSW-SYS-001",
    504: "OSW-SYS-004",
}


def http_error_code(status):
    return HTTP_CODES.get(status, "OSW-SYS-002" if status >= 500 else "OSW-REQ-001")


class ApiErrorReferenceMiddleware:
    """Add diagnostic headers without consuming or changing existing API bodies."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            return await self.app(scope, receive, send)

        async def send_with_reference(message):
            if message["type"] == "http.response.start" and message["status"] >= 400:
                headers = list(message.get("headers", []))
                names = {name.lower() for name, _ in headers}
                if b"x-osw-error-code" not in names and b"x-osw-correlation-id" not in names:
                    code = http_error_code(message["status"])
                    reference = uuid.uuid4().hex
                    headers.extend([
                        (b"x-osw-error-code", code.encode("ascii")),
                        (b"x-osw-correlation-id", reference.encode("ascii")),
                    ])
                    logging.getLogger(__name__).warning(
                        "API request failed: code=%s reference=%s status=%d",
                        code, reference, message["status"],
                    )
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_reference)
