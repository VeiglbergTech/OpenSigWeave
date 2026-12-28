"""Stable error identifiers for HTTP operations; never log request data."""
import logging
import uuid
import re

from sqlalchemy.exc import SQLAlchemyError
from starlette.responses import PlainTextResponse

PUBLIC_CODES = {
    "invalid_settings": "OSW-ADP-001",
    "configuration_changed": "OSW-ADP-002",
    "command_unavailable": "OSW-ADP-003",
    "target_changed": "OSW-ADP-004",
    "https_required": "OSW-ADP-005",
    "command_integrity": "OSW-ADP-006",
    "missing_configuration": "OSW-ADP-018",
    "host_binding": "OSW-ADP-019",
    "channel_mismatch": "OSW-ADP-020",
    "manifest_unavailable": "OSW-ADP-021",
    "channel_unavailable": "OSW-ADP-022",
    "credential_unavailable": "OSW-ADP-023",
    "integrity_review": "OSW-ADP-024",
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


# Explicit assignments are append-only. Descriptions contain no request data.
DOMAIN_ERRORS = {
    "OSW-AUTH-005": ("A valid account email is required", (401,)),
    "OSW-AUTH-006": ("Personal signature access required", (403,)),
    "OSW-AUTH-007": ("Portal role required", (403,)),
    "OSW-AUTH-008": ("Administrative capability required", (403,)),
    "OSW-AUTH-009": ("Section access denied", (403,)),
    "OSW-DOM-001": ("Invalid domain name", (422,)),
    "OSW-DOM-002": ("Domain not found", (404,)),
    "OSW-DOM-003": ("Managed domain not found", (404,)),
    "OSW-DOM-004": ("One or more domains do not exist", (422,)),
    "OSW-BST-007": ("Browser administrator setup requires HTTPS", (403,)),
    "OSW-BST-008": ("Setup unavailable", (404,)),
    "OSW-BST-009": ("Setup already completed", (409,)),
    "OSW-ADP-008": ("Verified release identity unavailable", (503,)),
    "OSW-ADP-009": ("Adapter source inventory unavailable", (503,)),
    "OSW-ADP-010": ("Mailcow configuration incomplete or invalid", (409,)),
    "OSW-ADP-011": ("Invalid adapter status report", (422,)),
    "OSW-ADP-012": ("Mailcow adapter not configured", (409,)),
    "OSW-ADP-013": ("Adapter report rejected; review configuration and host clock", (409,)),
    "OSW-ADP-014": ("Configure a mail adapter before checking it", (409,)),
    "OSW-ADP-015": ("Could not complete the adapter check", (503,)),
    "OSW-ADP-016": ("Invalid authenticated adapter context", (400,)),
    "OSW-ADP-025": ("Adapter registration failed or token invalid", (401, 403, 422)),
    "OSW-ADP-026": ("Registration token expired or already consumed", (409, 410)),
    "OSW-ADP-027": ("Adapter credential invalid or revoked", (401,)),
    "OSW-ADP-028": ("Remote adapter credential revocation could not be confirmed", ()),
    "OSW-IDP-001": ("Identity provider not found", (404, 422)),
    "OSW-IDP-002": ("Authentication provider not found", (422,)),
    "OSW-IDP-003": ("An existing identity provider is required", (422,)),
    "OSW-IDP-004": ("Authentik group suggestions are unavailable; enter the exact OIDC group claim manually", (502,)),
    "OSW-IDP-005": ("OIDC provider/group mapping already exists", (409,)),
    "OSW-IDP-006": ("Provider group mapping limit reached (640)", (422,)),
    "OSW-IDP-007": ("OIDC provider/group mapping conflict", (409,)),
    "OSW-IDP-008": ("OIDC mapping not found", (404,)),
    "OSW-IDP-009": ("Provisioning group already exists", (409,)),
    "OSW-IDP-010": ("Provider provisioning group limit reached (128)", (422,)),
    "OSW-IDP-011": ("Provisioning group conflict", (409,)),
    "OSW-IDP-012": ("Provisioning group not found", (404,)),
    "OSW-IDP-013": ("Identity provider already exists", (409,)),
    "OSW-IDP-014": ("Provider type cannot be changed; create a new provider instead.", (422,)),
    "OSW-IDP-015": ("Connection test failed. Check settings and application logs.", (422,)),
    "OSW-IDP-016": ("Unassign this provider from all domains before deleting it.", (409,)),
    "OSW-USR-001": ("Invalid search or pagination", (422,)),
    "OSW-USR-002": ("Invalid source filter", (422,)),
    "OSW-USR-003": ("Invalid email address", (422,)),
    "OSW-DB-002": ("No overrides removed; database transaction failed.", (500,)),
    "OSW-BKP-001": ("Backup location not found", (404,)),
    "OSW-BKP-002": ("A backup location with this name already exists", (409,)),
    "OSW-BKP-003": ("Backup location already exists", (409,)),
    "OSW-BKP-004": ("Location cannot change during a backup", (409,)),
    "OSW-BKP-005": ("Destination cannot change while retained archives exist", (409,)),
    "OSW-BKP-006": ("Location is referenced by backup rules", (409,)),
    "OSW-BKP-007": ("Location has an active backup", (409,)),
    "OSW-BKP-008": ("Location contains retained backup archives", (409,)),
    "OSW-BKP-009": ("Backup rule not found", (404,)),
    "OSW-BKP-010": ("Cannot change a backup rule during its execution", (409,)),
    "OSW-BKP-011": ("A backup rule with this name already exists", (409,)),
    "OSW-BKP-012": ("Backup rule already exists", (409,)),
    "OSW-BKP-013": ("History limit must be between 1 and 500", (422,)),
    "OSW-BKP-014": ("History page must be positive", (422,)),
    "OSW-BKP-015": ("History page size must be between 1 and 100", (422,)),
    "OSW-BKP-016": ("Invalid history ordering", (422,)),
    "OSW-BKP-017": ("Invalid history status", (422,)),
    "OSW-BKP-018": ("Invalid backup rule ID", (422,)),
    "OSW-BKP-019": ("Backup run not found", (404,)),
    "OSW-BKP-020": ("Backup archive not found", (404,)),
    "OSW-BKP-021": ("Encrypted archive is unavailable", (503,)),
    "OSW-BRD-001": ("Bundled branding image is not configured", (404,)),
    "OSW-BRD-002": ("Application name must contain printable characters", (422,)),
    "OSW-BRD-003": ("Brand color must be a six-digit hex color", (422,)),
    "OSW-BRD-004": ("Choose either a logo upload or reset", (422,)),
    "OSW-BRD-005": ("Choose either a dark-mode logo upload or reset", (422,)),
    "OSW-BRD-006": ("Choose either a favicon upload or reset", (422,)),
    "OSW-IMP-001": ("Import contains administrator-only components", (403,)),
    "OSW-IMP-002": ("Import archive must use application/zip", (415,)),
    "OSW-EXP-001": ("Export contains administrator-only components", (403,)),
    "OSW-SIG-001": ("Signature image not found", (404,)),
    "OSW-SIG-002": ("Personal signature overrides are disabled for this domain", (403,)),
    "OSW-SIG-003": ("Your personal signature has been disabled by an administrator", (403,)),
    "OSW-SIG-004": ("Signature not found", (404,)),
    "OSW-SIG-005": ("Signature version not found", (404,)),
    "OSW-SIG-006": ("Signature version asset unavailable", (503,)),
    "OSW-SIG-007": ("Group signature version is unavailable", (503,)),
    "OSW-SIG-008": ("Group signature asset unavailable", (503,)),
    "OSW-SIG-009": ("Signature version metadata is missing", (503,)),
    "OSW-SIG-010": ("Signature asset unavailable", (503,)),
    "OSW-SIG-011": ("Invalid signature template", (422,)),
    "OSW-SIG-012": ("Group not found", (404,)),
    "OSW-SIG-013": ("No eligible signature for this group and domain", (404,)),
    "OSW-SIG-014": ("Invalid group slug", (422,)),
    "OSW-SIG-015": ("Group slug already exists", (409,)),
    "OSW-SIG-016": ("Signature is already a member", (409,)),
    "OSW-SIG-017": ("Path and payload signature IDs must match", (422,)),
    "OSW-SIG-018": ("Group membership not found", (404,)),
    "OSW-SIG-019": ("Group is referenced by a rule; update the rule first", (409,)),
    "OSW-SIG-020": ("Group is referenced by a schedule; update the schedule first", (409,)),
    "OSW-SIG-021": ("A signature with this name already exists", (400, 422)),
    "OSW-RULE-001": ("Schedule start must include a timezone", (422,)),
    "OSW-RULE-002": ("Schedule end must include a timezone", (422,)),
    "OSW-RULE-003": ("Schedule end must be after start", (422,)),
    "OSW-RULE-004": ("Schedule domain not found", (404,)),
    "OSW-RULE-005": ("SIGNATURE schedules require signature_id only", (422,)),
    "OSW-RULE-006": ("Active target signature not found", (422,)),
    "OSW-RULE-007": ("GROUP schedules require group_id only", (422,)),
    "OSW-RULE-008": ("Active target group not found", (422,)),
    "OSW-RULE-009": ("All-domain schedules require a globally scoped target", (422,)),
    "OSW-RULE-010": ("Scheduled target is not assigned to the selected domain", (422,)),
    "OSW-RULE-011": ("Schedule name must not be blank", (422,)),
    "OSW-RULE-012": ("Schedule not found", (404,)),
    "OSW-RULE-013": ("A time window is required", (422,)),
    "OSW-RULE-014": ("NONE rules cannot target a signature or group", (422,)),
    "OSW-RULE-015": ("Only one time window is allowed", (422,)),
    "OSW-RULE-016": ("Invalid time window", (422,)),
    "OSW-RULE-017": ("Time window must use ordered timezone-aware dates", (422,)),
    "OSW-RULE-018": ("GROUP rules require group_id only", (422,)),
    "OSW-RULE-019": ("SIGNATURE rules require signature_id only", (422,)),
    "OSW-RULE-020": ("Inactive signatures cannot be rule targets", (422,)),
    "OSW-RULE-021": ("Rule not found", (404,)),
    "OSW-ENG-001": ("Unauthorized Engine Request", (401,)),
    "OSW-ENG-002": ("Unsupported inline image mode", (400,)),
    "OSW-ENG-003": ("Unsupported domain image capability", (400,)),
    "OSW-MIME-001": ("Invalid Stalwart hook JSON", (400,)),
    "OSW-MIME-002": ("Invalid Stalwart hook payload", (400,)),
    "OSW-MIME-003": ("Only Stalwart DATA-stage requests are supported", (400,)),
    "OSW-MIME-004": ("Missing Stalwart envelope sender", (400,)),
    "OSW-MIME-005": ("Missing Stalwart envelope sender address", (400,)),
    "OSW-MIME-006": ("Missing Stalwart message", (400,)),
    "OSW-MIME-007": ("Invalid Stalwart message structure", (400,)),
    "OSW-AUTH-010": ("Unauthorized Stalwart hook request", (401,)),
    "OSW-ENG-004": ("invalid stored rule", (500,)),
    "OSW-ENG-005": ("group signature version metadata missing", (503,)),
    "OSW-ENG-006": ("identity provider unavailable", (503,)),
    "OSW-ENG-007": ("provisioning denied", (503,)),
    "OSW-ENG-008": ("rotation contention", (503,)),
    "OSW-ENG-009": ("database pool exhausted", (503,)),
    "OSW-ENG-010": ("inline image asset unavailable", (503,)),
    "OSW-ENG-011": ("inline image limit", (422,)),
    "OSW-ENG-012": ("unmanaged inline image", (422,)),
    "OSW-ENG-013": ("invalid inline image", (422,)),
    "OSW-WS-001": ("Realtime system status snapshot unavailable", ()),
    "OSW-DB-001": ("Unhandled database operation failed", (500,)),
    "OSW-ADP-017": ("Engine adapter authentication rejected", (401,)),
    "OSW-DB-003": ("Browser session revocation failed", (503,)),
    "OSW-REQ-009": ("Legacy backup endpoint retired", (410,)),
}

ENGINE_CODES = {
    "SIGNATURE_VERSION_METADATA_MISSING": "OSW-SIG-009",
    "SIGNATURE_ASSET_UNAVAILABLE": "OSW-SIG-010",
    "INVALID_STORED_RULE": "OSW-ENG-004",
    "GROUP_SIGNATURE_VERSION_METADATA_MISSING": "OSW-ENG-005",
    "GROUP_SIGNATURE_ASSET_UNAVAILABLE": "OSW-SIG-008",
    "INVALID_TEMPLATE": "OSW-SIG-011",
    "IDENTITY_PROVIDER_UNAVAILABLE": "OSW-ENG-006",
    "PROVISIONING_DENIED": "OSW-ENG-007",
    "ROTATION_CONTENTION": "OSW-ENG-008",
    "DATABASE_POOL_EXHAUSTED": "OSW-ENG-009",
    "INLINE_IMAGE_ASSET_UNAVAILABLE": "OSW-ENG-010",
    "INLINE_IMAGE_LIMIT": "OSW-ENG-011",
    "UNMANAGED_INLINE_IMAGE": "OSW-ENG-012",
    "INVALID_INLINE_IMAGE": "OSW-ENG-013",
}

# Existing client/host codes are registered here without changing their meaning.
EXTERNAL_CODES = {
    "OSW-ADP-007", "OSW-ADP-029", "OSW-ADP-030", "OSW-ADP-031", "OSW-ADP-032", "OSW-ADP-033",
    "OSW-NET-001", "OSW-NET-002",
    "OSW-UI-001", "OSW-UI-002", "OSW-WS-002",
    "OSW-BST-001", "OSW-BST-002", "OSW-BST-003",
    "OSW-BST-004", "OSW-BST-005", "OSW-BST-006",
    "OSW-RSP-001", "OSW-RSP-002", "OSW-RSP-003", "OSW-RSP-004",
    "OSW-SNP-001", "OSW-SNP-002", "OSW-SNP-003",
    "OSW-SNP-004", "OSW-SNP-005", "OSW-SNP-006",
}
SERVER_CODES = frozenset(PUBLIC_CODES.values()) | frozenset(HTTP_CODES.values()) | frozenset(DOMAIN_ERRORS)
ALL_CODES = SERVER_CODES | EXTERNAL_CODES
REFERENCE_PATTERN = re.compile(r"[a-f0-9]{32}")


def diagnostic_headers(code):
    """Attach an explicitly registered code; the middleware supplies the reference."""
    if code not in SERVER_CODES:
        raise ValueError("Unregistered diagnostic error code")
    return {"X-OSW-Error-Code": code}


def valid_reference(value):
    return isinstance(value, str) and REFERENCE_PATTERN.fullmatch(value) is not None


def new_reference():
    return uuid.uuid4().hex


def _safe_header(headers, name):
    values = [value for key, value in headers if key.lower() == name]
    if len(values) != 1:
        return None
    try:
        return values[0].decode("ascii")
    except UnicodeDecodeError:
        return None


class ApiErrorReferenceMiddleware:
    """Preserve handled API bodies and correlate failures without logging request data."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        api = path.startswith(("/api/", "/domains/"))
        if not api and path not in {"/login", "/setup", "/logout", "/login/stay-signed-in"} and not (path.startswith("/auth/") and path.endswith("/backchannel-logout")):
            return await self.app(scope, receive, send)
        started = False

        async def send_with_reference(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                if message["status"] >= 400:
                    headers = list(message.get("headers", []))
                    code = _safe_header(headers, b"x-osw-error-code")
                    reference = _safe_header(headers, b"x-osw-correlation-id")
                    if code not in SERVER_CODES:
                        code = http_error_code(message["status"])
                        reference = None
                    if not valid_reference(reference):
                        reference = new_reference()
                        logging.getLogger(__name__).warning(
                            "API request failed: code=%s reference=%s status=%d",
                            code, reference, message["status"],
                        )
                    headers = [(key, value) for key, value in headers
                               if key.lower() not in {b"x-osw-error-code", b"x-osw-correlation-id"}]
                    headers.extend([
                        (b"x-osw-error-code", code.encode("ascii")),
                        (b"x-osw-correlation-id", reference.encode("ascii")),
                    ])
                    message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_reference)
        except Exception as exc:
            # Never substitute a second response after a streaming response started.
            # Non-API HTML retains its normal error handling.
            if started or not api:
                raise
            code = "OSW-DB-001" if isinstance(exc, SQLAlchemyError) else "OSW-SYS-002"
            response = PlainTextResponse("Internal Server Error", status_code=500, headers={
                **diagnostic_headers(code),
                "Cache-Control": "no-store, private",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Permitted-Cross-Domain-Policies": "none",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            })
            await response(scope, receive, send_with_reference)
