"""Public setup errors. Never reflect Pydantic input, context or unknown keys."""
import logging
import uuid

from fastapi.exception_handlers import request_validation_exception_handler
from sqlalchemy.exc import SQLAlchemyError
from starlette.responses import JSONResponse

PATH = "/api/admin/mail-adapter-setup"
PATHS = {PATH, "/api/admin/mail-adapter-command"}
MESSAGES = {
    "mail_server": "Choose a supported mail server.",
    "failure_policy": "Choose Enabled or Disabled for Failure Policy.",
    "engine_url": "Enter an HTTPS Engine address without credentials, query or fragment. Use the site root or /api/v1/engine/signatures/.",
    "monitoring_interval": "Enter a check interval of 30 to 3600 whole seconds.",
    "monitoring_enabled": "Choose whether to enable monitoring.",
    "controller_url": "Use a private numeric HTTP(S) controller address without credentials or a path, or clear the optional field.",
    "bootstrap.root": "Enter an absolute Mailcow directory without spaces, traversal or special characters; leave blank for /opt/mailcow.",
    "bootstrap.policy_sync_interval_seconds": "Enter a policy refresh interval of 30 to 3600 whole seconds.",
    "bootstrap.adapter_settings": "Review the adapter options. Both MIME size limits must be set, and output must be at least input. Use unique exact sender mailboxes.",
    "bootstrap.adapter_settings.inline_images": "Choose external or CID inline images.",
    "bootstrap.adapter_settings.max_response_size": "Enter a response limit of 1024 to 8388608 bytes.",
    "bootstrap.adapter_settings.timeout": "Enter a timeout from 0.5 to 15 seconds.",
    "bootstrap.adapter_settings.max_message_size_mib": "Enter an input limit of 1 to 100 MiB.",
    "bootstrap.adapter_settings.max_output_size_mib": "Enter an output limit of 1 to 125 MiB, at least the input limit.",
    "bootstrap.adapter_settings.system_mail_senders": "Enter unique exact lowercase sender addresses, at most 64.",
    "bootstrap": "Review the Mailcow settings. Reload outdated forms; the Engine owns the source target.",
    "action": "Choose a supported administrative command.",
    "config_revision": "Reload the saved configuration.",
    "source_commit": "Reload the current Engine target.",
    "content_sha256": "Reload the current Engine target.",
    "reset_adapter_status": "Review the host binding reset.",
    "body": "Send a valid settings object. Reload the page if the form is outdated.",
}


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


def error(code, message, status, **extra):
    reference = extra.get("correlation_id") or uuid.uuid4().hex
    public_code = PUBLIC_CODES.get(code, "OSW-SYS-002")
    logging.getLogger(__name__).warning("Adapter request rejected: code=%s reference=%s status=%d",
                                       public_code, reference, status)
    return JSONResponse({"code": code, "error_code": public_code, "detail": message,
                         **extra, "correlation_id": reference}, status_code=status,
                        headers={"Cache-Control": "no-store, private"})


def invalid(errors):
    return error("invalid_settings", " ".join(item["message"] for item in errors),
                 422, errors=errors)


def field_error(field, code="invalid", message=None):
    return {"field": field, "code": code, "message": message or MESSAGES[field]}


async def validation(request, exc):
    if request.url.path not in PATHS:
        return await request_validation_exception_handler(request, exc)
    errors = []
    for item in exc.errors():
        name = ".".join(map(str, item["loc"][1:]))
        if name not in MESSAGES:
            name = ("bootstrap.adapter_settings.system_mail_senders" if name.startswith("bootstrap.adapter_settings.system_mail_senders.")
                    else "bootstrap.adapter_settings" if name.startswith("bootstrap.adapter_settings.")
                    else "bootstrap" if name.startswith("bootstrap.") else "body")
        problem = field_error(name, "required" if item["type"] == "missing" else "invalid")
        if problem not in errors:
            errors.append(problem)
    return invalid(errors)


def unexpected(exc):
    reference = uuid.uuid4().hex
    logging.getLogger(__name__).error("Adapter setup %s (%s)", reference, type(exc).__name__)
    database = isinstance(exc, SQLAlchemyError)
    message = "Database unavailable." if database else "Server error."
    return error("database_error" if database else "internal_error",
                 f"{message} Reload to check the saved settings. Reference {reference}.",
                 503 if database else 500, correlation_id=reference)
