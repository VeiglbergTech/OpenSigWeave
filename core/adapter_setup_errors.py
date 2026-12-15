"""Public setup errors. Never reflect Pydantic input, context or unknown keys."""
import logging
import uuid

from fastapi.exception_handlers import request_validation_exception_handler
from sqlalchemy.exc import SQLAlchemyError
from starlette.responses import JSONResponse

PATH = "/api/admin/mail-adapter-setup"
MESSAGES = {
    "mail_server": "Choose a supported mail server.",
    "failure_policy": "Choose Enabled or Disabled for Failure Policy.",
    "engine_url": "Enter an HTTPS Engine address without credentials, query or fragment. Use the site root or /api/v1/engine/signatures/.",
    "monitoring_interval": "Enter a check interval of 30 to 3600 whole seconds.",
    "monitoring_enabled": "Choose whether to enable monitoring.",
    "controller_url": "Use a private numeric HTTP(S) controller address without credentials or a path, or clear the optional field.",
    "bootstrap.root": "Enter an absolute Mailcow directory without spaces, traversal or special characters.",
    "bootstrap.action": "Choose automatic detection, install or update.",
    "bootstrap.adopt_unmanaged": "Choose whether to adopt a manual installation.",
    "bootstrap.switch_channel": "Choose whether to allow a channel change.",
    "bootstrap": "Review the Mailcow options. Adoption requires Auto or Install. Reload outdated forms to use automatic release selection.",
    "reset_adapter_status": "Review the host binding reset.",
    "body": "Send a valid settings object. Reload the page if the form is outdated.",
}


def error(code, message, status, **extra):
    return JSONResponse({"code": code, "detail": message, **extra}, status_code=status,
                        headers={"Cache-Control": "no-store, private"})


def invalid(errors):
    return error("invalid_settings", " ".join(item["message"] for item in errors),
                 422, errors=errors)


def field_error(field, code="invalid", message=None):
    return {"field": field, "code": code, "message": message or MESSAGES[field]}


async def validation(request, exc):
    if request.url.path != PATH:
        return await request_validation_exception_handler(request, exc)
    errors = []
    for item in exc.errors():
        name = ".".join(map(str, item["loc"][1:]))
        if name not in MESSAGES:
            name = "bootstrap" if name.startswith("bootstrap.") else "body"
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
