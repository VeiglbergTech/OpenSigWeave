import os
import asyncio
import logging
import ipaddress
from anyio import to_thread
import uuid
import json
import hmac
import hashlib
import secrets
import re
from datetime import datetime, timezone
from dataclasses import replace
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from fastapi import FastAPI, Depends, HTTPException, Request, Header, Response, WebSocket, WebSocketDisconnect
from fastapi.params import Header as HeaderParameter
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, text
from sqlalchemy.exc import SQLAlchemyError, TimeoutError as DatabasePoolTimeout
from sqlalchemy.orm import Session
from pydantic import BaseModel, ConfigDict, Field, model_validator, field_validator
from typing import List, Optional, Literal

from dotenv import load_dotenv
from core.oidc_logout import correlation_hash, validate_logout_token, revoke_logout_event
from core.pending_browser_auth import (
    start_pending_authentication, consume_pending_authentication, safe_return_path,
)
from core.browser_session import (
    BrowserSessionMiddleware, MAX_SESSION_SECONDS, SESSION_DURATIONS,
    read_browser_settings, read_provider_session_policy, session_policy_for_user,
    finish_browser_login, browser_session_allowed,
    browser_session_record_valid, revoke_browser_session, constrain_issued_sessions,
)
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.gzip import GZipMiddleware
from core.static_assets import static_asset_revision
from starlette.responses import JSONResponse
from authlib.integrations.starlette_client import OAuth
from jinja2 import TemplateError
from markupsafe import Markup

load_dotenv()

# Database infrastructure is isolated from the application models and routes.
from database import get_db, SessionLocal
from models import DomainDB, UserOverrideDB, SignatureDB, SignatureDomainDB, SignatureVersionDB, SignatureRuleDB, SignatureRuleConditionDB, IdentityCacheDB, SignatureGroupDB, SignatureGroupDomainDB, SignatureGroupMemberDB, GroupSelectionStateDB, SignatureScheduleDB, BrandingSettingsDB
from rate_limiter import RateLimitMiddleware

from signature_renderer import render_signature_template, prepare_group_placeholders, strip_group_placeholders, validate_signature_template, SignatureTemplateValidationError
from identity.providers.authentik import AuthentikAttributeProvider
from identity.providers.base import IdentityProviderUnavailable
from identity.attributes import IdentityAttributes
from core.domain_fallbacks import validate_fallback_values
from identity.registry import IdentityProviderRegistry, ProviderConfigError
from models import (IdentityProviderDB, SystemSetupDB, LocalAdminDB, OIDCGroupRoleMappingDB, IdPProvisioningGroupDB, IdPBrowserSessionPolicyDB, BrowserSessionDB, PendingBrowserAuthenticationDB)
from core.adapter_monitor import MAIL_SERVERS, validate_controller_url
from fastapi.exceptions import RequestValidationError
from core import adapter_setup_errors as setup_errors
from core.adapter_management import (HostSettings, CommandRequest, host_settings,
                                     legacy_summary, command_options, command_blocker_code, install_command, local_command)
from core.adapter_release_selection import engine_identity, resolve_release
from core.adapter_runtime import RuntimeReport, desired_config, managed_adapter_settings, is_runtime_record, receive_runtime, summarize_runtime, unique_fields
from core.adapter_status import AdapterStatusReport, receive as receive_adapter_status
from core.operations_diagnostics import adapter_evidence, desired_policy_evidence, unknown_policy_evidence
from core.monitor_scheduler import start as start_mail_adapter_monitor, stop as stop_mail_adapter_monitor, check_once as check_mail_adapter_now
from core.group_selection_repository import get_group_preview_signature
from core.slug import slugify
from core import provider_slugs
from core.engine_contract import (
    SignatureEngineError,
    SignatureEngineRequest,
    SignatureEngineResult,
    normalize_engine_request,
)
from core.engine_service import SignatureEngineService
from core.access_control import (
    Role as AccessRole, Capability as AccessCapability, allowed as access_allowed,
    role_from_session, roles_from_session, has_permission,
    session_is_active, session_identity_is_active,
    managed_login_still_authorized, SESSION_TTL_SECONDS,
)
from core.oidc_role_mapping import (
    resolve_provider_roles, valid_oidc_groups, browser_role_groups_for_roles,
    ROLE_PRECEDENCE, ROLE_LABELS, ASSIGNABLE_ROLES,
)
from core.provisioning import authorized_for_mail_signature
from core.adapter_contract import (
    AdapterCapabilities,
    AdapterOutcome,
    Capability,
    MessageKind,
    prepare_adapter_context,
)
from core.cid_assets import build_cid_payload
from core.support_alert_status import read_support_alert_status
from core.portal_realtime import portal_realtime_hub
from core.mail_activity import connection_label, record_verified_adapter_activity, reset_activity_cache
from core.branding import (
    DEFAULT_APP_COLOR,
    DEFAULT_APP_NAME,
    branding_context,
    decode_branding_data_url,
    BUILTIN_LOGO_PATH,
    BUILTIN_FAVICON_PATH,
)
from signature_catalog import DuplicateSignatureNameError, SignatureNotFoundError, SignatureVersionNotFoundError, add_signature_version, create_signature, restore_signature_version, update_signature
from signature_storage import SignatureFileStore, SignatureStorageError, MAX_SIGNATURE_IMAGE_BYTES, DEFAULT_SIGNATURE_IMAGE_BYTES
from signature_deletion import (
    inspect_signature_deletion, delete_signature_with_cleanup,
    reconcile_staged_signature_deletes,
)
from signature_image_import import import_image_from_url, SignatureImageImportError
from admin_export import AdminExportError, build_admin_export, MAX_EXPORT_BYTES
from admin_import import AdminImportError, inspect_admin_import, apply_admin_import
from backup_engine import acquire_backup_gate, release_backup_gate
from backup_locations import (
    BackupLocationError, apply_location, ensure_local_directory,
    public_location, test_location,
)
from models import BackupLocationDB, BackupRuleDB, BackupRunDB, BackupRuntimeDB
from backup_rules import (
    BackupRuleError, apply_rule, public_rule, public_run,
    reserve_run, dispatch_run, start_scheduler, stop_scheduler, open_managed_archive,
)
from sqlalchemy.exc import IntegrityError
from request_body_limit import PathAwareRequestBodyLimitMiddleware
from signature_sanitizer import sanitize_signature_html
from adapters.stalwart import build_stalwart_hook_response
from auth_config import (
    is_valid_email, is_valid_password_hash,
    verify_local_admin_password,
)
logger = logging.getLogger(__name__)

LOCAL_ADMIN_EMAIL = os.environ.get("LOCAL_ADMIN_EMAIL", "").strip().casefold()
LOCAL_ADMIN_PASSWORD_HASH = os.environ.get("LOCAL_ADMIN_PASSWORD_HASH", "")
LOCAL_ADMIN_CONFIGURED = bool(LOCAL_ADMIN_EMAIL or LOCAL_ADMIN_PASSWORD_HASH)
LOCAL_ADMIN_BOOTSTRAP_HASH = os.environ.get("LOCAL_ADMIN_BOOTSTRAP_HASH", "").strip().lower()
# Fail-closed is opt-in for legacy compatibility; only actual provider faults trigger it.
IDENTITY_LOOKUP_FAIL_CLOSED = os.environ.get("IDENTITY_LOOKUP_FAIL_CLOSED", "false").strip().casefold() in {"1", "true", "yes", "on"}

identity_provider_registry = IdentityProviderRegistry(os.environ.get("IDP_CONFIG_DIR", ".idp"))

# Temporary profile-attribute bridge for one-time migration of older Authentik setups.
attribute_provider = AuthentikAttributeProvider(
    base_url=os.environ.get("AUTHENTIK_URL", ""),
    api_token=os.environ.get("AUTHENTIK_API_TOKEN", ""),
)

async def get_identity_attributes(db: Session, email: str, provider_id: str | None = None) -> IdentityAttributes:
    normalized_email = email.strip().casefold()
    if provider_id:
        meta = db.get(IdentityProviderDB, provider_id)
        if meta is None or not meta.is_enabled:
            if IDENTITY_LOOKUP_FAIL_CLOSED:
                raise SignatureEngineError("IDENTITY_PROVIDER_UNAVAILABLE", "Identity provider unavailable")
            return IdentityAttributes()
        cache_key = f"{provider_id}:{normalized_email}"
        if meta.provider_type == "oidc":
            cached = db.get(IdentityCacheDB, cache_key)
            if cached is None or cached.updated_at is None:
                return IdentityAttributes()
            cache_updated = cached.updated_at
            if cache_updated.tzinfo is None:
                cache_updated = cache_updated.replace(tzinfo=timezone.utc)
            # Generic OIDC providers do not expose a portable account-status API.
            # Expire cached claims after 24 hours so removed memberships do not live forever.
            if (datetime.now(timezone.utc) - cache_updated).total_seconds() > 86400:
                return IdentityAttributes()
            return IdentityAttributes(
                principal_id=cached.principal_id or "",
                first_name=cached.first_name or "",
                last_name=cached.last_name or "",
                title=cached.title or "",
                phone=cached.phone or "",
                groups=frozenset(cached.groups or []),
                claims=cached.claims or {},
                attributes=cached.attributes or {},
            )
    else:
        # Profile-only compatibility bridge; it never authenticates users.
        provider = attribute_provider
        cache_key = normalized_email
        if provider is None:
            return IdentityAttributes()
    try:
        if provider_id:
            provider = identity_provider_registry.get(provider_id)
            if provider is None:
                if IDENTITY_LOOKUP_FAIL_CLOSED:
                    raise IdentityProviderUnavailable("Identity provider is not available")
                return IdentityAttributes()
        fresh = await provider.get_attributes(normalized_email)
        if not isinstance(fresh, IdentityAttributes):
            raise IdentityProviderUnavailable("Unsupported identity result")
        if provider_id and fresh.principal_id:
            fresh = replace(fresh, principal_id=f"{provider_id}:{fresh.principal_id}")
        else:
            fresh = replace(fresh, principal_id="")
        cached = db.get(IdentityCacheDB, cache_key)
        values = {
            "principal_id": fresh.principal_id or None,
            "first_name": fresh.first_name[:256],
            "last_name": fresh.last_name[:256],
            "title": fresh.title[:256],
            "phone": fresh.phone[:256],
            "groups": sorted(fresh.groups),
            "claims": dict(fresh.claims),
            "attributes": dict(fresh.attributes),
        }
        if cached is None:
            db.add(IdentityCacheDB(email=cache_key, **values))
        else:
            for key, value in values.items():
                setattr(cached, key, value)
        db.commit()
        return fresh
    except Exception as exc:
        db.rollback()
        logger.warning("Identity provider %s lookup failed (%s)", provider_id or "legacy-profile", type(exc).__name__)
        if provider_id and IDENTITY_LOOKUP_FAIL_CLOSED:
            raise SignatureEngineError("IDENTITY_PROVIDER_UNAVAILABLE", "Identity provider unavailable") from exc
        cached = db.get(IdentityCacheDB, cache_key)
        if cached is None:
            return IdentityAttributes()
        return IdentityAttributes(
            principal_id=cached.principal_id or "",
            first_name=cached.first_name or "",
            last_name=cached.last_name or "",
            title=cached.title or "",
            phone=cached.phone or "",
            groups=frozenset(cached.groups or []),
            claims=cached.claims or {},
            attributes=cached.attributes or {},
        )

signature_file_store = SignatureFileStore(
    os.environ.get("SIGNATURE_STORAGE_PATH", "./signatures")
)


# Pydantic Models
class DomainFallbackSettings(BaseModel):
    # Omitted on PUT means keep the stored values; explicit {} clears them.
    fallback_values: Optional[dict[str, str]] = None

    @field_validator("fallback_values")
    @classmethod
    def validate_domain_fallbacks(cls, values):
        return validate_fallback_values(values) if values is not None else None


class DomainCreate(DomainFallbackSettings):
    domain_name: str = Field(min_length=3, max_length=253)
    is_active: bool = True
    signature_required: bool = False
    inline_image_mode: Literal["cid", "external"] = "cid"
    identity_provider_id: Optional[str] = Field(default=None, max_length=64)
    authentication_provider_id: Optional[str] = Field(default=None, max_length=64)

class DomainUpdate(DomainFallbackSettings):
    is_active: bool
    allow_overrides: bool
    inject_on_replies: bool
    trim_whitespace: bool
    strip_device_signatures: bool
    signature_required: Optional[bool] = None  # Older API clients may omit this setting.
    inline_image_mode: Optional[Literal["cid", "external"]] = None
    template_html: Optional[str] = Field(default=None, max_length=65536)  # Retired, accepted for old clients only
    identity_provider_id: Optional[str] = Field(default=None, max_length=64)
    authentication_provider_id: Optional[str] = Field(default=None, max_length=64)

class OverrideUpdate(BaseModel):
    html_content: str = Field(max_length=65536)

class AdminOverrideSave(BaseModel):
    user_email: str = Field(min_length=3, max_length=254)
    html_content: str = Field(max_length=65536)
    is_disabled: bool = False

class NoLegacySignatureSelectionRequest(BaseModel):
    """Reject retired selectors without changing handling of unrelated extra fields."""

    @model_validator(mode="before")
    @classmethod
    def reject_retired_selectors(cls, value):
        if isinstance(value, dict) and any(
            field in value for field in ("mode", "pool_name", "variants", "variant_id", "weight")
        ):
            raise ValueError("Legacy signature mode and variant fields are no longer supported")
        return value


class SignatureCreateRequest(NoLegacySignatureSelectionRequest):
    name: str = Field(min_length=1, max_length=255)
    domain_id: Optional[int] = None
    domain_ids: Optional[List[int]] = None
    html_content: str = Field(min_length=1, max_length=65536)
    is_active: bool = True

class SignatureUpdateRequest(NoLegacySignatureSelectionRequest):
    name: str = Field(min_length=1, max_length=255)
    domain_id: Optional[int] = None
    domain_ids: Optional[List[int]] = None
    is_active: bool = True
    html_content: Optional[str] = Field(default=None, min_length=1, max_length=65536)

class SignatureVersionCreateRequest(NoLegacySignatureSelectionRequest):
    html_content: str = Field(min_length=1, max_length=65536)

class SignatureValidateRequest(BaseModel):
    html_content: str = Field(max_length=65536)

class SignatureRuleConditionRequest(BaseModel):
    kind: Literal[
        "sender_equals", "sender_not_equals",
        "domain_equals", "domain_not_equals",
        "group_contains",
        "claim_equals", "claim_not_equals",
        "attribute_equals", "attribute_not_equals",
        "time_window",
    ]
    key: str = Field(default="", max_length=255)
    value: str = Field(min_length=1, max_length=4096)

class SignatureGroupCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    slug: Optional[str] = Field(default=None, min_length=1, max_length=64)
    domain_ids: List[int] = Field(default_factory=list, max_length=100)
    is_active: bool = True


class SignatureGroupMemberRequest(BaseModel):
    signature_id: str = Field(min_length=1, max_length=32)
    weight: int = Field(default=1, ge=1, le=1000)
    is_enabled: bool = True


class SignatureRuleCreateRequest(NoLegacySignatureSelectionRequest):
    name: str = Field(min_length=1, max_length=255)
    priority: int = Field(default=0, ge=-100000, le=100000)
    action_mode: Literal["SIGNATURE", "GROUP", "NONE"] = "SIGNATURE"
    signature_id: Optional[str] = None
    group_id: Optional[str] = None
    is_enabled: bool = True
    conditions: List[SignatureRuleConditionRequest] = Field(default_factory=list, max_length=64)

class BackupLocationInput(BaseModel):
    name: str
    type: Literal["local", "smb"]
    enabled: bool = True
    server: str = ""
    share: str = ""
    directory: str = ""
    username: str = ""
    password: Optional[str] = None
    domain: str = ""



class BackupRuleInput(BaseModel):
    # Legacy global directory/automatic/keep fields must never silently be ignored.
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    location_id: str = Field(min_length=32, max_length=32)
    content: Literal["full"] = "full"
    schedule_kind: Literal["daily", "weekly", "monthly", "interval"] = "daily"
    hour: int = Field(default=2, ge=0, le=23)
    minute: int = Field(default=0, ge=0, le=59)
    weekday: int = Field(default=0, ge=0, le=6)
    monthday: int = Field(default=1, ge=1, le=28)
    interval_minutes: int = Field(default=1440, ge=15, le=43200)
    timezone: Literal["UTC"] = "UTC"
    retention_count: Optional[int] = Field(default=14, ge=1, le=10000)
    retention_days: Optional[int] = Field(default=None, ge=1, le=3650)


class BackupActionRequest(BaseModel):
    confirm: str = Field(min_length=1, max_length=64)


class BrandingUpdateRequest(BaseModel):
    app_name: str = Field(min_length=1, max_length=120)
    app_color: str = Field(min_length=7, max_length=7)
    logo_data_url: Optional[str] = Field(default=None, max_length=17_000_000)
    dark_logo_data_url: Optional[str] = Field(default=None, max_length=17_000_000)
    favicon_data_url: Optional[str] = Field(default=None, max_length=17_000_000)
    large_image_uploads: Optional[bool] = None
    reset_logo: bool = False
    reset_dark_logo: bool = False
    reset_favicon: bool = False


class MailAdapterSystemSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mail_server: Literal["unconfigured", "mailcow_rspamd", "rspamd", "stalwart", "other"]
    # Optional on PUT to preserve policies for older API clients.
    failure_policy: Optional[Literal["enabled", "disabled"]] = None
    monitoring_enabled: bool = Field(default=False, strict=True)
    monitoring_interval: int = Field(default=300, ge=30, le=3600, strict=True)
    controller_url: str = Field(default="", max_length=255)
    engine_url: str = Field(default="", max_length=512)
    # The stored column retains its historical name; only current preferences
    # are accepted on writes. Source identity is exclusively Engine-owned.
    bootstrap: Optional[HostSettings] = None
    reset_adapter_status: bool = Field(default=False, strict=True)

    @model_validator(mode="before")
    @classmethod
    def ignore_disabled_monitoring_fields(cls, value):
        if isinstance(value, dict):
            value = dict(value)
            if value.get("mail_server") not in ("mailcow_rspamd", "rspamd"):
                value["monitoring_enabled"] = False
            if value.get("monitoring_enabled", False) is False:
                value.pop("controller_url", None)
                value.pop("monitoring_interval", None)
        return value

    @field_validator("engine_url")
    @classmethod
    def validate_engine_url(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        parts = urlsplit(value)
        # Endpoint is embedded in an Rspamd UCL string; prevent config injection.
        if not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parts.netloc):
            raise ValueError("Invalid engine URL hostname")
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment or parts.path.rstrip("/") not in
                {"", "/api/v1/engine/signatures"}):
            raise ValueError("Use an HTTPS OpenSigWeave URL without credentials or query parameters")
        try:
            if parts.port == 0 or parts.netloc.endswith(":"):
                raise ValueError
        except ValueError:
            raise ValueError("Invalid engine URL port") from None
        endpoint = f"https://{parts.netloc}/api/v1/engine/signatures/"
        if len(endpoint) > 512:
            raise ValueError("Engine endpoint exceeds the storage limit")
        return endpoint

    @field_validator("controller_url")
    @classmethod
    def validate_controller(cls, value: str) -> str:
        try:
            return validate_controller_url(value)
        except ValueError as exc:
            raise ValueError(str(exc)) from None


class SignatureScheduleRequest(NoLegacySignatureSelectionRequest):
    name: str = Field(min_length=1, max_length=255)
    target_type: Literal["SIGNATURE", "GROUP"]
    signature_id: Optional[str] = Field(default=None, max_length=32)
    group_id: Optional[str] = Field(default=None, max_length=32)
    domain_id: Optional[int] = None
    starts_at: datetime
    ends_at: datetime
    priority: int = Field(default=0, ge=-100000, le=100000)
    is_enabled: bool = True

# 3. FastAPI App Initialization
app = FastAPI(title="OpenSigWeave API", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None)


app.add_exception_handler(RequestValidationError, setup_errors.validation)


def _template_validation_status(html_content: str, *, field: str = "html_content") -> dict:
    try:
        validate_signature_template(html_content, field=field)
    except SignatureTemplateValidationError as exc:
        return {"valid": False, **exc.to_dict(), "correlation_id": new_reference()}
    return {"valid": True}


@app.exception_handler(SignatureTemplateValidationError)
async def _signature_template_validation_handler(
    request: Request, exc: SignatureTemplateValidationError
):
    return JSONResponse(
        status_code=422,
        content={
            "detail": exc.message,
            "error_code": "OSW-SIG-011",
            "validation": exc.to_dict(),
        },
        headers=diagnostic_headers("OSW-SIG-011"),
    )


@app.on_event("startup")
def recover_interrupted_signature_deletions():
    """Reconcile quarantined HTML with committed SQL before serving requests."""
    with SessionLocal() as db:
        reconcile_staged_signature_deletes(db, signature_file_store)

@app.on_event("startup")
def migrate_legacy_identity_provider_configuration():
    """Move the previous single-provider .env configuration into the managed registry."""
    with SessionLocal() as db:
        if db.query(IdentityProviderDB).count():
            return
        legacy_type = os.environ.get("IDENTITY_PROVIDER", "authentik" if os.environ.get("AUTHENTIK_API_TOKEN") else "none").strip().casefold()
        settings = {}
        if legacy_type == "authentik":
            settings = {
                "AUTHENTIK_URL": os.environ.get("AUTHENTIK_URL", ""),
                "AUTHENTIK_API_TOKEN": os.environ.get("AUTHENTIK_API_TOKEN", ""),
                "AUTHENTIK_TIMEOUT": os.environ.get("AUTHENTIK_TIMEOUT", "5"),
            }
            if not settings["AUTHENTIK_API_TOKEN"]:
                return
        elif legacy_type == "ldap":
            settings = {
                "LDAP_URL": os.environ.get("LDAP_URL", ""),
                "LDAP_BIND_DN": os.environ.get("LDAP_BIND_DN", ""),
                "LDAP_BIND_PASSWORD": os.environ.get("LDAP_BIND_PASSWORD", ""),
                "LDAP_BASE_DN": os.environ.get("LDAP_BASE_DN", ""),
                "LDAP_USER_FILTER": os.environ.get("LDAP_USER_FILTER", "(&(objectCategory=person)(objectClass=user)(mail={email}))"),
                "LDAP_TIMEOUT": os.environ.get("LDAP_TIMEOUT", "5"),
                "LDAP_CA_CERT_FILE": os.environ.get("LDAP_CA_CERT_FILE", ""),
            }
            if not all(settings[key] for key in ("LDAP_URL", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD", "LDAP_BASE_DN")):
                return
        else:
            return
        try:
            item = identity_provider_registry.save("legacy", "Legacy " + legacy_type.title(), legacy_type, settings, True)
            db.add(IdentityProviderDB(id=item["id"], display_name=item["display_name"], provider_type=item["provider_type"], is_enabled=True))
            for domain in db.query(DomainDB).filter(DomainDB.identity_provider_id.is_(None)).all():
                domain.identity_provider_id = item["id"]
            db.commit()
            logger.info("Migrated legacy %s attribute provider into .idp/legacy/.env", legacy_type)
        except Exception:
            db.rollback()
            logger.exception("Could not migrate legacy identity provider configuration; administrator setup remains available")


@app.on_event("startup")
def disable_legacy_profile_attribute_fallback():
    """After migration, profile lookups use domain-assigned providers only."""
    global attribute_provider
    attribute_provider = None

@app.on_event("startup")
def launch_mail_adapter_monitor():
    start_mail_adapter_monitor(SessionLocal, on_change=lambda: portal_realtime_hub.publish("/api/admin/mail-adapter-check"))


@app.on_event("shutdown")
def halt_mail_adapter_monitor():
    stop_mail_adapter_monitor()


@app.on_event("startup")
def launch_backup_rule_scheduler():
    start_scheduler()


@app.on_event("shutdown")
def halt_backup_rule_scheduler():
    stop_scheduler()


session_secret = os.environ.get("SECRET_KEY", "")
if len(session_secret) < 32 or session_secret.lower() in {"changeme", "your_secure_random_string_here", "fallback-secret", "replace_with_random_secret_at_least_32_characters"}:
    raise RuntimeError("SECRET_KEY must be configured with at least 32 non-placeholder characters")
ENGINE_API_KEY = os.environ.get("ENGINE_API_KEY", "")
if len(ENGINE_API_KEY) < 32 or ENGINE_API_KEY.lower().startswith(("replace_", "changeme", "your_")):
    raise RuntimeError("ENGINE_API_KEY must be configured with a generated value of at least 32 characters")

# Optional, fully privileged management credential for unattended API clients.
# This is deliberately distinct from the mail-adapter engine credential.
MANAGEMENT_API_KEY = os.environ.get("MANAGEMENT_API_KEY", "")
if MANAGEMENT_API_KEY and (
    len(MANAGEMENT_API_KEY) < 32
    or MANAGEMENT_API_KEY.lower().startswith(("replace_", "changeme", "your_"))
    or MANAGEMENT_API_KEY in {ENGINE_API_KEY, session_secret}
):
    raise RuntimeError("MANAGEMENT_API_KEY must be an independent, generated value of at least 32 characters")


def is_management_api_path(path: str) -> bool:
    """Limit machine credentials to existing administrator REST endpoints."""
    return path.startswith("/api/admin/") or path.startswith("/domains/")


def has_valid_management_key(request: Request) -> bool:
    """Authenticate only explicit administrator API requests, never browser/engine routes."""
    return (
        isinstance(request, Request)
        and bool(MANAGEMENT_API_KEY)
        and is_management_api_path(request.url.path)
        and hmac.compare_digest(request.headers.get("X-Management-Key", ""), MANAGEMENT_API_KEY)
    )


class BackupSnapshotGateMiddleware(BaseHTTPMiddleware):
    """Quiesce HTTP handlers against snapshots across app worker processes."""

    async def dispatch(self, request: Request, call_next):
        # The lock inode lives in the shared backups volume. It also coordinates
        # a compose-exec pre-update backup, without a Docker socket in the app.
        fd = await asyncio.to_thread(acquire_backup_gate)
        try:
            return await call_next(request)
        finally:
            release_backup_gate(fd)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and 200 <= response.status_code < 400 and (
            request.url.path.startswith(("/api/admin/", "/domains/"))
        ):
            portal_realtime_hub.publish(request.url.path)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Content-Security-Policy-Report-Only",
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
            "form-action 'self'; script-src 'self' https://cdn.jsdelivr.net; script-src-attr 'none'; "
            "style-src 'self'; style-src-attr 'none'; img-src 'self' data: https:; "
            "font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self'"
        )
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        # Enforce a strict script policy on password and first-run setup pages.
        # The interactive CKEditor/Alpine portal stays report-only until its
        # dynamic styles and CSP-compatible controls are regression-tested.
        if request.url.path in {"/login", "/login/stay-signed-in", "/setup"}:
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; script-src 'self'; script-src-attr 'none'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "font-src 'self' data:; connect-src 'self'; "
                "form-action 'self'; base-uri 'none'; "
                "frame-ancestors 'none'; object-src 'none'"
            )
        # Immutable caching is limited to URLs with the actual content revision.
        path = request.url.path
        if path.startswith("/static/"):
            fresh = (
                response.status_code == 200 and request.method in {"GET", "HEAD"}
                and path.endswith((".js", ".css"))
                and len(request.query_params) == 1
                and request.query_params.get("v") == static_asset_revision()
            )
            response.headers["Cache-Control"] = (
                "public, max-age=31536000, immutable" if fresh
                else "no-cache, must-revalidate"
            )
        elif not path.startswith(("/branding/", "/signature-assets/")):
            # No shared caching for HTML, API, sessions, authentication or errors.
            response.headers["Cache-Control"] = "no-store, private"
        return response


class CSRFProtectionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.session.get("user") and not has_valid_management_key(request):
            expected = request.session.get("csrf_token")
            supplied = request.headers.get("X-CSRF-Token", "")
            if not expected or not supplied or not hmac.compare_digest(expected, supplied):
                if request.url.path in setup_errors.PATHS:
                    return setup_errors.error("csrf_failed", "Reload the page to renew the security token.", 403)
                return JSONResponse({"detail": "CSRF validation failed"}, status_code=403, headers=diagnostic_headers("OSW-AUTH-002"))
        return await call_next(request)


def _managed_session_is_current(user: dict) -> bool:
    # Each call owns its database session; no remote IdP call is performed here.
    with SessionLocal() as db:
        return managed_login_still_authorized(db, user)


def _browser_policy_with_remember_setting(user: dict) -> tuple[bool, bool]:
    """Read policy and revocation atomically in one short-lived DB session.

    Called off the event loop: a saturated SQLAlchemy pool must never block
    other ASGI requests from completing and returning their connections.
    """
    with SessionLocal() as db:
        try:
            settings = session_policy_for_user(db, user)
        except ValueError:
            return False, False  # Deleted/disabled IdP never inherits local policy.
        valid = (browser_session_allowed(user, settings)
                 and browser_session_record_valid(db, user))
        return valid, settings["offer_remember_me"]


def _browser_policy_is_current(user: dict) -> bool:
    return _browser_policy_with_remember_setting(user)[0]


class BrowserSessionPolicyGuardMiddleware(BaseHTTPMiddleware):
    """Enforce the administrator's current limit on every new-style session.

    Historic sessions retain their old one-hour ceiling, never the extended
    duration. A temporary database error must not grant a longer session.
    """
    async def dispatch(self, request: Request, call_next):
        user = request.session.get("user")
        if isinstance(user, dict):
            # Also reject expired pre-upgrade cookies on /login. Their signer
            # timestamp alone is no longer enough with the longer upper bound.
            valid = session_identity_is_active(user)
            if valid and "session_expires_at" in user:
                try:
                    valid, offer_remember_me = await to_thread.run_sync(
                        _browser_policy_with_remember_setting, user
                    )
                    # Remember-me deactivation is enforced by the current
                    # shorter policy, without changing any issued expiry.
                except SQLAlchemyError as exc:
                    logger.error("Browser session policy unavailable (%s)", type(exc).__name__)
                    return JSONResponse({"detail": "Session verification unavailable"}, status_code=503, headers=diagnostic_headers("OSW-AUTH-004"))
            if not valid:
                request.session.clear()
                if request.url.path == "/login":
                    return await call_next(request)
                if request.url.path.startswith("/api/"):
                    return JSONResponse({"detail": "Authentication required"}, status_code=401)
                return RedirectResponse("/login", status_code=303)
        return await call_next(request)


class ManagedSessionGuardMiddleware(BaseHTTPMiddleware):
    """Invalidate browser sessions after local domain/provider revocation.

    An independent, valid machine management key does not rely on a cookie.
    The local emergency administrator is deliberately IdP-independent.
    """

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        protected = (path == "/" or path == "/user" or
                     path.startswith("/admin") or path.startswith("/domains/") or
                     path.startswith("/api/"))
        # Authentication, logout and static resources must remain available
        # while an IdP is disabled or the browser is clearing an old cookie.
        if not protected or path in {"/login", "/logout"}:
            return await call_next(request)
        user = request.session.get("user")
        if isinstance(user, dict) and user.get("auth_source") in {"ldap", "oidc"}:
            if not session_is_active(user):
                request.session.clear()
                return JSONResponse({"detail": "Authentication required"}, status_code=401)
            if not has_valid_management_key(request):
                try:
                    current = await to_thread.run_sync(_managed_session_is_current, user)
                except SQLAlchemyError as exc:
                    logger.error("Managed session validation unavailable (%s)", type(exc).__name__)
                    return JSONResponse({"detail": "Session verification unavailable"}, status_code=503, headers=diagnostic_headers("OSW-AUTH-004"))
                if not current:
                    request.session.clear()
                    return JSONResponse({"detail": "Authentication required"}, status_code=401)
        return await call_next(request)


class AdapterSetupGuard(BaseHTTPMiddleware):
    """Normalize setup failures only, without buffering unrelated traffic."""

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] not in setup_errors.PATHS:
            return await self.app(scope, receive, send)
        return await super().__call__(scope, receive, send)

    async def dispatch(self, request, call_next):
        try:
            if not is_admin_user(request):
                return setup_errors.error("forbidden", "Administrator access is required.", 403)
            response = await call_next(request)
        except Exception as exc:
            return setup_errors.unexpected(exc)
        if response.status_code == 401:
            return setup_errors.error("session_expired", "Sign in again to manage the mail server.", 401)
        if response.status_code == 503:
            return setup_errors.error("session_unavailable", "Session verification unavailable. Retry shortly.", 503)
        return response


# SessionMiddleware must wrap CSRFProtectionMiddleware so the session is available
# while validating the anti-CSRF token.
app.add_middleware(
    PathAwareRequestBodyLimitMiddleware,
    default_max_body_size=1024 * 1024,
    path_limits={
        "/setup": 4096,
        "/api/admin/mail-adapter-setup": 32768,
        "/api/admin/mail-adapter-command": 4096,
        "/api/v1/engine/adapter-status": 4096,
        "/api/admin/imports/preview": MAX_EXPORT_BYTES,
        "/api/admin/imports/apply": MAX_EXPORT_BYTES,
        # Branding uploads are base64-encoded in JSON; keep a bounded budget
        # above the combined validated binary logo/favicon limits.
        "/api/admin/branding": 51 * 1024 * 1024,
        "/api/admin/signature-assets": MAX_SIGNATURE_IMAGE_BYTES,
        "/api/signature-assets": MAX_SIGNATURE_IMAGE_BYTES,
        # MTA hooks carry the complete message, including MIME attachments.
        "/api/v1/adapters/stalwart/mta-hook": 20 * 1024 * 1024,
    },
)
app.add_middleware(CSRFProtectionMiddleware)
app.add_middleware(ManagedSessionGuardMiddleware)
app.add_middleware(BrowserSessionPolicyGuardMiddleware)
app.add_middleware(AdapterSetupGuard)
app.add_middleware(
    BrowserSessionMiddleware,
    secret_key=session_secret,
    session_cookie=os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session"),
    path="/",
    same_site="lax",
    https_only=os.getenv("SESSION_COOKIE_SECURE", "true").strip().lower() not in {"0", "false", "no"},
    max_age=MAX_SESSION_SECONDS,
)
# Validate explicit hostnames before accepting requests.
extra_allowed_hosts = [
    host.strip().lower()
    for host in os.environ.get("APP_ALLOWED_HOSTS", "").split(",")
    if host.strip()
]
allowed_hosts = extra_allowed_hosts
if not allowed_hosts or any(
    host == "*" or "/" in host or "@" in host or not host
    for host in allowed_hosts
):
    raise RuntimeError("Configure APP_ALLOWED_HOSTS with explicit hostnames; wildcard hosts are not allowed")

if LOCAL_ADMIN_CONFIGURED:
    if not is_valid_email(LOCAL_ADMIN_EMAIL):
        raise RuntimeError("LOCAL_ADMIN_EMAIL must be a valid email address when local administrator access is configured")
    if not is_valid_password_hash(LOCAL_ADMIN_PASSWORD_HASH):
        raise RuntimeError("LOCAL_ADMIN_PASSWORD_HASH must be a valid scrypt hash when local administrator access is configured")
elif not re.fullmatch(r"[a-f0-9]{64}", LOCAL_ADMIN_BOOTSTRAP_HASH):
    raise RuntimeError("Configure a local administrator or a valid LOCAL_ADMIN_BOOTSTRAP_HASH for one-time browser setup")

# Host validation runs before rate limiting so invalid Host requests cannot consume buckets.
app.add_middleware(RateLimitMiddleware)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

# SecurityHeadersMiddleware wraps both middlewares, including 400/429/503 responses.
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(BackupSnapshotGateMiddleware)
# Direct Uvicorn delivery also supports gzip; proxies must preserve Vary.
app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)
# Outermost API error references preserve the existing response contracts.
from core.error_registry import ApiErrorReferenceMiddleware, diagnostic_headers, ENGINE_CODES, new_reference
app.add_middleware(ApiErrorReferenceMiddleware)

templates = Jinja2Templates(directory="templates")
templates.env.globals["static_version"] = static_asset_revision
app.mount("/static", StaticFiles(directory="static"), name="static")


def create_runtime_app():
    """Wrap the app with proxy handling that preserves trusted public Host."""
    from core.trusted_proxy import TrustedProxyHeadersMiddleware

    trusted_proxies = os.environ.get("TRUSTED_PROXY_CIDRS", "").strip() or "127.0.0.1"
    return TrustedProxyHeadersMiddleware(app, trusted_hosts=trusted_proxies)


@app.get("/livez", include_in_schema=False)
def health_liveness():
    """HTTP liveness (not readiness): only proves that the ASGI service responds."""
    return {"status": "alive"}


@app.get("/readyz", include_in_schema=False)
def health_readiness():
    """Required internal dependencies, excluding deliberately external mail adapters."""
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        roots = (signature_file_store.signatures_root, signature_file_store.assets_root)
        if not all(directory.is_dir() and not directory.is_symlink() and os.access(
                directory, os.R_OK | os.W_OK | os.X_OK) for directory in roots):
            return JSONResponse({"status": "not_ready"}, status_code=503)
    except (SQLAlchemyError, OSError):
        return JSONResponse({"status": "not_ready"}, status_code=503)
    return {"status": "ready"}



@app.get("/signature-assets/{asset_name}")
def signature_asset(asset_name: str):
    try:
        path = signature_file_store.image_path(asset_name)
    except SignatureStorageError:
        raise HTTPException(status_code=404, detail="Signature image not found", headers=diagnostic_headers("OSW-SIG-001"))
    return FileResponse(
        path,
        media_type=signature_file_store.image_media_type(asset_name),
        headers={
            "Cache-Control": "public, max-age=31536000, immutable",
            "Cross-Origin-Resource-Policy": "cross-origin",
            "Content-Disposition": "inline",
        },
    )


def _branding_cache_headers(payload: bytes) -> dict[str, str]:
    return {
        "Cache-Control": "no-cache, must-revalidate",
        "X-Content-Type-Options": "nosniff",
        "ETag": '"' + hashlib.sha256(payload).hexdigest() + '"',
    }


def _branding_not_modified(request: Request | None, etag: str) -> bool:
    if request is None:
        return False
    return any(
        tag.strip().removeprefix("W/") in {etag, "*"}
        for tag in request.headers.get("if-none-match", "").split(",")
    )


def _branding_bytes_response(payload: bytes, mime: str, request: Request | None = None):
    headers = _branding_cache_headers(payload)
    if _branding_not_modified(request, headers["ETag"]):
        return Response(status_code=304, headers=headers)
    return Response(content=payload, media_type=mime, headers=headers)


def _bundled_branding_response(*, favicon: bool = False, request: Request | None = None):
    """Serve only bundled files; conditional requests avoid repeated transfers."""
    path = BUILTIN_FAVICON_PATH if favicon and BUILTIN_FAVICON_PATH.is_file() else BUILTIN_LOGO_PATH
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Bundled branding image is not configured", headers=diagnostic_headers("OSW-BRD-001"))
    media_type = {
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".ico": "image/x-icon",
    }[path.suffix.lower()]
    headers = _branding_cache_headers(path.read_bytes())
    # Only the trusted bundled SVG is served; uploaded branding remains PNG/ICO.
    if media_type == "image/svg+xml":
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    if _branding_not_modified(request, headers["ETag"]):
        return Response(status_code=304, headers=headers)
    return FileResponse(path, media_type=media_type, headers=headers)


@app.get("/branding/builtin/logo.png")
def builtin_branding_logo(request: Request):
    return _bundled_branding_response(request=request)


@app.get("/branding/builtin/favicon")
def builtin_branding_favicon(request: Request):
    return _bundled_branding_response(favicon=True, request=request)


@app.get("/branding/logo.png")
def branding_logo(db: Session = Depends(get_db), request: Request = None):
    settings = db.get(BrandingSettingsDB, 1)
    if settings is not None and settings.logo_png:
        return _branding_bytes_response(settings.logo_png, "image/png", request)
    return _bundled_branding_response(request=request)


@app.get("/branding/logo-dark.png")
def branding_logo_dark(db: Session = Depends(get_db), request: Request = None):
    """Serve an independent dark-mode logo, or the standard logo."""
    settings = db.get(BrandingSettingsDB, 1)
    if settings is not None and settings.dark_logo_png:
        return _branding_bytes_response(settings.dark_logo_png, "image/png", request)
    return branding_logo(db, request)


@app.get("/branding/favicon")
@app.get("/branding/favicon.ico")
def branding_favicon(db: Session = Depends(get_db), request: Request = None):
    settings = db.get(BrandingSettingsDB, 1)
    if settings is not None and settings.favicon_data:
        return _branding_bytes_response(
            settings.favicon_data, settings.favicon_mime or "image/x-icon", request
        )
    return _bundled_branding_response(favicon=True, request=request)


def session_user(request: Request) -> dict:
    user = request.session.get("user")
    if not session_identity_is_active(user):
        raise HTTPException(status_code=401, detail="Authentication required")
    email = user.get("email")
    if not isinstance(email, str) or len(email) > 254 or email.count("@") != 1 or any(ch.isspace() for ch in email):
        raise HTTPException(status_code=401, detail="A valid account email is required", headers=diagnostic_headers("OSW-AUTH-005"))
    local, domain = email.rsplit("@", 1)
    if not local or not domain or "." not in domain:
        raise HTTPException(status_code=401, detail="A valid account email is required", headers=diagnostic_headers("OSW-AUTH-005"))
    return user


def required_admin_capability(path: str, method: str = "GET") -> AccessCapability:
    """One explicit, deny-by-default API capability dispatcher.

    All existing administrator handlers call is_admin_user(). This dispatcher
    preserves the machine key boundary and avoids a role-name bypass in
    routes with historical generic admin checks.
    """
    read = method.upper() in {"GET", "HEAD"}
    if path == "/api/admin/signature-preview":
        # A preview does not save or activate a signature, despite using POST.
        return AccessCapability.SIGNATURE_READ
    if path.startswith(("/api/admin/signatures", "/api/admin/signature-assets")):
        return AccessCapability.SIGNATURE_READ if read else AccessCapability.SIGNATURE_WRITE
    if path.startswith("/api/admin/signature-groups"):
        return AccessCapability.GROUP_READ if read else AccessCapability.GROUP_WRITE
    if path == "/api/admin/signature-domains":
        return AccessCapability.SIGNATURE_READ if read else AccessCapability.ADMIN_WRITE
    if path.startswith(("/api/admin/rules", "/api/admin/schedules")):
        return AccessCapability.RULE_READ if read else AccessCapability.RULE_WRITE
    if path == "/api/admin/system-status":
        return AccessCapability.SYSTEM_STATUS if read else AccessCapability.ADMIN_WRITE
    if path.startswith("/api/admin/backups"):
        return AccessCapability.BACKUP
    if path.startswith(("/api/admin/exports", "/api/admin/imports")):
        return AccessCapability.IMPORT_EXPORT
    if path.startswith(("/api/admin/identity-providers", "/api/admin/oidc-",
                        "/api/admin/idp-provisioning-", "/api/admin/browser-session-",
                        "/api/admin/local-browser-session-settings")):
        return AccessCapability.PROVIDER_CONFIG
    # User-directory enumeration, identity settings, mail adapters, branding,
    # domains and unknown admin endpoints stay exclusive to full admins.
    return AccessCapability.ADMIN_READ if read else AccessCapability.ADMIN_WRITE


def is_admin_user(request: Request) -> bool:
    if has_valid_management_key(request):
        return True
    roles = roles_from_session(request.session.get("user"))
    return has_permission(roles, required_admin_capability(request.url.path, request.method))


def require_capability(request: Request, capability: AccessCapability) -> None:
    if not has_valid_management_key(request) and not has_permission(
        roles_from_session(request.session.get("user")), capability
    ):
        raise HTTPException(status_code=403, detail="Permission denied")


def require_signature_user(request: Request) -> dict:
    user = session_user(request)
    if not has_permission(roles_from_session(user), AccessCapability.PERSONAL_READ):
        raise HTTPException(status_code=403, detail="Personal signature access required", headers=diagnostic_headers("OSW-AUTH-006"))
    return user


def require_portal_user(request: Request) -> dict:
    user = session_user(request)
    roles = roles_from_session(user)
    if not roles:
        raise HTTPException(status_code=403, detail="Portal role required", headers=diagnostic_headers("OSW-AUTH-007"))
    return user


def normalized_user_email(user: dict) -> str:
    return user["email"].strip().casefold()


def normalize_domain(value: str) -> str:
    normalized = value.strip().casefold().rstrip(".")
    if len(normalized) > 253 or not normalized or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        or not label.isascii()
        or not all(ch.isalnum() or ch == "-" for ch in label)
        for label in normalized.split(".")
    ):
        raise HTTPException(status_code=422, detail="Invalid domain name", headers=diagnostic_headers("OSW-DOM-001"))
    return normalized

# --- Web UI Routes ---
def configured_login_providers(db) -> list[dict[str, str]]:
    if not hasattr(db, "query"):
        return []
    query = db.query(IdentityProviderDB).filter(
        IdentityProviderDB.is_enabled.is_(True),
        IdentityProviderDB.provider_type.in_({"authentik", "oidc"}),
        IdentityProviderDB.web_slug.is_not(None),
    )
    if not hasattr(query, "all"):
        return []
    providers = []
    for provider in query.all():
        try:
            config = identity_provider_registry.get_config(provider.id)
            required = ("OIDC_DISCOVERY_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URI")
            if all(config.get(key) for key in required):
                providers.append({"id": provider.web_slug, "display_name": provider.display_name})
        except Exception as exc:
            logger.warning("OIDC login button skipped (%s)", type(exc).__name__)
    return providers


def login_page(request: Request, error: bool = False, status_code: int = 200, db=None):
    csrf_token = request.session.setdefault("login_csrf", secrets.token_urlsafe(32))
    brand = branding_context(db) if hasattr(db, "get") else {
        "app_name": DEFAULT_APP_NAME,
        "app_color": DEFAULT_APP_COLOR,
        "has_logo": BUILTIN_LOGO_PATH.is_file(),
        "has_favicon": BUILTIN_FAVICON_PATH.is_file() or BUILTIN_LOGO_PATH.is_file(),
        "has_custom_logo": False,
        "has_custom_favicon": False,
    }
    return templates.TemplateResponse(request, "login.html", {
        "request": request,
        "csrf_token": csrf_token,
        "error": error,
        "oidc_providers": configured_login_providers(db),
        **brand,
    }, status_code=status_code)


def managed_oidc_client(provider_id: str):
    config = identity_provider_registry.get_config(provider_id)
    if config.get("IDP_TYPE", "").casefold() not in {"authentik", "oidc"}:
        raise ProviderConfigError("Selected provider is not an OIDC provider.")
    required = ("OIDC_DISCOVERY_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URI")
    if not all(config.get(key) for key in required):
        raise ProviderConfigError("Managed OIDC provider is not fully configured.")
    client = OAuth()
    client.register(
        name="oidc",
        server_metadata_url=config["OIDC_DISCOVERY_URL"],
        client_id=config["OIDC_CLIENT_ID"],
        client_secret=config["OIDC_CLIENT_SECRET"],
        client_kwargs={"scope": config.get("OIDC_SCOPES", "openid email profile groups")},
    )
    return client.oidc, config



# Keep callback diagnostics actionable without logging passwords, ID tokens,
# access tokens, userinfo, addresses or provider-controlled exception messages.
_OIDC_CALLBACK_FAILURE_CODES = {
    "OIDC login state does not match the selected provider": "login_session_or_provider_mismatch",
    "OIDC login state has an invalid email": "login_session_invalid_email",
    "OIDC provider is no longer enabled": "provider_disabled",
    "OIDC userinfo is missing the subject": "subject_missing",
    "OIDC account email is missing or invalid": "email_missing_or_invalid",
    "OIDC account email is not verified": "email_not_verified",
    "OIDC account does not match the requested email": "submitted_email_mismatch",
    "OIDC groups claim has an invalid format": "groups_claim_invalid",
    "OIDC account has no permitted group role mapping": "group_mapping_denied",
    "OIDC subject exceeds the supported length": "subject_too_long",
    "Email domain is no longer assigned to this OIDC provider": "email_domain_not_assigned",
}


def _oidc_callback_failure_code(exc: Exception) -> str:
    # Only literal, application-controlled errors are exposed to the log.
    # Values from OAuth libraries must never be logged verbatim: an exception
    # may contain an IdP response, claim or token.
    if type(exc) is ValueError:
        return _OIDC_CALLBACK_FAILURE_CODES.get(str(exc), "oauth_or_token_validation_error")
    return "callback_exception"


def _valid_oidc_identity(user: object, expected_email: str | None = None):
    if not isinstance(user, dict) or not user.get("sub"):
        raise ValueError("OIDC userinfo is missing the subject")
    email = user.get("email")
    if not is_valid_email(email):
        raise ValueError("OIDC account email is missing or invalid")
    if user.get("email_verified") is not True:
        raise ValueError("OIDC account email is not verified")
    normalized_email = email.strip().casefold()
    if expected_email and not hmac.compare_digest(normalized_email, expected_email):
        raise ValueError("OIDC account does not match the requested email")
    groups = user.get("groups")
    if not valid_oidc_groups(groups):
        raise ValueError("OIDC groups claim has an invalid format")
    if len(str(user["sub"])) > 255:
        raise ValueError("OIDC subject exceeds the supported length")
    return normalized_email, groups


def _web_admin_setup_pending(db: Session) -> bool:
    # Old deployments with working .env local admin credentials keep their
    # existing login. A token never resets an established administrator.
    return (not LOCAL_ADMIN_CONFIGURED
            and bool(LOCAL_ADMIN_BOOTSTRAP_HASH)
            and db.get(LocalAdminDB, 1) is None)


def _setup_response(request: Request, db: Session, *, error: bool = False, status_code: int = 200):
    csrf = request.session.setdefault("login_csrf", secrets.token_urlsafe(32))
    return templates.TemplateResponse(request, "setup.html", {
        "request": request, "csrf_token": csrf, "error": error,
        **branding_context(db)
    }, status_code=status_code)


def _require_secure_browser_setup(request: Request) -> None:
    # Browser bootstrap credentials must never traverse an HTTP connection.
    # Uvicorn only accepts forwarded protocol headers from explicitly trusted
    # proxy IPs (see Dockerfile / TRUSTED_PROXY_CIDRS).
    if request.url.scheme != "https":
        raise HTTPException(status_code=403, detail="Browser administrator setup requires HTTPS", headers=diagnostic_headers("OSW-BST-007"))


@app.get("/setup")
def browser_admin_setup(request: Request, db: Session = Depends(get_db)):
    if not _web_admin_setup_pending(db):
        return RedirectResponse("/login", status_code=303)
    _require_secure_browser_setup(request)
    return _setup_response(request, db)


@app.post("/setup")
async def submit_browser_admin_setup(request: Request, db: Session = Depends(get_db)):
    if not _web_admin_setup_pending(db):
        raise HTTPException(status_code=404, detail="Setup unavailable", headers=diagnostic_headers("OSW-BST-008"))
    _require_secure_browser_setup(request)
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        raise HTTPException(status_code=415, detail="Setup form must be URL encoded")
    if len(request.headers.get("content-length", "")) > 12:
        raise HTTPException(status_code=413, detail="Form too large")
    body = await request.body()
    if len(body) > 4096:
        raise HTTPException(status_code=413, detail="Form too large")
    try:
        submitted = parse_qs(body.decode("utf-8"), max_num_fields=8, keep_blank_values=True)
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid form")
    form = {key: values[0] for key, values in submitted.items() if values}
    csrf = request.session.pop("login_csrf", None)
    if (not isinstance(csrf, str) or not isinstance(form.get("csrf_token"), str)
            or not hmac.compare_digest(csrf, form["csrf_token"])):
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    email = str(form.get("email", "")).strip().casefold()
    pw = form.get("password", "")
    confirm = form.get("confirm_password", "")
    token = form.get("setup_token", "")
    if (not is_valid_email(email) or not isinstance(pw, str) or
            not 12 <= len(pw) <= 1024 or not isinstance(confirm, str) or
            not hmac.compare_digest(pw, confirm) or not isinstance(token, str)
            or not 32 <= len(token) <= 128 or
            not hmac.compare_digest(hashlib.sha256(token.encode("utf-8")).hexdigest(),
                                    LOCAL_ADMIN_BOOTSTRAP_HASH)):
        return _setup_response(request, db, error=True, status_code=400)
    from auth_config import hash_local_admin_password
    account = LocalAdminDB(id=1, email=email, password_hash=hash_local_admin_password(pw))
    try:
        db.add(account)
        db.commit()
    except IntegrityError:
        db.rollback()
        # Concurrent first-run submission must never replace a created admin.
        raise HTTPException(status_code=409, detail="Setup already completed", headers=diagnostic_headers("OSW-BST-009")) from None
    request.session.clear()
    request.session["user"] = {
        "sub": f"local-admin:{email}", "email": email,
        "name": email.split("@", 1)[0],
        "groups": ["signature-admins", "signature-users"],
        "attributes": {}, "auth_source": "local",
    }
    return _finish_authenticated_signin(request, db, redirect_path="/admin/system")


def _finish_authenticated_signin(request: Request, db: Session, *, redirect_path: str = "/"):
    """All sign-in methods finalize through one server-verified policy."""
    identity = request.session.get("user")
    if not isinstance(identity, dict) or not session_is_active(identity):
        raise ValueError("No verified browser login")
    settings = session_policy_for_user(db, identity)
    redirect_path = safe_return_path(redirect_path)
    if settings["offer_remember_me"]:
        start_pending_authentication(request.session, db, identity, session_secret,
                                     redirect_path=redirect_path)
        return RedirectResponse("/login/stay-signed-in", status_code=303)
    request.session.clear()
    request.session["user"] = identity
    finish_browser_login(request.session, settings, db=db)
    request.session["csrf_token"] = secrets.token_urlsafe(32)
    return RedirectResponse(redirect_path, status_code=303)


@app.get("/login/stay-signed-in")
async def stay_signed_in_page(request: Request, db: Session = Depends(get_db)):
    if request.session.get("user"):
        return RedirectResponse("/", status_code=303)
    ticket = request.session.get("pending_browser_auth")
    csrf = request.session.get("pending_browser_csrf")
    if not isinstance(ticket, str) or not isinstance(csrf, str):
        return RedirectResponse("/login", status_code=303)
    try:
        from models import PendingBrowserAuthenticationDB
        row = db.get(PendingBrowserAuthenticationDB,
                     hashlib.sha256(ticket.encode("ascii")).hexdigest())
        if row is None or row.expires_at <= int(datetime.now(timezone.utc).timestamp()):
            raise ValueError("Pending authentication expired")
        settings = read_provider_session_policy(db, row.auth_source, row.auth_provider_id)
        if not settings["offer_remember_me"]:
            # Changed while the user was answering: require a fresh login rather
            # than silently granting a new, unrequested session duration.
            raise ValueError("The session policy has changed")
    except (ValueError, UnicodeError):
        request.session.clear()
        return RedirectResponse("/login", status_code=303)
    def duration_label(seconds):
        if seconds >= 86400:
            days = seconds // 86400
            return f"{days} day" + ("s" if days != 1 else "")
        if seconds >= 3600:
            hours = seconds // 3600
            return f"{hours} hour" + ("s" if hours != 1 else "")
        minutes = seconds // 60
        return f"{minutes} minute" + ("s" if minutes != 1 else "")
    return templates.TemplateResponse(request, "stay_signed_in.html", {
        "request": request, "csrf_token": csrf,
        "standard_duration": duration_label(settings["duration_seconds"]),
        "remember_duration": duration_label(settings["remember_duration_seconds"]),
        **branding_context(db),
    }, headers={"Cache-Control": "no-store, private"})


@app.post("/login/stay-signed-in")
async def stay_signed_in_submit(request: Request, db: Session = Depends(get_db)):
    if request.session.get("user"):
        return RedirectResponse("/", status_code=303)
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        raise HTTPException(status_code=415, detail="Invalid confirmation form")
    raw = await request.body()
    if len(raw) > 2048:
        raise HTTPException(status_code=413, detail="Confirmation form too large")
    try:
        parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True, max_num_fields=4)
        if any(len(v) != 1 for v in parsed.values()):
            raise ValueError("Repeated confirmation field")
        csrf = parsed.get("csrf_token", [""])[0]
        selection = parsed.get("selection", [""])[0]
        # Verify the pending browser binding and CSRF before granting access.
        ticket = request.session.get("pending_browser_auth")
        from models import PendingBrowserAuthenticationDB
        if not isinstance(ticket, str):
            raise ValueError("No pending authentication")
        row = db.get(PendingBrowserAuthenticationDB,
                     hashlib.sha256(ticket.encode("ascii")).hexdigest())
        if row is None:
            raise ValueError("Pending authentication not found")
        policy = read_provider_session_policy(db, row.auth_source, row.auth_provider_id)
        if selection == "remember" and not policy["offer_remember_me"]:
            raise ValueError("Extended session is no longer available")
        identity, redirect_path, remember = consume_pending_authentication(
            request.session, db, session_secret, csrf, selection, commit=False)
        if identity.get("auth_source") in {"ldap", "oidc"}:
            if not managed_login_still_authorized(db, identity):
                raise ValueError("Identity provider authorization changed")
        # Re-read in case the policy changed during the pending request.
        policy = session_policy_for_user(db, identity)
        if remember and not policy["offer_remember_me"]:
            raise ValueError("Extended session disabled")
        request.session["user"] = identity
        finish_browser_login(request.session, policy, db=db, remember=remember)
        request.session["csrf_token"] = secrets.token_urlsafe(32)
        return RedirectResponse(redirect_path, status_code=303)
    except (ValueError, UnicodeError, KeyError, TypeError):
        db.rollback()
        # A failed confirmation requires a fresh login, even if the issuance
        # transaction rolled back after successfully consuming the ticket.
        if isinstance(locals().get("ticket"), str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", ticket):
            from models import PendingBrowserAuthenticationDB
            db.query(PendingBrowserAuthenticationDB).filter(
                PendingBrowserAuthenticationDB.token_hash == hashlib.sha256(ticket.encode("ascii")).hexdigest()
            ).delete(synchronize_session=False)
            db.commit()
        request.session.clear()
        reference = new_reference()
        logger.warning("Pending authentication rejected: code=OSW-AUTH-003 reference=%s", reference)
        return RedirectResponse("/login?error=authentication_failed", status_code=303,
                                headers={**diagnostic_headers("OSW-AUTH-003"),
                                         "X-OSW-Correlation-ID": reference,
                                         "Cache-Control": "no-store, private"})


@app.get("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    if request.session.get("user"):
        return RedirectResponse(url="/", status_code=303)
    if request.session.get("pending_browser_auth"):
        return RedirectResponse(url="/login/stay-signed-in", status_code=303)
    if _web_admin_setup_pending(db):
        return RedirectResponse("/setup", status_code=303)
    return login_page(
        request,
        request.query_params.get("error") in {"invalid_credentials", "authentication_failed"},
        db=db,
    )


@app.get("/login/oidc/{provider_id}")
async def managed_oidc_login(provider_id: str, request: Request, db: Session = Depends(get_db)):
    if request.session.get("user"):
        return RedirectResponse(url="/", status_code=303)
    # The path carries the public web slug; everything below uses the internal ID.
    provider_meta = provider_slugs.web_provider(db, provider_id)
    if provider_meta is None or not provider_meta.is_enabled or provider_meta.provider_type not in {"authentik", "oidc"}:
        return RedirectResponse(url="/login?error=authentication_failed", status_code=303)
    provider_id = provider_meta.id
    try:
        client, config = managed_oidc_client(provider_id)
        request.session["pending_managed_login"] = {"provider_id": provider_id}
        return await client.authorize_redirect(request, config["OIDC_REDIRECT_URI"])
    except Exception as exc:
        logger.warning("Managed OIDC sign-in could not start (%s)", type(exc).__name__)
        request.session.clear()
        return RedirectResponse(url="/login?error=authentication_failed", status_code=303)


@app.post("/login")
async def login_submit(request: Request, db: Session = Depends(get_db)):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        raise HTTPException(status_code=415, detail="Login form must be URL encoded")
    try:
        form_data = parse_qs((await request.body()).decode("utf-8"), keep_blank_values=True, max_num_fields=8)
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid login form")
    form = {key: values[0] for key, values in form_data.items() if values}
    expected_csrf = request.session.pop("login_csrf", None)
    supplied_csrf = form.get("csrf_token", "")
    if (
        not isinstance(expected_csrf, str)
        or not isinstance(supplied_csrf, str)
        or not hmac.compare_digest(expected_csrf, supplied_csrf)
    ):
        raise HTTPException(status_code=403, detail="CSRF validation failed")

    submitted_email = form.get("email", "")
    submitted_email = submitted_email.strip().casefold() if isinstance(submitted_email, str) else ""
    submitted_password = form.get("password", "")
    if not is_valid_email(submitted_email) or not isinstance(submitted_password, str) or len(submitted_password) > 1024:
        request.session.clear()
        return login_page(request, True, 401, db)

    # The web-provisioned account overrides only the former local .env login;
    # previously configured .env credentials remain valid until migration.
    web_admin = db.get(LocalAdminDB, 1) if hasattr(db, "get") else None
    local_email = web_admin.email if web_admin is not None else LOCAL_ADMIN_EMAIL
    local_hash = web_admin.password_hash if web_admin is not None else LOCAL_ADMIN_PASSWORD_HASH
    if local_hash and hmac.compare_digest(submitted_email, local_email):
        if not verify_local_admin_password(submitted_password, local_hash):
            request.session.clear()
            return login_page(request, True, 401, db)
        request.session.clear()
        request.session["user"] = {
            "sub": f"local-admin:{local_email}",
            "email": local_email,
            "name": local_email.split("@", 1)[0],
            "groups": ["signature-admins"],
            "attributes": {},
            "auth_source": "local",
            "issued_at": int(datetime.now(timezone.utc).timestamp()),
        }
        return _finish_authenticated_signin(request, db)

    email_domain = submitted_email.rsplit("@", 1)[1]
    domain = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == email_domain).first()
    provider_id = domain.authentication_provider_id if domain else None
    if provider_id and (domain is None or not domain.is_active):
        request.session.clear()
        return login_page(request, True, 401, db)
    if provider_id:
        provider_meta = db.get(IdentityProviderDB, provider_id)
        if provider_meta is None or not provider_meta.is_enabled:
            request.session.clear()
            return login_page(request, True, 401, db)
        if provider_meta.provider_type == "ldap":
            try:
                identity = await identity_provider_registry.authenticate(provider_id, submitted_email, submitted_password)
            except Exception as exc:
                logger.warning("LDAP sign-in unavailable (%s)", type(exc).__name__)
                identity = None
            if identity is None:
                request.session.clear()
                return login_page(request, True, 401, db)
            groups = sorted(identity.groups)
            if not valid_oidc_groups(groups):
                request.session.clear()
                return login_page(request, True, 401, db)
            mapped_roles = resolve_provider_roles(db, provider_id, groups)
            if not mapped_roles:
                request.session.clear()
                return login_page(request, True, 401, db)
            display_name = " ".join(part for part in (identity.first_name, identity.last_name) if part).strip()
            claims = identity.claims if isinstance(identity.claims, dict) else {}
            stable_dn = str(claims.get("distinguishedname") or submitted_email)[:255]
            request.session.clear()
            request.session["user"] = {
                "sub": f"ldap:{provider_id}:{stable_dn}",
                "email": submitted_email,
                "email_verified": True,
                "name": display_name or submitted_email.split("@", 1)[0],
                "groups": browser_role_groups_for_roles(mapped_roles),
                "ldap_groups": groups,
                "idp_roles": sorted(role.value for role in mapped_roles),
                "attributes": {
                    "phone": identity.phone[:256],
                    "title": identity.title[:256],
                },
                "auth_source": "ldap",
                "auth_provider_id": provider_id,
                "issued_at": int(datetime.now(timezone.utc).timestamp()),
            }
            return _finish_authenticated_signin(request, db)
        if provider_meta.provider_type in {"authentik", "oidc"}:
            try:
                client, config = managed_oidc_client(provider_id)
                request.session["pending_managed_login"] = {
                    "email": submitted_email,
                    "provider_id": provider_id,
                }
                return await client.authorize_redirect(request, config["OIDC_REDIRECT_URI"])
            except Exception as exc:
                logger.warning("Managed OIDC sign-in could not start (%s)", type(exc).__name__)
                request.session.clear()
                return login_page(request, True, 401, db)
        request.session.clear()
        return login_page(request, True, 401, db)

    request.session.clear()
    return login_page(request, True, 401, db)


async def managed_oidc_callback(provider_id: str, request: Request, db: Session = Depends(get_db)):
    try:
        # The path carries the public web slug; everything below uses the internal ID.
        provider_meta = provider_slugs.web_provider(db, provider_id)
        if provider_meta is not None:
            provider_id = provider_meta.id
        pending = request.session.get("pending_managed_login")
        if not isinstance(pending, dict) or pending.get("provider_id") != provider_id:
            raise ValueError("OIDC login state does not match the selected provider")
        expected_email = pending.get("email")
        if expected_email is not None and not isinstance(expected_email, str):
            raise ValueError("OIDC login state has an invalid email")
        if provider_meta is None or not provider_meta.is_enabled or provider_meta.provider_type not in {"authentik", "oidc"}:
            raise ValueError("OIDC provider is no longer enabled")
        client, _config = managed_oidc_client(provider_id)
        token = await client.authorize_access_token(request)
        user = token.get("userinfo")
        email, groups = _valid_oidc_identity(user, expected_email)
        domain = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == email.rsplit("@", 1)[1]).first()
        if domain is None or not domain.is_active or domain.authentication_provider_id != provider_id:
            raise ValueError("Email domain is no longer assigned to this OIDC provider")
        mapped_roles = resolve_provider_roles(db, provider_id, groups)
        if not mapped_roles:
            raise ValueError("OIDC account has no permitted group role mapping")
        # OIDC proof lifetime is an independent ceiling. An absent provider
        # token expiry does not grant a multi-day identity proof by default.
        issued_at = int(datetime.now(timezone.utc).timestamp())
        expires_at = issued_at + SESSION_TTL_SECONDS
        provider_expiry = token.get("expires_at")
        if provider_expiry is not None:
            if (isinstance(provider_expiry, bool) or
                    not isinstance(provider_expiry, (int, float)) or
                    not (issued_at < provider_expiry < float("inf"))):
                raise ValueError("OIDC token expired or has invalid expiration")
            expires_at = int(provider_expiry)
        id_token_expiry = user.get("exp")
        if id_token_expiry is not None:
            if (isinstance(id_token_expiry, bool)
                    or not isinstance(id_token_expiry, (int, float))
                    or not (issued_at < id_token_expiry < float("inf"))):
                raise ValueError("OIDC ID token has invalid expiration")
            expires_at = min(expires_at, int(id_token_expiry))
        raw_attributes = user.get("attributes")
        if not isinstance(raw_attributes, dict):
            raw_attributes = {}
        safe_attributes = {
            key: value[:256] if isinstance(value, str) else ""
            for key in ("phone", "title")
            if isinstance((value := raw_attributes.get(key)), str)
        }
        if provider_meta.provider_type == "oidc":
            def claim_text(value):
                return value[:256] if isinstance(value, str) else ""

            display_name = claim_text(user.get("name"))
            first_name = claim_text(user.get("given_name") or user.get("first_name"))
            last_name = claim_text(user.get("family_name") or user.get("last_name"))
            if not first_name and not last_name and display_name:
                name_parts = display_name.split(None, 1)
                first_name = name_parts[0][:256]
                last_name = name_parts[1][:256] if len(name_parts) > 1 else ""
            title = claim_text(user.get("title") or raw_attributes.get("title"))
            phone = claim_text(user.get("phone_number") or user.get("phone") or raw_attributes.get("phone"))
            safe_custom_attributes = {}
            for key, value in list(raw_attributes.items())[:32]:
                if not isinstance(key, str) or not key or len(key) > 64:
                    continue
                if isinstance(value, str):
                    safe_custom_attributes[key] = value[:256]
                elif isinstance(value, list) and len(value) <= 16 and all(isinstance(item, str) for item in value):
                    safe_custom_attributes[key] = [item[:256] for item in value]
            safe_claims = {"email": email, "email_verified": True, "groups": groups}
            for key in ("name", "preferred_username", "given_name", "family_name", "locale", "department", "job_title"):
                if isinstance(user.get(key), str):
                    safe_claims[key] = user[key][:256]
            cache_key = f"{provider_id}:{email}"
            cached = db.get(IdentityCacheDB, cache_key)
            if cached is None:
                cached = IdentityCacheDB(email=cache_key)
                db.add(cached)
            cached.principal_id = f"{provider_id}:oidc:{hashlib.sha256(str(user['sub']).encode('utf-8')).hexdigest()}"
            cached.first_name = first_name
            cached.last_name = last_name
            cached.title = title
            cached.phone = phone
            cached.groups = groups
            cached.claims = safe_claims
            cached.attributes = safe_custom_attributes
            cached.updated_at = datetime.now(timezone.utc)
            db.commit()
            safe_attributes = {"phone": phone, "title": title}
        request.session.clear()
        request.session["user"] = {
            "sub": f"oidc:{provider_id}:{str(user['sub'])[:220]}",
            "email": email,
            "email_verified": True,
            "name": str(user.get("name") or "")[:256],
            "groups": browser_role_groups_for_roles(mapped_roles),
            "oidc_groups": groups,
            "idp_roles": sorted(role.value for role in mapped_roles),
            "attributes": safe_attributes,
            "auth_source": "oidc",
            "auth_provider_id": provider_id,
            "oidc_subject_hash": correlation_hash(user["sub"]),
            "oidc_sid_hash": correlation_hash(user["sid"]) if user.get("sid") else None,
            "issued_at": issued_at,
        }
    except Exception as exc:
        logger.warning(
            "Managed OIDC callback rejected for provider %s (reason=%s, type=%s)",
            provider_id, _oidc_callback_failure_code(exc), type(exc).__name__,
        )
        request.session.clear()
        return RedirectResponse(url="/login?error=authentication_failed", status_code=303)
    return _finish_authenticated_signin(request, db)


@app.post("/auth/{provider_id}/backchannel-logout")
async def oidc_backchannel_logout(provider_id: str, request: Request, db: Session = Depends(get_db)):
    """Unauthenticated transport; the signed logout token authenticates the IdP."""
    try:
        provider = provider_slugs.web_provider(db, provider_id)
        if provider is None or not provider.is_enabled or provider.provider_type not in {"oidc", "authentik"}:
            raise ValueError("Unknown logout provider")
        provider_id = provider.id
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise ValueError("Invalid logout content type")
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 20000:
                raise ValueError("Logout request too large")
        form = parse_qs(raw.decode("utf-8"), strict_parsing=True, max_num_fields=1)
        if set(form) != {"logout_token"} or len(form["logout_token"]) != 1:
            raise ValueError("Invalid logout form")
        client, config = managed_oidc_client(provider_id)
        metadata = await client.load_server_metadata()
        jwks = await client.fetch_jwk_set()
        event = validate_logout_token(form["logout_token"][0], metadata, jwks, config["OIDC_CLIENT_ID"])
        revoke_logout_event(db, provider_id, event)
    except Exception as exc:
        db.rollback()
        logger.warning("OIDC logout rejected (%s)", type(exc).__name__)
        return JSONResponse({"error": "invalid_request"}, status_code=400,
                            headers={**diagnostic_headers("OSW-REQ-001"), "Cache-Control": "no-store"})
    return Response(status_code=200, headers={"Cache-Control": "no-store"})


app.add_api_route("/auth/{provider_id}", managed_oidc_callback, methods=["GET"], name="managed_oidc_callback")


@app.post("/logout")
async def logout(request: Request):
    user = request.session.get("user") or {}
    auth_source = user.get("auth_source")
    provider_id = user.get("auth_provider_id")
    if user.get("session_id"):
        try:
            with SessionLocal() as db:
                revoke_browser_session(db, user)
        except SQLAlchemyError as exc:
            logger.error("Browser session revocation failed (%s)", type(exc).__name__)
            request.session.clear()
            return JSONResponse({"detail": "Server could not revoke the browser session"}, status_code=503, headers=diagnostic_headers("OSW-DB-003"))
    request.session.clear()

    if auth_source == "oidc" and provider_id:
        try:
            client, config = managed_oidc_client(provider_id)
            metadata = await client.load_server_metadata()
            endpoint = metadata.get("end_session_endpoint") if isinstance(metadata, dict) else None
            endpoint_parts = urlsplit(str(endpoint or ""))
            if endpoint_parts.scheme != "https" or not endpoint_parts.hostname:
                raise ValueError("OIDC provider has no valid HTTPS end-session endpoint")
            callback_parts = urlsplit(config["OIDC_REDIRECT_URI"])
            post_logout_uri = config.get("OIDC_POST_LOGOUT_REDIRECT_URI") or urlunsplit((
                callback_parts.scheme, callback_parts.netloc, "/login", "", "",
            ))
            separator = "&" if "?" in endpoint else "?"
            logout_url = f"{endpoint}{separator}{urlencode({'post_logout_redirect_uri': post_logout_uri})}"
            return {"logout_url": logout_url}
        except Exception as exc:
            logger.warning("Managed OIDC logout could not be prepared (%s)", type(exc).__name__)
            return {"logout_url": "/login"}

    return {"logout_url": "/login"}


@app.get("/api/session/status", status_code=204)
def portal_session_status(request: Request):
    """Lightweight, non-cacheable check for the browser portal session."""
    require_portal_user(request)
    return Response(status_code=204, headers={"Cache-Control": "no-store, private"})


PORTAL_ADMIN_SECTION_ORDER = (
    "system", "identity-providers", "domains", "signatures",
    "signature-groups", "rules", "branding", "backups", "import-export",
)
PORTAL_ADMIN_SECTIONS = frozenset(PORTAL_ADMIN_SECTION_ORDER)
PORTAL_SECTION_PERMISSIONS = {
    "system": AccessCapability.SYSTEM_STATUS,
    "identity-providers": AccessCapability.PROVIDER_CONFIG,
    "domains": AccessCapability.ADMIN_READ,
    "signatures": AccessCapability.SIGNATURE_READ,
    "signature-groups": AccessCapability.GROUP_READ,
    "rules": AccessCapability.RULE_READ,
    "branding": AccessCapability.ADMIN_READ,
    "backups": AccessCapability.BACKUP,
    "import-export": AccessCapability.IMPORT_EXPORT,
}


def permitted_admin_sections(roles: frozenset[AccessRole]) -> tuple[str, ...]:
    return tuple(section for section in PORTAL_ADMIN_SECTION_ORDER
                 if has_permission(roles, PORTAL_SECTION_PERMISSIONS[section]))


def canonical_admin_section(value: str | None) -> str | None:
    aliases = {"imports": "import-export", "exports": "import-export", "scheduling": "rules"}
    value = aliases.get(value, value)
    return value if value in PORTAL_ADMIN_SECTIONS else None


@app.get("/")
@app.get("/user")
@app.get("/admin")
@app.get("/admin/{section}")
async def read_root(request: Request, db: Session = Depends(get_db), section: str | None = None):
    """Keep synchronous portal database work and template rendering off ASGI.

    A PostgreSQL session is owned by this request only; it is never shared
    concurrently between workers. SQLite keeps its historical originating-
    loop behavior for in-memory database/test compatibility.
    """
    if isinstance(db, Session) and db.get_bind().dialect.name == "sqlite":
        return await _render_portal_page(request, db, section)

    def process():
        # This worker has its own loop for optional async IdP attribute lookups.
        # Avoid blocking the ASGI loop on the synchronous ORM and Jinja calls.
        return asyncio.run(_render_portal_page(request, db, section))

    return await to_thread.run_sync(process)


async def _render_portal_page(request: Request, db: Session, section: str | None):
    user = request.session.get('user')
    if not user:
        return RedirectResponse(url='/login', status_code=303)
    csrf_token = request.session.setdefault("csrf_token", secrets.token_urlsafe(32))

    roles = roles_from_session(user)
    allowed_sections = permitted_admin_sections(roles)
    is_admin = bool(allowed_sections)
    is_user = has_permission(roles, AccessCapability.PERSONAL_READ)
    is_full_admin = AccessRole.ADMINISTRATOR in roles
    if not is_admin and not is_user:
        return templates.TemplateResponse(request, "error.html", {"request": request, "message": "You do not have permission to access the Signature Portal.", "csrf_token": csrf_token}, status_code=403)

    path = request.url.path
    # Keep old query bookmarks functional, but always use canonical path URLs.
    if path == "/":
        legacy_view = request.query_params.get("view")
        legacy_section = canonical_admin_section(request.query_params.get("section"))
        target = "/user" if is_user else "/admin/" + allowed_sections[0]
        if is_admin and (legacy_view == "admin" or (legacy_view is None and legacy_section)):
            target = "/admin/" + (legacy_section if legacy_section in allowed_sections else allowed_sections[0])
        return RedirectResponse(url=target, status_code=303)
    if path == "/user":
        if not is_user:
            raise HTTPException(status_code=403, detail="Personal signature access required", headers=diagnostic_headers("OSW-AUTH-006"))
        if request.query_params.get("view") == "admin" and is_admin:
            legacy_section = canonical_admin_section(request.query_params.get("section"))
            target = legacy_section if legacy_section in allowed_sections else allowed_sections[0]
            return RedirectResponse(url="/admin/" + target, status_code=303)
    else:
        if not is_admin:
            raise HTTPException(status_code=403, detail="Administrative capability required", headers=diagnostic_headers("OSW-AUTH-008"))
        if section is None and path == "/admin" and "system" not in allowed_sections:
            return RedirectResponse(url="/admin/" + allowed_sections[0], status_code=303)
        if section is not None:
            canonical = canonical_admin_section(section)
            if canonical is None:
                raise HTTPException(status_code=404, detail="Unknown administrator section")
            if canonical not in allowed_sections:
                raise HTTPException(status_code=403, detail="Section access denied", headers=diagnostic_headers("OSW-AUTH-009"))
            if canonical != section:
                return RedirectResponse(url="/admin/" + canonical, status_code=303)
        if request.query_params.get("section"):
            canonical = canonical_admin_section(request.query_params.get("section"))
            if canonical:
                if canonical not in allowed_sections:
                    raise HTTPException(status_code=403, detail="Section access denied", headers=diagnostic_headers("OSW-AUTH-009"))
                return RedirectResponse(url="/admin/" + canonical, status_code=303)

    brand = branding_context(db)
    has_logo = brand["has_logo"]
    has_favicon = brand["has_favicon"]
    app_name = brand["app_name"]
    app_color = brand["app_color"]

    attributes = user.get('attributes', {}) if user else {}
    phone = attributes.get('phone', 'Not Set')
    title = attributes.get('title', 'Not Set')

    name = user.get('name', '')
    name_parts = name.split(' ')
    first_name = name_parts[0] if name_parts else ''
    last_name = ' '.join(name_parts[1:]) if len(name_parts) > 1 else ''
    email = user.get('email', '')
    
    email = email.strip().casefold() if isinstance(email, str) else ""
    domain_part = email.rsplit("@", 1)[-1] if "@" in email else ""
    domain_obj = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == domain_part).first()
    if domain_obj and domain_obj.identity_provider_id:
        profile = await get_identity_attributes(db, email, domain_obj.identity_provider_id)
        first_name = profile.first_name or first_name
        last_name = profile.last_name or last_name
        phone = profile.phone or "Not Set"
        title = profile.title or "Not Set"
    override_obj = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email) == email).first()
    
    can_edit = False
    lock_reason = "Your email domain is not registered in this system."
    
    if override_obj and override_obj.is_disabled:
        lock_reason = "Your signature has been explicitly disabled by an administrator."
    elif domain_obj:
        if not domain_obj.is_active:
            lock_reason = "Signatures for your domain are currently disabled by the administrator."
        elif not domain_obj.allow_overrides:
            lock_reason = "Custom overrides are disabled. Rules and schedules determine the managed signature."
        elif is_user:
            can_edit = True
            lock_reason = ""
        else:
            lock_reason = "Personal signature access requires the User role."
    
    setup_config = db.get(SystemSetupDB, 1)
    # Only web-bootstrapped deployments should force first-run navigation.
    # Established .env/OIDC administrators must retain their existing landing page.
    first_run_wizard = (
        is_full_admin and db.get(LocalAdminDB, 1) is not None
        and (setup_config is None or not setup_config.setup_completed)
    )
    return templates.TemplateResponse(request, "index.html", {
        "request": request, "has_logo": has_logo, "has_favicon": has_favicon, "app_name": app_name, "app_color": app_color,
        "user": user, "is_admin": is_admin, "is_user": is_user,
        "allowed_admin_sections": allowed_sections,
        "can_write_signatures": has_permission(roles, AccessCapability.SIGNATURE_WRITE),
        "can_write_groups": has_permission(roles, AccessCapability.GROUP_WRITE),
        "can_write_rules": has_permission(roles, AccessCapability.RULE_WRITE),
        "can_manage_system": is_full_admin,
        "can_import_privileged": is_full_admin,
        "phone": phone, "title": title, "first_name": first_name, "last_name": last_name,
        "can_edit": can_edit, "lock_reason": lock_reason, "csrf_token": csrf_token,
        "idp_setup_required": is_full_admin and db.query(IdentityProviderDB).count() == 0,
        "mail_setup_required": first_run_wizard
    })

# --- API Endpoints ---
@app.get("/api/admin/signature-domains")
def list_signature_domains(request: Request, db: Session = Depends(get_db)):
    """Minimal read-only catalog domain labels, not domain configuration."""
    require_capability(request, AccessCapability.SIGNATURE_READ)
    return [{"id": item.id, "domain_name": item.domain_name,
             "is_active": item.is_active}
            for item in db.query(DomainDB).order_by(DomainDB.domain_name.asc()).all()]


@app.get("/domains/")
def read_domains(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    domains = db.query(DomainDB).order_by(DomainDB.domain_name.asc()).all()
    return [
        {
            "id": item.id,
            "domain_name": item.domain_name,
            "is_active": item.is_active,
            "allow_overrides": item.allow_overrides,
            "inject_on_replies": item.inject_on_replies,
            "trim_whitespace": item.trim_whitespace,
            "strip_device_signatures": item.strip_device_signatures,
            "signature_required": item.signature_required,
            "inline_image_mode": item.inline_image_mode,
            "identity_provider_id": item.identity_provider_id,
            "authentication_provider_id": item.authentication_provider_id,
            "fallback_values": item.fallback_values or {},
            "template_html": item.template_html_source if item.template_html_source is not None else (item.template_html or ""),
        }
        for item in domains
    ]

def _authorize_adapter_request(
    db: Session,
    x_engine_key: Optional[str],
    *,
    required_scope: str,
    adapter_id: Optional[str] = None,
):
    """Authenticate an adapter via per-adapter credential (preferred) or legacy ENGINE_API_KEY."""
    from core.adapter_registration import verify_adapter_credential
    cred = verify_adapter_credential(
        db,
        x_engine_key,
        required_scope=required_scope,
        adapter_id=adapter_id,
    )
    if cred is not None:
        try:
            db.commit()
        except Exception:
            db.rollback()
        return "adapter", cred
    if ENGINE_API_KEY and hmac.compare_digest(
        (x_engine_key or "").encode("utf-8"),
        ENGINE_API_KEY.encode("utf-8"),
    ):
        return "legacy", None
    return None, None


class AdapterRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token: str = Field(min_length=32, max_length=256)
    target_root: Optional[str] = Field(default=None, max_length=512)
    adapter_type: str = Field(default="mailcow_rspamd", max_length=32)


@app.post("/api/v1/adapter/register")
def register_adapter(
    payload: AdapterRegisterRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    """Atomically redeem a short-lived single-use registration token for dedicated adapter credentials."""
    from core.adapter_registration import RegistrationError, redeem_registration_token
    response.headers["Cache-Control"] = "no-store, private"
    try:
        cred, raw_secret = redeem_registration_token(
            db,
            payload.token,
            target_root=payload.target_root,
            adapter_type=payload.adapter_type,
        )
        db.commit()
    except RegistrationError as exc:
        db.rollback()
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
            headers=diagnostic_headers(exc.code),
        ) from None
    return {
        "adapter_id": cred.adapter_id,
        "credential_id": cred.id,
        "adapter_credential": raw_secret,
        "adapter_type": cred.adapter_type,
        "target_root": cred.target_root,
    }


@app.post("/api/v1/adapter/revoke")
def self_revoke_adapter(
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    """Allow an adapter to revoke only its own dedicated credential during uninstall --all."""
    from core.adapter_registration import self_revoke_adapter_credential
    response.headers["Cache-Control"] = "no-store, private"
    cred = self_revoke_adapter_credential(db, x_engine_key)
    if cred is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or already revoked adapter credential",
            headers=diagnostic_headers("OSW-ADP-027"),
        )
    db.commit()
    return {
        "revoked": True,
        "adapter_id": cred.adapter_id,
        "credential_id": cred.id,
    }


@app.get("/api/v1/engine/compatibility")
def engine_adapter_compatibility(
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    x_adapter_id: Optional[str] = Header(None, alias="X-Adapter-Id"),
    db: Session = Depends(get_db),
):
    """Minimal authenticated release facts for adapter compatibility checks."""
    auth_kind, _ = _authorize_adapter_request(
        db, x_engine_key, required_scope="adapter:compatibility", adapter_id=x_adapter_id
    )
    if not auth_kind:
        raise HTTPException(status_code=401, detail="Unauthorized", headers=diagnostic_headers("OSW-ADP-017"))
    tag, revision, _ = engine_identity()
    if not tag:
        raise HTTPException(status_code=503, detail="Verified release identity unavailable", headers=diagnostic_headers("OSW-ADP-008"))
    response.headers["Cache-Control"] = "no-store, private"
    return {"schema_version": 1, "engine_version": tag, "source_commit": revision,
            "engine_api": "v1", "policy_write": "v2"}


@app.get("/api/v1/engine/adapter-manifest")
def engine_adapter_manifest(
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    x_adapter_id: Optional[str] = Header(None, alias="X-Adapter-Id"),
    db: Session = Depends(get_db),
):
    """Authenticated source inventory; staged, not an installation authorization."""
    auth_kind, _ = _authorize_adapter_request(
        db, x_engine_key, required_scope="adapter:manifest", adapter_id=x_adapter_id
    )
    if not auth_kind:
        raise HTTPException(status_code=401, detail="Unauthorized", headers=diagnostic_headers("OSW-ADP-017"))
    from core.adapter_build_manifest import load_build_manifest
    try:
        manifest = load_build_manifest()
    except (OSError, ValueError):
        raise HTTPException(status_code=503, detail="Adapter source inventory unavailable", headers=diagnostic_headers("OSW-ADP-009")) from None
    response.headers["Cache-Control"] = "no-store, private"
    return manifest


def _desired_mailcow_config(row):
    """The database is the sole source of desired settings."""
    if row is None or row.mail_server != "mailcow_rspamd":
        raise ValueError("Mailcow adapter not configured")
    settings = host_settings(row.adapter_bootstrap)
    return desired_config(settings.root, MailAdapterSystemSettings.validate_engine_url(row.engine_url or ""),
                          row.failure_policy or "enabled", settings.policy_sync_interval_seconds,
                          managed_adapter_settings(settings.adapter_settings))


@app.get("/api/v1/engine/adapter-config")
def engine_adapter_config(
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    x_adapter_id: Optional[str] = Header(None, alias="X-Adapter-Id"),
    db: Session = Depends(get_db),
):
    """Read desired configuration only; never return the shared API key."""
    auth_kind, _ = _authorize_adapter_request(
        db, x_engine_key, required_scope="adapter:config", adapter_id=x_adapter_id
    )
    if not auth_kind:
        raise HTTPException(status_code=401, detail="Unauthorized", headers=diagnostic_headers("OSW-ADP-017"))
    try:
        config = _desired_mailcow_config(db.get(SystemSetupDB, 1))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=409, detail="Mailcow configuration incomplete or invalid", headers=diagnostic_headers("OSW-ADP-010")) from None
    response.headers["Cache-Control"] = "no-store, private"
    return config


@app.post("/api/v1/engine/adapter-status")
async def report_adapter_status(
    request: Request,
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    x_adapter_id: Optional[str] = Header(None, alias="X-Adapter-Id"),
    db: Session = Depends(get_db),
):
    """Bounded self-report only; never execute host actions or grant mailflow proof."""
    auth_kind, cred = _authorize_adapter_request(
        db, x_engine_key, required_scope="adapter:status", adapter_id=x_adapter_id
    )
    if not auth_kind:
        raise HTTPException(status_code=401, detail="Unauthorized", headers=diagnostic_headers("OSW-ADP-017"))
    # Authenticate before parsing and never echo invalid report values.
    try:
        raw = await request.body()
        if len(raw) > 4096:
            raise ValueError("report too large")
        value = json.loads(raw, object_pairs_hook=unique_fields)
        if not isinstance(value, dict):
            raise ValueError("invalid report")
        report = (RuntimeReport if value.get("schema_version") == 2 else AdapterStatusReport).model_validate(value)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid adapter status report", headers=diagnostic_headers("OSW-ADP-011")) from None
    def persist():
        row = db.query(SystemSetupDB).filter(SystemSetupDB.id == 1).with_for_update().one_or_none()
        if row is None or row.mail_server != "mailcow_rspamd":
            raise HTTPException(status_code=409, detail="Mailcow adapter not configured", headers=diagnostic_headers("OSW-ADP-012"))
        try:
            settings = host_settings(row.adapter_bootstrap)
            if cred is not None and cred.target_root != settings.root:
                raise ValueError("Adapter credential target root mismatch")
            now = datetime.now(timezone.utc).timestamp()
            if isinstance(report, RuntimeReport):
                record, status = receive_runtime(row.adapter_status_report, report,
                                                  expected_root=settings.root, now_ms=int(now * 1000))
            else:
                if is_runtime_record(row.adapter_status_report):
                    raise ValueError("Legacy reports cannot replace runtime evidence")
                record, status = receive_adapter_status(row.adapter_status_report, report,
                                                         expected_root=settings.root, now=int(now))
        except (ValueError, TypeError, KeyError, AttributeError):
            raise HTTPException(status_code=409, detail="Adapter report rejected; review configuration and host clock", headers=diagnostic_headers("OSW-ADP-013")) from None
        row.adapter_status_report = record
        db.commit()
        return status
    status = await to_thread.run_sync(persist)
    portal_realtime_hub.publish("/api/admin/mail-adapter-setup")
    response.headers["Cache-Control"] = "no-store, private"
    return {"status": status, "evidence": "host_self_reported", "smtp_verified": False}


@app.get("/api/v1/mail/domain-policy")
def download_domain_failure_policy(
    request: Request,
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    x_adapter_id: Optional[str] = Header(None, alias="X-Adapter-Id"),
    db: Session = Depends(get_db),
):
    """Authenticated, no-store snapshot for mailserver-local fail-open exemptions."""
    auth_kind, _ = _authorize_adapter_request(
        db, x_engine_key, required_scope="adapter:policy", adapter_id=x_adapter_id
    )
    if not auth_kind and not is_admin_user(request):
        raise HTTPException(status_code=401, detail="Unauthorized", headers=diagnostic_headers("OSW-ADP-017"))
    from core.domain_failure_policy import build_snapshot
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return build_snapshot(db.query(DomainDB).all())


@app.post("/domains/")
def create_domain(domain: DomainCreate, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    normalized_domain = normalize_domain(domain.domain_name)
    for provider_id in (domain.identity_provider_id, domain.authentication_provider_id):
        if provider_id and db.get(IdentityProviderDB, provider_id) is None:
            raise HTTPException(status_code=422, detail="Identity provider not found", headers=diagnostic_headers("OSW-IDP-001"))
    _claim_provider_purpose(db, domain.identity_provider_id, provider_slugs.PROVISIONING)
    _claim_provider_purpose(db, domain.authentication_provider_id, provider_slugs.WEB)
    db_domain = DomainDB(domain_name=normalized_domain, is_active=domain.is_active, signature_required=domain.signature_required, inline_image_mode=domain.inline_image_mode, identity_provider_id=domain.identity_provider_id, authentication_provider_id=domain.authentication_provider_id, fallback_values=domain.fallback_values or {})
    db.add(db_domain)
    db.commit()
    db.refresh(db_domain)
    return db_domain

@app.put("/domains/{domain_id}")
def update_domain(domain_id: int, domain_update: DomainUpdate, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    db_domain = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
    if not db_domain: raise HTTPException(status_code=404)
    db_domain.is_active = domain_update.is_active
    db_domain.allow_overrides = domain_update.allow_overrides
    db_domain.inject_on_replies = domain_update.inject_on_replies
    db_domain.trim_whitespace = domain_update.trim_whitespace
    db_domain.strip_device_signatures = domain_update.strip_device_signatures
    if "signature_required" in domain_update.model_fields_set and domain_update.signature_required is not None:
        db_domain.signature_required = domain_update.signature_required
    if domain_update.inline_image_mode is not None:
        db_domain.inline_image_mode = domain_update.inline_image_mode
    if "fallback_values" in domain_update.model_fields_set:
        db_domain.fallback_values = domain_update.fallback_values or {}
    # Legacy master-template data is retained for rollback, but no longer edited by the UI.
    if domain_update.template_html is not None:
        db_domain.template_html_source = domain_update.template_html
        db_domain.template_html = sanitize_signature_html(domain_update.template_html)
    if "identity_provider_id" in domain_update.model_fields_set:
        if domain_update.identity_provider_id and db.get(IdentityProviderDB, domain_update.identity_provider_id) is None:
            raise HTTPException(status_code=422, detail="Identity provider not found", headers=diagnostic_headers("OSW-IDP-001"))
        _claim_provider_purpose(db, domain_update.identity_provider_id, provider_slugs.PROVISIONING)
        db_domain.identity_provider_id = domain_update.identity_provider_id
    if "authentication_provider_id" in domain_update.model_fields_set:
        if domain_update.authentication_provider_id and db.get(IdentityProviderDB, domain_update.authentication_provider_id) is None:
            raise HTTPException(status_code=422, detail="Authentication provider not found", headers=diagnostic_headers("OSW-IDP-002"))
        _claim_provider_purpose(db, domain_update.authentication_provider_id, provider_slugs.WEB)
        db_domain.authentication_provider_id = domain_update.authentication_provider_id
    db.commit()
    return {"status": "success"}

@app.delete("/domains/{domain_id}")
def delete_domain(domain_id: int, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    db_domain = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
    if db_domain:
        db.delete(db_domain)
        db.commit()
    return {"status": "deleted"}

@app.put("/domains/{domain_id}/identity-provider")
def assign_domain_identity_provider(domain_id: int, payload: dict, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    domain = db.get(DomainDB, domain_id)
    if domain is None: raise HTTPException(status_code=404, detail="Domain not found", headers=diagnostic_headers("OSW-DOM-002"))
    provider_id = payload.get("identity_provider_id")
    if provider_id is not None and (not isinstance(provider_id, str) or db.get(IdentityProviderDB, provider_id) is None):
        raise HTTPException(status_code=422, detail="Identity provider not found", headers=diagnostic_headers("OSW-IDP-001"))
    _claim_provider_purpose(db, provider_id, provider_slugs.PROVISIONING)
    domain.identity_provider_id = provider_id
    db.commit()
    return {"domain_id": domain_id, "identity_provider_id": provider_id}


@app.put("/domains/{domain_id}/authentication-provider")
def assign_domain_authentication_provider(domain_id: int, payload: dict, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    domain = db.get(DomainDB, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Domain not found", headers=diagnostic_headers("OSW-DOM-002"))
    provider_id = payload.get("authentication_provider_id")
    if provider_id is not None and (not isinstance(provider_id, str) or db.get(IdentityProviderDB, provider_id) is None):
        raise HTTPException(status_code=422, detail="Authentication provider not found", headers=diagnostic_headers("OSW-IDP-002"))
    _claim_provider_purpose(db, provider_id, provider_slugs.WEB)
    domain.authentication_provider_id = provider_id
    db.commit()
    return {"domain_id": domain_id, "authentication_provider_id": provider_id}


@app.get("/api/my-signature")
def get_my_signature(request: Request, db: Session = Depends(get_db)):
    user = require_signature_user(request)
    email = normalized_user_email(user)
    override = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email) == email).first()
    return {"html_content": (override.html_content_source if override.html_content_source is not None else sanitize_signature_html(override.html_content)) if override else ""}

async def _portal_effective_signature(db: Session, email: str) -> dict:
    # A preview never changes the sender's group-rotation history.
    try:
        result = await resolve_signature_engine(
            db, normalize_engine_request(email),
            commit_selection=False, preview_only=True,
        )
    except SignatureEngineError as exc:
        raise _engine_http_exception(exc) from exc
    override = db.query(UserOverrideDB).filter(
        func.lower(UserOverrideDB.user_email) == email
    ).first()
    custom = override is not None and not override.is_disabled
    editor_source = (
        (override.html_content_source if override.html_content_source is not None
         else override.html_content)
        if custom else result.template_html
    )
    return {
        "html_content": editor_source,
        "preview_html": result.html,
        "has_override": custom,
        "source": "override" if custom else ("rule" if result.template_html else "none"),
    }


@app.get("/api/my-signature/effective")
async def get_effective_my_signature(request: Request, db: Session = Depends(get_db)):
    email = normalized_user_email(require_signature_user(request))
    return await _portal_effective_signature(db, email)


@app.get("/api/admin/users/{email}/effective-signature")
async def get_effective_admin_signature(email: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    try:
        normalized = normalize_engine_request(email).sender_email
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await _portal_effective_signature(db, normalized)


@app.post("/api/my-signature/preview")
async def preview_my_signature(req: OverrideUpdate, request: Request, db: Session = Depends(get_db)):
    email = normalized_user_email(require_signature_user(request))
    try:
        result = await resolve_signature_engine(
            db, normalize_engine_request(email),
            commit_selection=False, preview_only=True,
            preview_template_html=req.html_content,
        )
    except SignatureEngineError as exc:
        raise _engine_http_exception(exc) from exc
    return {"html": result.html, "rotation_state_changed": False}


@app.post("/api/admin/signature-preview")
async def preview_admin_user_signature(req: AdminOverrideSave, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    try:
        engine_request = normalize_engine_request(req.user_email)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        result = await resolve_signature_engine(
            db, engine_request, commit_selection=False, preview_only=True,
            preview_template_html=req.html_content,
        )
    except SignatureEngineError as exc:
        raise _engine_http_exception(exc) from exc
    return {"html": result.html, "rotation_state_changed": False}


def require_signature_editor(request: Request) -> dict:
    user = session_user(request)
    roles = roles_from_session(user)
    if not (
        has_permission(roles, AccessCapability.PERSONAL_WRITE)
        or has_permission(roles, AccessCapability.SIGNATURE_WRITE)
        or has_permission(roles, AccessCapability.ADMIN_WRITE)
    ):
        raise HTTPException(
            status_code=403,
            detail="Signature editing access required",
            headers=diagnostic_headers("OSW-AUTH-006"),
        )
    return user


@app.post("/api/signatures/validate")
def validate_signature_endpoint(req: SignatureValidateRequest, request: Request):
    require_signature_editor(request)
    validate_signature_template(req.html_content)
    return {"valid": True}


@app.post("/api/my-signature")
def save_my_signature(req: OverrideUpdate, request: Request, db: Session = Depends(get_db)):
    user = require_signature_user(request)
    email = normalized_user_email(user)
    domain_part = email.rsplit("@", 1)[-1]
    domain_obj = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == domain_part).first()
    if not domain_obj or not domain_obj.is_active or not domain_obj.allow_overrides:
        raise HTTPException(status_code=403, detail="Personal signature overrides are disabled for this domain", headers=diagnostic_headers("OSW-SIG-002"))
    override = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email) == email).first()
    if override and override.is_disabled:
        raise HTTPException(status_code=403, detail="Your personal signature has been disabled by an administrator", headers=diagnostic_headers("OSW-SIG-003"))
    validate_signature_template(req.html_content)
    safe_html = sanitize_signature_html(req.html_content)
    if override:
        override.html_content_source = req.html_content
        override.html_content = safe_html
    else:
        db.add(UserOverrideDB(user_email=email, html_content=safe_html, html_content_source=req.html_content))
    db.commit()
    return {"status": "success"}

@app.delete("/api/my-signature")
def delete_my_signature(request: Request, db: Session = Depends(get_db)):
    user = require_signature_user(request)
    email = normalized_user_email(user)
    domain_part = email.rsplit("@", 1)[-1]
    domain_obj = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == domain_part).first()
    if not domain_obj or not domain_obj.is_active or not domain_obj.allow_overrides:
        raise HTTPException(status_code=403, detail="Personal signature overrides are disabled for this domain", headers=diagnostic_headers("OSW-SIG-002"))
    override = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email) == email).first()
    if override and override.is_disabled:
        raise HTTPException(status_code=403, detail="Your personal signature has been disabled by an administrator", headers=diagnostic_headers("OSW-SIG-003"))
    if override:
        db.delete(override)
        db.commit()
        return {"status": "deleted"}
    return {"status": "not_found"}


class OIDCGroupRoleMappingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider_id: str = Field(min_length=1, max_length=64)
    group_value: str = Field(min_length=1, max_length=255)
    role: Literal["signature_user", "administrator", "signature_administrator", "auditor", "backup_administrator"]
    is_enabled: bool = True

    @field_validator("group_value")
    @classmethod
    def validate_group_value(cls, value: str) -> str:
        # Never normalize or case-fold group names: their meaning is exact.
        if not value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("OIDC group value must be a nonempty exact string without control characters")
        return value


def _oidc_mapping_admin(request: Request) -> None:
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")


def _oidc_mapping_provider(db: Session, provider_id: str) -> None:
    provider = db.get(IdentityProviderDB, provider_id)
    if provider is None or provider.provider_type not in {"authentik", "oidc", "ldap"}:
        raise HTTPException(status_code=422, detail="An existing identity provider is required", headers=diagnostic_headers("OSW-IDP-003"))


def _oidc_mapping_record(row: OIDCGroupRoleMappingDB) -> dict:
    return {"id": row.id, "provider_id": row.provider_id,
            "group_value": row.group_value, "role": row.role, "is_enabled": row.is_enabled}


class BrowserSessionSettingsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    duration_seconds: Literal[900, 1800, 3600, 28800, 86400, 604800, 2592000]
    offer_remember_me: bool
    # Optional only for existing two-field API clients. New Web Interface
    # forms always submit the third duration explicitly.
    remember_duration_seconds: Literal[900, 1800, 3600, 28800, 86400, 604800, 2592000] | None = None

    @model_validator(mode="after")
    def check_remember_duration(self):
        if (self.offer_remember_me and self.remember_duration_seconds is not None
                and self.remember_duration_seconds <= self.duration_seconds):
            raise ValueError("Remember me duration must exceed the standard session duration")
        return self


def _compatible_remember_duration(standard: int, extended: int | None,
                                  previous: int | None) -> int:
    if extended is not None:
        return extended
    if previous in SESSION_DURATIONS and previous > standard:
        return previous
    return next((v for v in SESSION_DURATIONS if v > standard), standard)


@app.get("/api/admin/local-browser-session-settings")
@app.get("/api/admin/browser-session-settings")  # Legacy endpoint: now local-only
def get_browser_session_settings(request: Request, db: Session = Depends(get_db)):
    _oidc_mapping_admin(request)
    return read_browser_settings(db)


@app.put("/api/admin/local-browser-session-settings")
@app.put("/api/admin/browser-session-settings")  # Legacy endpoint: now local-only
def set_browser_session_settings(payload: BrowserSessionSettingsInput, request: Request,
                                 db: Session = Depends(get_db)):
    _oidc_mapping_admin(request)
    # Retain the legacy route and RBAC/CSRF checks, but accept no writes.
    raise HTTPException(status_code=403, detail="Local administrator session policy is fixed")

@app.get("/api/admin/oidc-group-suggestions")
async def oidc_group_suggestions(request: Request, provider_id: str,
                                 db: Session = Depends(get_db)):
    """Optional Authentik picker; manual exact-claim input always remains valid."""
    _oidc_mapping_admin(request)
    _oidc_mapping_provider(db, provider_id)
    provider = db.get(IdentityProviderDB, provider_id)
    if provider.provider_type != "authentik":
        return {"available": False, "groups": [], "truncated": False}
    try:
        config = identity_provider_registry.get_config(provider_id)
        if not config.get("AUTHENTIK_URL") or not config.get("AUTHENTIK_API_TOKEN"):
            return {"available": False, "groups": [], "truncated": False}
        suggestions = AuthentikAttributeProvider(
            config["AUTHENTIK_URL"], config["AUTHENTIK_API_TOKEN"],
            timeout=float(config.get("AUTHENTIK_TIMEOUT", "5")),
        )
        groups, truncated = await suggestions.list_groups()
        return {"available": True, "groups": groups, "truncated": truncated}
    except (ProviderConfigError, IdentityProviderUnavailable, ValueError, TypeError) as exc:
        logger.warning("OIDC group picker unavailable (%s)", type(exc).__name__)
        raise HTTPException(status_code=502, detail="Authentik group suggestions are unavailable; enter the exact OIDC group claim manually", headers=diagnostic_headers("OSW-IDP-004")) from None


@app.get("/api/admin/oidc-role-mappings/roles")
def list_oidc_assignable_roles(request: Request):
    _oidc_mapping_admin(request)
    return [{"value": role.value, "label": ROLE_LABELS[role]}
            for role in ROLE_PRECEDENCE]


@app.get("/api/admin/oidc-role-mappings")
def list_oidc_role_mappings(request: Request, provider_id: Optional[str] = None,
                            db: Session = Depends(get_db)):
    _oidc_mapping_admin(request)
    query = db.query(OIDCGroupRoleMappingDB)
    if provider_id is not None:
        _oidc_mapping_provider(db, provider_id)
        query = query.filter(OIDCGroupRoleMappingDB.provider_id == provider_id)
    return [_oidc_mapping_record(row) for row in query.order_by(
        OIDCGroupRoleMappingDB.provider_id, OIDCGroupRoleMappingDB.group_value,
        OIDCGroupRoleMappingDB.role
    ).all()]


@app.post("/api/admin/oidc-role-mappings", status_code=201)
def create_oidc_role_mapping(payload: OIDCGroupRoleMappingInput, request: Request,
                             db: Session = Depends(get_db)):
    _oidc_mapping_admin(request)
    _oidc_mapping_provider(db, payload.provider_id)
    _claim_provider_purpose(db, payload.provider_id, provider_slugs.WEB)
    duplicate = db.query(OIDCGroupRoleMappingDB).filter_by(
        provider_id=payload.provider_id, group_value=payload.group_value,
        role=payload.role,
    ).first()
    if duplicate is not None:
        raise HTTPException(status_code=409, detail="OIDC provider/group mapping already exists", headers=diagnostic_headers("OSW-IDP-005"))
    # At most 128 distinct groups with five assignable roles each.
    if db.query(OIDCGroupRoleMappingDB).filter_by(provider_id=payload.provider_id).count() >= 640:
        raise HTTPException(status_code=422, detail="Provider group mapping limit reached (640)", headers=diagnostic_headers("OSW-IDP-006"))
    row = OIDCGroupRoleMappingDB(id=uuid.uuid4().hex, **payload.model_dump())
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="OIDC provider/group mapping conflict", headers=diagnostic_headers("OSW-IDP-007")) from None
    return _oidc_mapping_record(row)


@app.put("/api/admin/oidc-role-mappings/{mapping_id}")
def update_oidc_role_mapping(mapping_id: str, payload: OIDCGroupRoleMappingInput,
                             request: Request, db: Session = Depends(get_db)):
    _oidc_mapping_admin(request)
    row = db.get(OIDCGroupRoleMappingDB, mapping_id)
    if row is None:
        raise HTTPException(status_code=404, detail="OIDC mapping not found", headers=diagnostic_headers("OSW-IDP-008"))
    _oidc_mapping_provider(db, payload.provider_id)
    _claim_provider_purpose(db, payload.provider_id, provider_slugs.WEB)
    duplicate = db.query(OIDCGroupRoleMappingDB).filter(
        OIDCGroupRoleMappingDB.provider_id == payload.provider_id,
        OIDCGroupRoleMappingDB.group_value == payload.group_value,
        OIDCGroupRoleMappingDB.role == payload.role,
        OIDCGroupRoleMappingDB.id != mapping_id,
    ).first()
    if duplicate is not None:
        raise HTTPException(status_code=409, detail="OIDC provider/group mapping already exists", headers=diagnostic_headers("OSW-IDP-005"))
    for field, value in payload.model_dump().items():
        setattr(row, field, value)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="OIDC provider/group mapping conflict", headers=diagnostic_headers("OSW-IDP-007")) from None
    return _oidc_mapping_record(row)


@app.delete("/api/admin/oidc-role-mappings/{mapping_id}", status_code=204)
def delete_oidc_role_mapping(mapping_id: str, request: Request,
                             db: Session = Depends(get_db)):
    _oidc_mapping_admin(request)
    row = db.get(OIDCGroupRoleMappingDB, mapping_id)
    if row is None:
        raise HTTPException(status_code=404, detail="OIDC mapping not found", headers=diagnostic_headers("OSW-IDP-008"))
    db.delete(row)
    db.commit()
    return Response(status_code=204)


class IdPProvisioningGroupInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider_id: str = Field(min_length=1, max_length=64)
    group_value: str = Field(min_length=1, max_length=255)
    is_enabled: bool = True

    @field_validator("group_value")
    @classmethod
    def validate_group(cls, value: str) -> str:
        if not valid_oidc_groups([value]):
            raise ValueError("Invalid exact identity-provider group")
        return value


def _provisioning_group_record(row: IdPProvisioningGroupDB) -> dict:
    return {"id": row.id, "provider_id": row.provider_id,
            "group_value": row.group_value, "is_enabled": row.is_enabled}


@app.get("/api/admin/idp-provisioning-groups")
def list_idp_provisioning_groups(request: Request, provider_id: Optional[str] = None,
                                 db: Session = Depends(get_db)):
    require_capability(request, AccessCapability.PROVIDER_CONFIG)
    query = db.query(IdPProvisioningGroupDB)
    if provider_id is not None:
        _oidc_mapping_provider(db, provider_id)
        query = query.filter(IdPProvisioningGroupDB.provider_id == provider_id)
    return [_provisioning_group_record(row) for row in query.order_by(
        IdPProvisioningGroupDB.provider_id, IdPProvisioningGroupDB.group_value
    ).all()]


@app.post("/api/admin/idp-provisioning-groups", status_code=201)
def create_idp_provisioning_group(payload: IdPProvisioningGroupInput, request: Request,
                                  db: Session = Depends(get_db)):
    require_capability(request, AccessCapability.PROVIDER_CONFIG)
    _oidc_mapping_provider(db, payload.provider_id)
    _claim_provider_purpose(db, payload.provider_id, provider_slugs.PROVISIONING)
    existing = db.query(IdPProvisioningGroupDB).filter_by(
        provider_id=payload.provider_id, group_value=payload.group_value
    ).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Provisioning group already exists", headers=diagnostic_headers("OSW-IDP-009"))
    if db.query(IdPProvisioningGroupDB).filter_by(provider_id=payload.provider_id).count() >= 128:
        raise HTTPException(status_code=422, detail="Provider provisioning group limit reached (128)", headers=diagnostic_headers("OSW-IDP-010"))
    row = IdPProvisioningGroupDB(id=uuid.uuid4().hex, **payload.model_dump())
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Provisioning group conflict", headers=diagnostic_headers("OSW-IDP-011")) from None
    return _provisioning_group_record(row)


@app.put("/api/admin/idp-provisioning-groups/{group_id}")
def update_idp_provisioning_group(group_id: str, payload: IdPProvisioningGroupInput,
                                  request: Request, db: Session = Depends(get_db)):
    require_capability(request, AccessCapability.PROVIDER_CONFIG)
    row = db.get(IdPProvisioningGroupDB, group_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Provisioning group not found", headers=diagnostic_headers("OSW-IDP-012"))
    _oidc_mapping_provider(db, payload.provider_id)
    _claim_provider_purpose(db, payload.provider_id, provider_slugs.PROVISIONING)
    existing = db.query(IdPProvisioningGroupDB).filter(
        IdPProvisioningGroupDB.provider_id == payload.provider_id,
        IdPProvisioningGroupDB.group_value == payload.group_value,
        IdPProvisioningGroupDB.id != group_id,
    ).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Provisioning group conflict", headers=diagnostic_headers("OSW-IDP-011"))
    for field, value in payload.model_dump().items():
        setattr(row, field, value)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Provisioning group conflict", headers=diagnostic_headers("OSW-IDP-011")) from None
    return _provisioning_group_record(row)


@app.delete("/api/admin/idp-provisioning-groups/{group_id}", status_code=204)
def delete_idp_provisioning_group(group_id: str, request: Request,
                                  db: Session = Depends(get_db)):
    require_capability(request, AccessCapability.PROVIDER_CONFIG)
    row = db.get(IdPProvisioningGroupDB, group_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Provisioning group not found", headers=diagnostic_headers("OSW-IDP-012"))
    db.delete(row)
    db.commit()
    return Response(status_code=204)


@app.get("/api/admin/domains/{domain_id}/users")
async def list_domain_users(
    domain_id: int, request: Request, q: str = "", source: str = "all",
    page: int = 1, page_size: int = 20, db: Session = Depends(get_db),
):
    """Admin-only paginated user directory; never disclose credentials, claims or override HTML."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    domain = db.get(DomainDB, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Domain not found", headers=diagnostic_headers("OSW-DOM-002"))
    if page < 1 or page_size < 1 or page_size > 100 or len(q) > 200:
        raise HTTPException(status_code=422, detail="Invalid search or pagination", headers=diagnostic_headers("OSW-USR-001"))
    if source not in {"all", "ldap", "authentik", "local", "override"}:
        raise HTTPException(status_code=422, detail="Invalid source filter", headers=diagnostic_headers("OSW-USR-002"))
    suffix = "@" + domain.domain_name.strip().casefold()
    users: dict[str, dict] = {}

    def merge(email, display_name="", origin="local", is_disabled=None):
        if not isinstance(email, str):
            return
        normalized = email.strip().casefold()
        if not normalized.endswith(suffix) or normalized.count("@") != 1 or len(normalized) > 320:
            return
        item = users.setdefault(normalized, {
            "email": normalized, "display_name": "", "source": origin,
            "override_status": "None", "directory_disabled": False,
        })
        if display_name and (not item["display_name"] or origin in {"ldap", "authentik"}):
            item["display_name"] = str(display_name)[:256]
        if origin in {"ldap", "authentik"}:
            item["source"] = origin
        elif origin == "override" and item["source"] not in {"ldap", "authentik"}:
            item["source"] = "override"
        if is_disabled is not None:
            item["directory_disabled"] = bool(is_disabled)

    for cached in db.query(IdentityCacheDB).filter(
        func.lower(IdentityCacheDB.email).endswith(suffix, autoescape=True)
    ).all():
        email = (cached.email or "").rsplit(":", 1)[-1]
        merge(email, " ".join(filter(None, (cached.first_name, cached.last_name))), "local")
    if LOCAL_ADMIN_EMAIL:
        merge(LOCAL_ADMIN_EMAIL, origin="local")
    for override in db.query(UserOverrideDB).filter(
        func.lower(UserOverrideDB.user_email).endswith(suffix, autoescape=True)
    ).all():
        merge(override.user_email, origin="override")
        users[override.user_email.strip().casefold()]["override_status"] = (
            "Disabled" if override.is_disabled else "Configured"
        )

    warning = ""
    truncated = False
    provider = db.get(IdentityProviderDB, domain.identity_provider_id) if domain.identity_provider_id else None
    if provider and provider.is_enabled and provider.provider_type in {"ldap", "authentik"}:
        try:
            directory = identity_provider_registry.get(provider.id)
            if directory is None or not hasattr(directory, "list_users"):
                raise IdentityProviderUnavailable("Provider enumeration unavailable")
            directory_users, truncated = await directory.list_users(domain.domain_name)
            for account in directory_users:
                merge(account.get("email"), account.get("display_name", ""),
                      provider.provider_type, account.get("disabled", False))
        except (IdentityProviderUnavailable, ProviderConfigError, OSError, ValueError):
            warning = "Identity provider users could not be loaded; cached identities and overrides are shown."
    elif provider and provider.provider_type == "oidc":
        warning = "OpenID Connect has no standard user-list API; locally known identities are shown."
    else:
        warning = "No browsable identity provider is configured; locally known identities are shown."
    if truncated:
        warning = (warning + " " if warning else "") + "Identity provider result limit reached; the user list is incomplete."
    partial = bool(truncated or warning)

    needle = q.strip().casefold()
    filtered = [
        item for item in users.values()
        if (source == "all" or item["source"] == source)
        and (not needle or needle in item["email"] or needle in item["display_name"].casefold())
    ]
    filtered.sort(key=lambda item: (item["email"], item["source"]))
    begin = (page - 1) * page_size
    return {
        "items": filtered[begin:begin + page_size],
        "total": len(filtered), "page": page, "page_size": page_size,
        "warning": warning, "partial": partial,
    }


@app.get("/api/admin/overrides/{domain_name}")
def get_domain_overrides(domain_name: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    normalized_domain = normalize_domain(domain_name)
    overrides = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email).endswith("@" + normalized_domain, autoescape=True)).all()
    return [
        {
            "id": item.id,
            "user_email": item.user_email,
            "html_content": item.html_content_source if item.html_content_source is not None else sanitize_signature_html(item.html_content),
            "is_disabled": item.is_disabled,
        }
        for item in overrides
    ]

@app.post("/api/admin/overrides")
def save_admin_override(req: AdminOverrideSave, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    normalized_email = req.user_email.strip().casefold()
    if normalized_email.count("@") != 1 or any(ch.isspace() for ch in normalized_email):
        raise HTTPException(status_code=422, detail="Invalid email address", headers=diagnostic_headers("OSW-USR-003"))
    if not req.is_disabled:
        validate_signature_template(req.html_content)
    safe_html = sanitize_signature_html(req.html_content)
    override = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email) == normalized_email).first()
    if override:
        override.html_content_source = req.html_content
        override.html_content = safe_html
        override.is_disabled = req.is_disabled
    else: 
        db.add(UserOverrideDB(user_email=normalized_email, html_content=safe_html, html_content_source=req.html_content, is_disabled=req.is_disabled))
    db.commit()
    return {"status": "success"}

@app.delete("/api/admin/overrides/{override_id}")
def delete_admin_override(override_id: int, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    override = db.query(UserOverrideDB).filter(UserOverrideDB.id == override_id).first()
    if override:
        db.delete(override)
        db.commit()
    return {"status": "deleted"}


class OverrideBulkDeleteRequest(BaseModel):
    """Explicit, domain-scoped selection; never delete all records implicitly."""
    domain_name: str = Field(min_length=1, max_length=253)
    ids: list[int] = Field(min_length=1, max_length=5000)

    @field_validator("ids", mode="before")
    @classmethod
    def validate_selected_ids(cls, value):
        if (not isinstance(value, list) or not value
                or len(value) > 5000
                or any(type(item) is not int or item <= 0 for item in value)
                or len(value) != len(set(value))):
            raise ValueError("Select distinct, positive override IDs (maximum 5000).")
        return value


@app.post("/api/admin/overrides/bulk-delete")
def bulk_delete_admin_overrides(
    payload: OverrideBulkDeleteRequest, request: Request, db: Session = Depends(get_db),
):
    """Delete only the confirmed override IDs within the selected managed domain.

    One transaction guarantees a database error cannot leave a half-applied batch.
    Missing and out-of-domain records are reported individually, never deleted.
    """
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    domain_name = normalize_domain(payload.domain_name)
    if db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == domain_name).first() is None:
        raise HTTPException(status_code=404, detail="Managed domain not found", headers=diagnostic_headers("OSW-DOM-003"))
    found = {row.id: row for row in db.query(UserOverrideDB).filter(
        UserOverrideDB.id.in_(payload.ids)
    ).all()}
    deleted, not_found, out_of_scope = [], [], []
    for override_id in payload.ids:
        item = found.get(override_id)
        if item is None:
            not_found.append(override_id)
        elif not (item.user_email or "").strip().casefold().endswith("@" + domain_name):
            out_of_scope.append(override_id)
        else:
            db.delete(item)
            deleted.append(override_id)
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Override bulk removal transaction failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="No overrides removed; database transaction failed.", headers=diagnostic_headers("OSW-DB-002")) from exc
    # Effective signature resolution queries overrides from the database for
    # every request, so the next lookup immediately uses normal domain/rules.
    return {"deleted_ids": deleted, "not_found_ids": not_found,
            "out_of_scope_ids": out_of_scope}


@app.get("/api/admin/identity-providers")
def list_identity_providers(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    disk = {item["id"]: item for item in identity_provider_registry.list_configs()}
    rows = db.query(IdentityProviderDB).order_by(IdentityProviderDB.display_name.asc()).all()
    result = []
    for row in rows:
        safe = identity_provider_registry.describe(row.id) if row.id in disk else {
            "id": row.id, "display_name": row.display_name, "provider_type": row.provider_type,
            "is_enabled": row.is_enabled, "settings": {}, "secret_configured": False,
        }
        policy = db.get(IdPBrowserSessionPolicyDB, row.id)
        result.append({**safe, "slug": row.slug, "is_enabled": row.is_enabled, "configured": row.id in disk,
                       "browser_session_settings": {
                           "duration_seconds": policy.duration_seconds if policy else 3600,
                           "offer_remember_me": policy.offer_remember_me if policy else False,
                           "remember_duration_seconds": policy.remember_duration_seconds if policy else 28800,
                       }})
    return result


class IdentityProviderCreateRequest(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=120)
    provider_type: Literal["authentik", "oidc", "ldap"]
    settings: dict = Field(default_factory=dict)
    is_enabled: bool = True
    configuration_section: Literal["web", "provisioning"] | None = None
    browser_session_settings: BrowserSessionSettingsInput | None = None

    @model_validator(mode="after")
    def enforce_editor_boundary(self):
        if self.browser_session_settings is not None and self.configuration_section != "web":
            raise ValueError("Browser session settings belong exclusively to Web Interface")
        return self


def _write_provider_browser_policy(db: Session, provider_id: str,
                                   policy: BrowserSessionSettingsInput | None):
    row = db.query(IdPBrowserSessionPolicyDB).filter(
        IdPBrowserSessionPolicyDB.provider_id == provider_id).with_for_update().one_or_none()
    if row is None:
        row = IdPBrowserSessionPolicyDB(provider_id=provider_id, duration_seconds=3600,
                                         offer_remember_me=False, remember_duration_seconds=28800)
        db.add(row)
    if policy is not None:
        row.duration_seconds = policy.duration_seconds
        row.offer_remember_me = policy.offer_remember_me
        if not policy.offer_remember_me:
            # Disabled means the dormant value cannot be written. The UI omits
            # it entirely; legacy clients may echo the unchanged stored value.
            if (policy.remember_duration_seconds is not None
                    and policy.remember_duration_seconds != row.remember_duration_seconds):
                raise HTTPException(status_code=422, detail="Remember me duration is read-only when disabled")
            extended = row.remember_duration_seconds
        else:
            extended = _compatible_remember_duration(
                policy.duration_seconds, policy.remember_duration_seconds,
                row.remember_duration_seconds)
        if policy.offer_remember_me and extended <= policy.duration_seconds:
            raise HTTPException(status_code=422, detail="Remember me requires a longer duration")
        row.remember_duration_seconds = extended
        for source in ("ldap", "oidc"):
            constrain_issued_sessions(db, source, provider_id, policy.duration_seconds,
                                      policy.offer_remember_me, extended)


def _revoke_provider_sessions(db: Session, provider_id: str):
    db.query(BrowserSessionDB).filter(BrowserSessionDB.auth_provider_id == provider_id).delete(
        synchronize_session=False)
    db.query(PendingBrowserAuthenticationDB).filter(
        PendingBrowserAuthenticationDB.auth_provider_id == provider_id).delete(
        synchronize_session=False)


def _default_oidc_redirect_uri(db: Session, slug: str) -> str:
    """Callback URL from the saved public Engine URL and the actual route, or ""."""
    row = db.get(SystemSetupDB, 1)
    try:
        engine_url = MailAdapterSystemSettings.validate_engine_url(row.engine_url or "") if row else ""
    except ValueError:
        engine_url = ""
    origin = provider_slugs.public_origin(engine_url)
    return origin + app.url_path_for("managed_oidc_callback", provider_id=slug) if origin else ""


def _with_effective_redirect_uri(db: Session, provider_type: str, slug: str, settings: dict) -> dict:
    """Store a concrete URI so authorization and token exchange always agree.

    A later Engine URL change never silently alters a URI registered at the IdP.
    """
    if (provider_slugs.has_oidc_login(provider_type, settings)
            and not str(settings.get("OIDC_REDIRECT_URI") or "").strip()):
        default = _default_oidc_redirect_uri(db, slug)
        if default:
            return {**settings, "OIDC_REDIRECT_URI": default}
    return settings


def _identity_provider_conflict() -> HTTPException:
    return HTTPException(status_code=409, detail="Identity provider already exists",
                         headers=diagnostic_headers("OSW-IDP-013"))


def _claim_provider_purpose(db: Session, provider_id: str | None, purpose: str) -> None:
    """A provider must own its slug for every purpose it is used for."""
    if not provider_id:
        return
    try:
        provider_slugs.ensure(db, identity_provider_registry, provider_id, purpose)
    except (provider_slugs.SlugConflict, IntegrityError) as exc:
        db.rollback()
        raise _identity_provider_conflict() from exc


def _reserve_identity_provider(db: Session, payload, purposes: tuple[str, ...]) -> IdentityProviderDB:
    """Reserve the slug in SQL before touching .idp/.

    A concurrent duplicate fails on the unique index without affecting the other
    provider. One retry separates it from a mere collision of internal IDs with a
    provider that was created at the same time for the other purpose.
    """
    slug = payload.id
    for attempt in range(2):
        try:
            for purpose in purposes:
                provider_slugs.claim(db, identity_provider_registry, slug, purpose)
            row = IdentityProviderDB(
                id=provider_slugs.allocate_id(db, slug), display_name=payload.display_name,
                provider_type=payload.provider_type, is_enabled=payload.is_enabled,
                web_slug=slug if provider_slugs.WEB in purposes else None,
                provisioning_slug=slug if provider_slugs.PROVISIONING in purposes else None)
            db.add(row)
            db.flush()
            return row
        except (provider_slugs.SlugConflict, IntegrityError) as exc:
            db.rollback()
            if attempt or isinstance(exc, provider_slugs.SlugConflict):
                raise _identity_provider_conflict() from exc


@app.get("/api/admin/oidc-redirect-default")
def oidc_redirect_default(request: Request, db: Session = Depends(get_db)):
    """Default callback URL with a literal ``{slug}`` placeholder, or ""."""
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    return {"redirect_uri_template": _default_oidc_redirect_uri(db, "{slug}")}


@app.post("/api/admin/identity-providers", status_code=201)
def create_identity_provider(payload: IdentityProviderCreateRequest, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    slug = payload.id
    try: identity_provider_registry.validate_slug(slug)
    except ProviderConfigError as exc: raise HTTPException(status_code=422, detail=str(exc))
    purposes = provider_slugs.purposes_for(payload.provider_type, payload.configuration_section, payload.settings)
    row = _reserve_identity_provider(db, payload, purposes)
    provider_id = row.id
    try:
        settings = _with_effective_redirect_uri(db, payload.provider_type, slug, payload.settings)
        item = identity_provider_registry.save(provider_id, payload.display_name, payload.provider_type,
                                               settings, payload.is_enabled, route_slug=slug)
    except (ProviderConfigError, ValueError, OSError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    try:
        # The provider row and the policy's foreign-key row are committed (or
        # rolled back) in one transaction.
        row.display_name = item["display_name"]
        _write_provider_browser_policy(db, provider_id, payload.browser_session_settings)
        db.commit()
    except Exception:
        # Remove the files while the reservation still blocks another creator
        # of the same slug; afterwards they could be that request's files.
        try:
            identity_provider_registry.delete(provider_id)
        finally:
            db.rollback()
        raise
    return {**item, "slug": slug}


@app.put("/api/admin/identity-providers/{provider_id}")
def update_identity_provider(provider_id: str, payload: IdentityProviderCreateRequest, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    row = db.get(IdentityProviderDB, provider_id)
    if row is None or payload.id not in {row.id, row.slug}: raise HTTPException(status_code=404, detail="Identity provider not found", headers=diagnostic_headers("OSW-IDP-001"))
    if payload.provider_type != row.provider_type: raise HTTPException(status_code=422, detail="Provider type cannot be changed; create a new provider instead.", headers=diagnostic_headers("OSW-IDP-014"))
    slug = row.slug
    # Adding OIDC login needs the callback route; adding an API token makes the
    # record a profile source. Both require the slug for that purpose.
    if provider_slugs.has_oidc_login(row.provider_type, payload.settings):
        _claim_provider_purpose(db, provider_id, provider_slugs.WEB)
    if provider_slugs.has_provisioning_api(row.provider_type, payload.settings):
        _claim_provider_purpose(db, provider_id, provider_slugs.PROVISIONING)
    try:
        settings = _with_effective_redirect_uri(db, row.provider_type, slug, payload.settings)
        item = identity_provider_registry.save(provider_id, payload.display_name, payload.provider_type,
                                               settings, payload.is_enabled, route_slug=slug)
    except (ProviderConfigError, ValueError, OSError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    if row.is_enabled and not item["is_enabled"]:
        _revoke_provider_sessions(db, provider_id)
    row.display_name, row.provider_type, row.is_enabled = item["display_name"], item["provider_type"], item["is_enabled"]
    _write_provider_browser_policy(db, provider_id, payload.browser_session_settings)
    db.commit()
    return {**item, "slug": slug}


@app.post("/api/admin/identity-providers/{provider_id}/test")
async def test_identity_provider(provider_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    if db.get(IdentityProviderDB, provider_id) is None: raise HTTPException(status_code=404, detail="Identity provider not found", headers=diagnostic_headers("OSW-IDP-001"))
    try: await identity_provider_registry.test(provider_id)
    except Exception as exc:
        logger.warning("Identity provider test failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=422, detail="Connection test failed. Check settings and application logs.", headers=diagnostic_headers("OSW-IDP-015"))
    return {"status": "connected"}


@app.delete("/api/admin/identity-providers/{provider_id}")
def delete_identity_provider(provider_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request): raise HTTPException(status_code=403, detail="Admins only")
    row = db.get(IdentityProviderDB, provider_id)
    if row is None: raise HTTPException(status_code=404, detail="Identity provider not found", headers=diagnostic_headers("OSW-IDP-001"))
    if db.query(DomainDB).filter((DomainDB.identity_provider_id == provider_id) | (DomainDB.authentication_provider_id == provider_id)).first():
        raise HTTPException(status_code=409, detail="Unassign this provider from all domains before deleting it.", headers=diagnostic_headers("OSW-IDP-016"))
    identity_provider_registry.delete(provider_id)
    _revoke_provider_sessions(db, provider_id)
    db.delete(row); db.commit()
    return {"status": "deleted"}



def _public_system_settings(row: SystemSetupDB | None) -> dict:
    """Admin-only status; controller probes never establish adapter activity."""
    if row is None:
        return {
            "mail_server": "unconfigured", "failure_policy": "enabled",
            "monitoring_enabled": False,
            "monitoring_interval": 300, "controller_url": "", "engine_url": "",
            "setup_completed": False, "last_authenticated_at": None,
            "smtp_verified": False, "verification_scope": "no-live-mailflow-evidence",
            "connection_status": "Unverified",
            "last_monitor_status": "not_checked", "last_monitor_detail": "",
            "last_monitored_at": None,
            "evidence": adapter_evidence({"mail_server": "unconfigured"}),
        }
    now = datetime.now(timezone.utc)
    # Do not expose malformed historic URLs (including embedded credentials).
    invalid_fields = []
    try:
        engine_url = MailAdapterSystemSettings.validate_engine_url(row.engine_url or "")
    except ValueError:
        engine_url = ""
        invalid_fields.append("engine_url")
    try:
        controller_url = validate_controller_url(row.controller_url or "")
    except ValueError:
        controller_url = ""
        invalid_fields.append("controller_url")
    status = connection_label(row.last_authenticated_at, now=now)
    checked = row.last_monitored_at
    if checked is not None and checked.tzinfo is None:
        checked = checked.replace(tzinfo=timezone.utc)
    # Only a recent affirmative missing-symbol response is a confirmed error.
    # An inaccessible controller and idle SMTP traffic are not errors.
    if (row.monitoring_enabled and row.last_monitor_status == "missing"
            and checked is not None
            and 0 <= (now - checked).total_seconds() <= row.monitoring_interval * 2 + 15):
        status = "Error"
    return {
        "mail_server": row.mail_server,
        "failure_policy": row.failure_policy or "enabled",
        "monitoring_enabled": row.monitoring_enabled,
        "monitoring_interval": row.monitoring_interval,
        "controller_url": controller_url,
        "engine_url": engine_url,
        "review_fields": invalid_fields,
        "setup_completed": bool(row.setup_completed and row.last_authenticated_at),
        # Adapter activity proves an authenticated Engine call, not Rspamd
        # injection, Postfix acceptance, mailbox delivery or final DKIM.
        "smtp_verified": False,
        "verification_scope": "authenticated-engine-request-only",
        "last_authenticated_at": (row.last_authenticated_at.isoformat()
                                  if row.last_authenticated_at else None),
        "connection_status": status,
        "last_monitor_status": row.last_monitor_status,
        "last_monitor_detail": row.last_monitor_detail,
        "last_monitored_at": row.last_monitored_at.isoformat() if row.last_monitored_at else None,
        "evidence": adapter_evidence({
            "mail_server": row.mail_server,
            "monitoring_enabled": row.monitoring_enabled,
            "monitoring_interval": row.monitoring_interval,
            "last_monitored_at": row.last_monitored_at,
            "last_monitor_status": row.last_monitor_status,
            "last_authenticated_at": row.last_authenticated_at,
        }, now=now),
    }

def _adapter_state(row):
    """Project only Engine-owned target data and bounded host evidence."""
    stored = row.adapter_bootstrap if row is not None else None
    try:
        settings = host_settings(stored)
        valid = True
    except ValueError:
        settings, valid = HostSettings(), False
    desired = None
    selection = None
    reported = row.adapter_status_report if row is not None else None
    now = int(datetime.now(timezone.utc).timestamp())
    if row is not None and row.mail_server == "mailcow_rspamd":
        selection = resolve_release(allow_network=False)
        try:
            desired = _desired_mailcow_config(row)
        except (ValueError, TypeError, AttributeError):
            pass
    if is_runtime_record(reported):
        summary = summarize_runtime(reported, desired, selection, now_ms=now * 1000)
    else:
        summary = legacy_summary(reported, settings.root, now=now)
    return settings, selection, summary, desired, valid


def _admin_adapter_configuration(row: SystemSetupDB | None, *, allow_network=False) -> dict:
    result = _public_system_settings(row)
    settings, selection, summary, desired, valid = _adapter_state(row)
    result["bootstrap"] = settings.model_dump()
    target = selection.public() if selection is not None else None
    result["target"] = target
    if not valid:
        result.setdefault("review_fields", []).append("bootstrap")
    available, reason = command_options(desired, target, summary,
                                        key_available=bool(re.fullmatch(r"[!-~]{32,4096}", ENGINE_API_KEY or "")))
    if any(field != "controller_url" or result["monitoring_enabled"] for field in result.get("review_fields", [])):
        available = dict.fromkeys(available, False)
        reason = "Review and save the invalid stored fields before continuing."
    result["management"] = {"available": available, "reason": reason}
    result["instructions"] = {"supported": result["mail_server"] in ("mailcow_rspamd", "rspamd", "stalwart"),
                              "description": {
                                  "rspamd": "Use the manual Rspamd integration documented in docs/ADAPTERS.md.",
                                  "stalwart": "Configure the Stalwart DATA-stage hook as documented in docs/ADAPTERS.md.",
                                  "other": "Use a compatible HTTPS Engine adapter."
                              }.get(result["mail_server"], "")}
    result["host_report"] = summary
    result["desired_config_revision"] = desired["config_revision"] if desired else None
    result["applied_config_revision"] = summary.get("applied_config_revision")
    return result


@app.get("/api/admin/mail-adapter-setup")
def get_mail_adapter_setup(request: Request, response: Response, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        return setup_errors.error("forbidden", "Administrator access is required.", 403)
    response.headers["Cache-Control"] = "no-store, private"
    return _admin_adapter_configuration(db.get(SystemSetupDB, 1))


@app.put("/api/admin/mail-adapter-setup")
def save_mail_adapter_setup(payload: MailAdapterSystemSettings, request: Request, response: Response,
                            db: Session = Depends(get_db)):
    if not is_admin_user(request):
        return setup_errors.error("forbidden", "Administrator access is required.", 403)
    row = db.query(SystemSetupDB).filter(SystemSetupDB.id == 1).with_for_update().one_or_none()
    previous_bootstrap = row.adapter_bootstrap if row is not None else None
    next_bootstrap = previous_bootstrap
    if payload.bootstrap is not None:
        if payload.mail_server != "mailcow_rspamd":
            return setup_errors.invalid([setup_errors.field_error(
                "mail_server", message="Select Mailcow / Rspamd for bootstrap settings.")])
        errors = []
        if not payload.engine_url:
            errors.append(setup_errors.field_error("engine_url", "required"))
        if errors:
            return setup_errors.invalid(errors)
        next_bootstrap = payload.bootstrap.model_dump()
        # Older clients omit new host preferences; do not silently reset them.
        if previous_bootstrap is not None:
            try:
                previous_preferences = host_settings(previous_bootstrap)
                if "policy_sync_interval_seconds" not in payload.bootstrap.model_fields_set:
                    next_bootstrap["policy_sync_interval_seconds"] = previous_preferences.policy_sync_interval_seconds
                if "adapter_settings" not in payload.bootstrap.model_fields_set:
                    previous_options = previous_preferences.adapter_settings
                    next_bootstrap["adapter_settings"] = previous_options.model_dump() if previous_options is not None else None
            except ValueError:
                return setup_errors.invalid([setup_errors.field_error("bootstrap")])
    elif payload.mail_server != "mailcow_rspamd":
        next_bootstrap = None
    elif previous_bootstrap is not None:
        try:
            next_bootstrap = host_settings(previous_bootstrap).model_dump()
        except ValueError:
            return setup_errors.invalid([setup_errors.field_error("bootstrap")])
    if row is None:
        row = SystemSetupDB(id=1)
        db.add(row)
    # A release-version change must not erase the last observed installation.
    # A root, server type or endpoint change invalidates that host binding.
    try:
        old_root = host_settings(previous_bootstrap).root
        new_root = host_settings(next_bootstrap).root
    except ValueError:
        old_root, new_root = None, ""
    if (payload.reset_adapter_status or old_root != new_root or row.mail_server != payload.mail_server
            or (row.engine_url or "") != payload.engine_url):
        row.adapter_status_report = None
    row.adapter_bootstrap = next_bootstrap
    # Changing only advanced monitoring must not revoke a verified adapter.
    changed_adapter = (old_root != new_root or row.mail_server != payload.mail_server or
                       (row.engine_url or "") != payload.engine_url)
    # Disabled optional monitoring inputs do not block unrelated configuration
    # saves. Retain valid saved preferences, but never retain an unsafe address.
    controller_url = payload.controller_url
    monitoring_interval = payload.monitoring_interval
    if not payload.monitoring_enabled:
        try:
            controller_url = validate_controller_url(row.controller_url or "")
        except ValueError:
            controller_url = ""
        if type(row.monitoring_interval) is int and 30 <= row.monitoring_interval <= 3600:
            monitoring_interval = row.monitoring_interval
    changed_probe = (row.controller_url != controller_url or
                     row.monitoring_interval != monitoring_interval or
                     row.monitoring_enabled != payload.monitoring_enabled)
    row.mail_server = payload.mail_server
    if payload.failure_policy is not None:
        row.failure_policy = payload.failure_policy
    row.engine_url = payload.engine_url
    row.monitoring_enabled = payload.monitoring_enabled
    row.monitoring_interval = monitoring_interval
    row.controller_url = controller_url
    if changed_adapter or payload.mail_server == "unconfigured":
        row.setup_completed = False
        row.last_authenticated_at = None
    if changed_probe or changed_adapter:
        row.last_monitor_status = "not_checked"
        row.last_monitor_detail = ""
        row.last_monitored_at = None
    db.commit()
    if changed_adapter:
        reset_activity_cache()
    response.headers["Cache-Control"] = "no-store, private"
    return _admin_adapter_configuration(row, allow_network=False)


@app.post("/api/admin/mail-adapter-command")
def copy_mail_adapter_command(payload: CommandRequest, request: Request, response: Response,
                              db: Session = Depends(get_db)):
    """Browser administrator only; the secret-bearing response is never cached."""
    if not is_admin_user(request) or not has_permission(
            roles_from_session(request.session.get("user")), AccessCapability.ADMIN_WRITE):
        return setup_errors.error("forbidden", "Administrator browser access is required.", 403)
    expected = request.session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        return setup_errors.error("csrf_failed", "Reload the page to renew the security token.", 403)
    if request.url.scheme != "https":
        return setup_errors.error("https_required", "Use HTTPS to copy administration commands.", 403)
    row = db.get(SystemSetupDB, 1)
    settings, selection, report, desired, valid = _adapter_state(row)
    if not valid or not desired or payload.config_revision != desired["config_revision"] or any(
            field != "controller_url" or row.monitoring_enabled
            for field in _public_system_settings(row).get("review_fields", [])):
        return setup_errors.error("configuration_changed", "Reload and review the saved configuration before copying.", 409)
    target = selection.public() if selection else None
    key_available = bool(re.fullmatch(r"[!-~]{32,4096}", ENGINE_API_KEY or ""))
    options, reason = command_options(desired, target, report, key_available=key_available)
    if not options[payload.action]:
        blocker = command_blocker_code(desired, target, report, key_available=key_available)
        return setup_errors.error(blocker, reason or "The requested command is unavailable.", 409)
    if payload.action in ("install", "update", "repair") and (
            payload.source_commit != target["source_commit"] or payload.content_sha256 != target["content_sha256"]):
        return setup_errors.error("target_changed", "Review the current Engine target before copying.", 409)
    try:
        if payload.action == "update":
            from core.adapter_build_manifest import load_build_manifest
            manifest = load_build_manifest()
            if (manifest["source_commit"], manifest["content_sha256"]) != (payload.source_commit, payload.content_sha256):
                raise ValueError("Engine target changed")
            command = install_command(desired, manifest, action="update")
        elif payload.action in ("install", "repair"):
            from core.adapter_build_manifest import load_build_manifest
            from core.adapter_registration import derive_adapter_id, issue_registration_token
            manifest = load_build_manifest()
            if (manifest["source_commit"], manifest["content_sha256"]) != (payload.source_commit, payload.content_sha256):
                raise ValueError("Engine target changed")
            command = install_command(desired, manifest, action=payload.action)
            adapter_id = derive_adapter_id("mailcow_rspamd", settings.root)
            actor = (request.session.get("user") or {}).get("email") or "admin"
            replaces_id = None
            if payload.action in ("install", "repair"):
                from models import AdapterCredentialDB
                existing_cred = (
                    db.query(AdapterCredentialDB)
                    .filter(
                        AdapterCredentialDB.adapter_id == adapter_id,
                        AdapterCredentialDB.status == "active",
                    )
                    .order_by(AdapterCredentialDB.created_at.desc())
                    .first()
                )
                if existing_cred is not None:
                    replaces_id = existing_cred.id
            token_row, raw_token = issue_registration_token(
                db,
                adapter_id=adapter_id,
                adapter_type="mailcow_rspamd",
                action=payload.action,
                target_root=settings.root,
                config_revision=payload.config_revision,
                created_by=actor,
                replaces_credential_id=replaces_id,
            )
            db.commit()
            response.headers["Cache-Control"] = "no-store, private"
            return {
                "command": command,
                "registration_token": raw_token,
                "adapter_id": adapter_id,
                "token_expires_at": token_row.expires_at.isoformat(),
            }
        else:
            command = local_command(settings.root, payload.action)
    except (OSError, ValueError, TypeError, KeyError, StopIteration, AttributeError):
        db.rollback()
        return setup_errors.error("command_integrity", "Could not verify the current command. Review the Engine target.", 409)
    response.headers["Cache-Control"] = "no-store, private"
    return {"command": command}


@app.get("/api/admin/mail-adapter-credentials")
def list_mail_adapter_credentials(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """View adapter identity and credential status; never return secret values."""
    if not is_admin_user(request):
        return setup_errors.error("forbidden", "Administrator browser access is required.", 403)
    from core.adapter_registration import list_adapter_credentials
    response.headers["Cache-Control"] = "no-store, private"
    return {"credentials": list_adapter_credentials(db)}


@app.post("/api/admin/mail-adapter-credentials/{credential_id}/revoke")
def revoke_mail_adapter_credential(
    credential_id: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Administratively revoke a specific adapter credential."""
    if not is_admin_user(request) or not has_permission(
            roles_from_session(request.session.get("user")), AccessCapability.ADMIN_WRITE):
        return setup_errors.error("forbidden", "Administrator browser access is required.", 403)
    expected = request.session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        return setup_errors.error("csrf_failed", "Reload the page to renew the security token.", 403)
    if request.url.scheme != "https":
        return setup_errors.error("https_required", "Use HTTPS for credential administration.", 403)
    from core.adapter_registration import revoke_adapter_credential
    revoked_count = revoke_adapter_credential(db, credential_id=credential_id, reason="admin_revoked")
    db.commit()
    response.headers["Cache-Control"] = "no-store, private"
    return {"revoked": revoked_count > 0, "credential_id": credential_id}


@app.post("/api/admin/mail-adapter-credentials/{credential_id}/replace")
def replace_mail_adapter_credential(
    credential_id: str,
    payload: CommandRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Issue a one-time replacement registration token; invalidates previous credential upon activation."""
    if not is_admin_user(request) or not has_permission(
            roles_from_session(request.session.get("user")), AccessCapability.ADMIN_WRITE):
        return setup_errors.error("forbidden", "Administrator browser access is required.", 403)
    expected = request.session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        return setup_errors.error("csrf_failed", "Reload the page to renew the security token.", 403)
    if request.url.scheme != "https":
        return setup_errors.error("https_required", "Use HTTPS for credential administration.", 403)
    row = db.get(SystemSetupDB, 1)
    settings, selection, report, desired, valid = _adapter_state(row)
    if not valid or not desired or payload.config_revision != desired["config_revision"] or any(
            field != "controller_url" or row.monitoring_enabled
            for field in _public_system_settings(row).get("review_fields", [])):
        return setup_errors.error("configuration_changed", "Reload and review the saved configuration before replacing credentials.", 409)
    if payload.action != "repair":
        return setup_errors.error("command_unavailable", "Use the repair action to replace an adapter credential.", 409)
    target = selection.public() if selection else None
    key_available = bool(re.fullmatch(r"[!-~]{32,4096}", ENGINE_API_KEY or ""))
    options, reason = command_options(desired, target, report, key_available=key_available)
    if not options["repair"]:
        return setup_errors.error("command_unavailable", reason or "Credential replacement is unavailable.", 409)
    if (payload.source_commit != target["source_commit"] or
            payload.content_sha256 != target["content_sha256"]):
        return setup_errors.error("target_changed", "Review the current Engine target before replacing credentials.", 409)
    from models import AdapterCredentialDB
    existing = db.get(AdapterCredentialDB, credential_id)
    if existing is None or existing.status != "active":
        return setup_errors.error("credential_unavailable", "Active adapter credential not found.", 404)
    try:
        from core.adapter_build_manifest import load_build_manifest
        from core.adapter_registration import derive_adapter_id, issue_registration_token
        manifest = load_build_manifest()
        if (manifest["source_commit"], manifest["content_sha256"]) != (payload.source_commit, payload.content_sha256):
            raise ValueError("Engine target changed")
        expected_adapter_id = derive_adapter_id("mailcow_rspamd", settings.root)
        if (existing.adapter_type != "mailcow_rspamd" or existing.target_root != settings.root
                or existing.adapter_id != expected_adapter_id):
            return setup_errors.error("credential_unavailable", "Credential is not bound to the current Mailcow target.", 409)
        command = install_command(desired, manifest, action="repair", replace_credential=True)
        actor = (request.session.get("user") or {}).get("email") or "admin"
        token_row, raw_token = issue_registration_token(
            db,
            adapter_id=existing.adapter_id,
            adapter_type=existing.adapter_type,
            action="replace",
            target_root=existing.target_root,
            config_revision=payload.config_revision,
            created_by=actor,
            replaces_credential_id=existing.id,
        )
        db.commit()
    except (OSError, ValueError, TypeError, KeyError, StopIteration, AttributeError):
        db.rollback()
        return setup_errors.error("command_integrity", "Could not generate credential replacement command.", 409)
    response.headers["Cache-Control"] = "no-store, private"
    return {
        "command": command,
        "registration_token": raw_token,
        "adapter_id": existing.adapter_id,
        "replaces_credential_id": existing.id,
        "token_expires_at": token_row.expires_at.isoformat(),
    }


@app.post("/api/admin/mail-adapter-check")
async def check_mail_adapter_manual(request: Request, db: Session = Depends(get_db)):
    """Run a bounded read-only probe; a configured symbol is not a delivered signature."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    settings = db.get(SystemSetupDB, 1)
    if settings is None or settings.mail_server == "unconfigured":
        raise HTTPException(status_code=409, detail="Configure a mail adapter before checking it", headers=diagnostic_headers("OSW-ADP-014"))
    try:
        probe_result = await asyncio.to_thread(check_mail_adapter_now, SessionLocal, force=True)
    except (SQLAlchemyError, OSError):
        logger.warning("Manual mail adapter probe could not persist its result")
        raise HTTPException(status_code=503, detail="Could not complete the adapter check", headers=diagnostic_headers("OSW-ADP-015"))
    db.expire_all()
    result = _public_system_settings(db.get(SystemSetupDB, 1))
    # Only this authenticated, manual probe has a transient probe correlation
    # ID; never pretend that it represents a mail transaction.
    result["diagnostic_probe"] = probe_result
    return result


@app.get("/api/admin/system-status")
def admin_system_status(request: Request, db: Session = Depends(get_db)):
    """Safe, read-only diagnostics for an authorized application administrator."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    return _admin_system_status_snapshot(db)


def _admin_system_status_snapshot(db: Session) -> dict:
    database_status, counts = "ok", {}
    try:
        db.execute(text("SELECT 1"))
        counts = {
            "domains": db.query(DomainDB).count(),
            "identity_providers": db.query(IdentityProviderDB).count(),
            "signatures": db.query(SignatureDB).count(),
            "versions": db.query(SignatureVersionDB).count(),
            "groups": db.query(SignatureGroupDB).count(),
            "rules": db.query(SignatureRuleDB).count(),
            "schedules": db.query(SignatureScheduleDB).count(),
            "overrides": db.query(UserOverrideDB).count(),
        }
    except SQLAlchemyError as exc:
        db.rollback()
        logger.warning("System status database check failed (%s)", type(exc).__name__)
        database_status = "unavailable"

    def accessible(directory):
        try:
            return directory.is_dir() and not directory.is_symlink() and os.access(
                directory, os.R_OK | os.W_OK | os.X_OK
            )
        except OSError:
            return False

    signatures = accessible(signature_file_store.signatures_root)
    assets = accessible(signature_file_store.assets_root)
    storage_status = "ok" if signatures and assets else "unavailable"
    support_alerts = read_support_alert_status(os.environ.get("OSW_ALERT_STATUS_FILE", ""))
    policy = unknown_policy_evidence()
    if database_status == "ok":
        try:
            policy = desired_policy_evidence(db.query(DomainDB).all())
        except (SQLAlchemyError, ValueError):
            db.rollback()
            policy = unknown_policy_evidence()
    try:
        setup_row = db.get(SystemSetupDB, 1) if database_status == "ok" else None
        has_local_admin = bool(db.get(LocalAdminDB, 1)) if database_status == "ok" else False
    except SQLAlchemyError:
        db.rollback()
        database_status = "unavailable"
        setup_row, has_local_admin = None, False
    return {
        "status": "healthy" if (database_status == "ok" and storage_status == "ok"
            and support_alerts["status"] in {"not_configured", "ok"}) else "degraded",
        "version": app.version,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "database": {"status": database_status},
        "storage": {"status": storage_status, "signature_files": signatures, "image_assets": assets},
        "engine": {"status": "application_responding", "evidence": "local_authenticated_status_only",
                   "smtp_injection_verified": False},
        "identity_providers": {
            "status": "not_configured" if counts.get("identity_providers") == 0 else
                      "not_probed" if database_status == "ok" else "unknown",
            "checked_externally": False,
        },
        "backup": {"status": "not_checked",
                   "action": "Review backup history and verified restore evidence separately."},
        "policy_sync": policy,
        "support_delivery": {
            "status": "pending" if support_alerts.get("pending_count", 0) > 0 else
                      "not_configured" if support_alerts["status"] == "not_configured" else
                      "unknown" if support_alerts["status"] in {"stale", "unavailable"} else "no_pending",
            "smtp_dependency": False,
        },
        "counts": counts,
        "support_alerts": support_alerts,
        "mail_adapter": _public_system_settings(setup_row),
        "adapter_host_report": _adapter_state(setup_row)[2],
        "configuration": {
            "local_admin_enabled": LOCAL_ADMIN_CONFIGURED or has_local_admin,
            "management_api_enabled": bool(MANAGEMENT_API_KEY),
            "backup_management": "in-application",
            "mail_adapters": "external",
        },
    }



def _portal_websocket_same_origin(websocket: WebSocket) -> bool:
    # Browser WebSocket handshakes carry Origin. Reject cross-site cookie use
    # and non-browser callers that cannot prove a same-origin handshake. The
    # trusted proxy middleware preserves the public authority when an HTTPS
    # upstream changes Host to its own host and port.
    try:
        origin = urlsplit(websocket.headers.get("origin", ""))
    except ValueError:
        return False
    if (origin.scheme not in {"http", "https"} or not origin.hostname
            or origin.username is not None or origin.password is not None
            or origin.path or origin.query or origin.fragment):
        return False
    scope = getattr(websocket, "scope", {})
    scope_scheme = scope.get("scheme") if isinstance(scope, dict) else None
    if scope_scheme and scope_scheme != ("wss" if origin.scheme == "https" else "ws"):
        return False
    state = scope.get("state", {}) if isinstance(scope, dict) else {}
    if isinstance(state, dict) and "trusted_forwarded_host" in state:
        host = state["trusted_forwarded_host"]
    else:
        host = websocket.headers.get("host", "")
    origin_authority = _normalized_websocket_authority(origin.netloc, origin.scheme)
    return origin_authority is not None and origin_authority == _normalized_websocket_authority(
        host, origin.scheme,
    )


def _normalized_websocket_authority(authority: str, scheme: str) -> tuple[str, int] | None:
    """Normalize an HTTP authority without accepting paths or userinfo."""
    if (not isinstance(authority, str) or not authority or "," in authority
            or any(character.isspace() for character in authority)):
        return None
    try:
        parsed = urlsplit("//" + authority)
        if (not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.path
                or parsed.query or parsed.fragment or parsed.netloc.endswith(":")):
            return None
        hostname = parsed.hostname
        try:
            normalized_host = ipaddress.ip_address(hostname).compressed
        except ValueError:
            normalized_host = hostname.rstrip(".").encode("idna").decode("ascii").casefold()
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if not 1 <= port <= 65535:
            return None
        return normalized_host, port
    except (UnicodeError, ValueError):
        return None


def _portal_websocket_rejection_context(websocket: WebSocket) -> dict[str, object]:
    headers = websocket.headers
    scope = getattr(websocket, "scope", {})
    state = scope.get("state", {}) if isinstance(scope, dict) else {}
    try:
        origin = urlsplit(headers.get("origin", ""))
    except ValueError:
        origin = urlsplit("")
    origin_scheme = {"http": "http", "https": "https"}.get(origin.scheme, "invalid")
    websocket_scheme = (
        {"ws": "ws", "wss": "wss"}.get(scope.get("scheme"), "unknown")
        if isinstance(scope, dict) else "unknown"
    )
    comparison_scheme = origin_scheme if origin_scheme in {"http", "https"} else "https"
    upstream_host = state.get("upstream_host") if isinstance(state, dict) else None
    forwarded_host = state.get("trusted_forwarded_host") if isinstance(state, dict) else None
    origin_authority = _normalized_websocket_authority(origin.netloc, comparison_scheme)
    header_host = headers.get("host", "")
    effective_host = forwarded_host if isinstance(state, dict) and "trusted_forwarded_host" in state else header_host
    effective_authority = (
        _normalized_websocket_authority(effective_host, comparison_scheme)
        if isinstance(effective_host, str) else None
    )
    upstream_authority = (
        _normalized_websocket_authority(upstream_host, comparison_scheme)
        if isinstance(upstream_host, str) and upstream_host else None
    )
    forwarded_authority = (
        _normalized_websocket_authority(forwarded_host, comparison_scheme)
        if isinstance(forwarded_host, str) and forwarded_host else None
    )
    return {
        "origin_scheme": origin_scheme,
        "websocket_scheme": websocket_scheme,
        "scheme_matches": websocket_scheme == ({"http": "ws", "https": "wss"}.get(origin_scheme)),
        "origin_authority_valid": origin_authority is not None,
        "effective_host_valid": effective_authority is not None,
        "origin_matches_effective_host": (
            origin_authority is not None and origin_authority == effective_authority
        ),
        "trusted_forwarded_authority_present": forwarded_authority is not None,
        "upstream_differs_from_forwarded_authority": (
            upstream_authority is not None and forwarded_authority is not None
            and upstream_authority != forwarded_authority
        ),
        "cookie_present": bool(headers.get("cookie")),
    }


def _log_portal_websocket_rejection(
    reason: str, websocket: WebSocket, status: int | None = None,
) -> None:
    context = _portal_websocket_rejection_context(websocket)
    logger.warning(
        "Portal WebSocket handshake rejected: reason=%s origin_scheme=%s websocket_scheme=%s "
        "scheme_matches=%s origin_authority_valid=%s effective_host_valid=%s "
        "origin_matches_effective_host=%s trusted_forwarded_authority_present=%s "
        "upstream_differs_from_forwarded_authority=%s cookie_present=%s status=%s",
        reason, context["origin_scheme"], context["websocket_scheme"],
        context["scheme_matches"], context["origin_authority_valid"],
        context["effective_host_valid"], context["origin_matches_effective_host"],
        context["trusted_forwarded_authority_present"],
        context["upstream_differs_from_forwarded_authority"], context["cookie_present"], status,
    )


def _portal_status_for_stream() -> dict:
    with SessionLocal() as db:
        return _admin_system_status_snapshot(db)


def _portal_backup_revision() -> tuple:
    with SessionLocal() as db:
        rows = db.query(
            BackupRunDB.id, BackupRunDB.status, BackupRunDB.started_at,
            BackupRunDB.finished_at, BackupRunDB.is_retained,
        ).order_by(BackupRunDB.requested_at.desc()).limit(50).all()
        return tuple(tuple(str(value) for value in row) for row in rows)


PORTAL_REALTIME_SAMPLE_INTERVAL_SECONDS = 20


@app.websocket("/ws/portal")
async def portal_realtime_socket(websocket: WebSocket):
    if not _portal_websocket_same_origin(websocket):
        _log_portal_websocket_rejection("origin_check_failed", websocket)
        await websocket.close(code=1008)
        return
    try:
        user = require_portal_user(websocket)
    except HTTPException as exc:
        _log_portal_websocket_rejection("portal_session_rejected", websocket, status=exc.status_code)
        await websocket.close(code=1008)
        return
    except SQLAlchemyError:
        _log_portal_websocket_rejection(
            "portal_session_store_unavailable", websocket,
        )
        await websocket.close(code=1008)
        return
    if "session_expires_at" in user:
        try:
            policy_current = await to_thread.run_sync(_browser_policy_is_current, user)
        except SQLAlchemyError:
            _log_portal_websocket_rejection(
                "browser_session_policy_unavailable", websocket,
            )
            await websocket.close(code=1008)
            return
        if not policy_current:
            _log_portal_websocket_rejection("browser_session_policy_rejected", websocket)
            await websocket.close(code=1008)
            return
    if user.get("auth_source") in {"ldap", "oidc"}:
        try:
            if not await to_thread.run_sync(_managed_session_is_current, user):
                _log_portal_websocket_rejection("managed_session_rejected", websocket)
                await websocket.close(code=1008)
                return
        except SQLAlchemyError:
            _log_portal_websocket_rejection(
                "managed_session_store_unavailable", websocket,
            )
            await websocket.close(code=1011)
            return
    ws_roles = roles_from_session(user)
    can_system = has_permission(ws_roles, AccessCapability.SYSTEM_STATUS)
    can_backup = has_permission(ws_roles, AccessCapability.BACKUP)
    queue = portal_realtime_hub.subscribe()
    subscribed = False
    backups_subscribed = False
    await websocket.accept()
    await websocket.send_json({"type": "ready", "status_available": can_system})

    async def push_events():
        last_status = None
        last_backup_revision = None
        last_heartbeat_at = asyncio.get_running_loop().time()
        try:
            while True:
                try:
                    event = await asyncio.wait_for(
                        queue.get(), timeout=PORTAL_REALTIME_SAMPLE_INTERVAL_SECONDS,
                    )
                except asyncio.TimeoutError:
                    event = None
                if not session_identity_is_active(user):
                    await websocket.close(code=1008)
                    return
                if "session_expires_at" in user:
                    try:
                        if not await to_thread.run_sync(_browser_policy_is_current, user):
                            await websocket.close(code=1008)
                            return
                    except SQLAlchemyError:
                        await websocket.close(code=1011)
                        return
                if user.get("auth_source") in {"ldap", "oidc"}:
                    try:
                        if not await to_thread.run_sync(_managed_session_is_current, user):
                            await websocket.close(code=1008)
                            return
                    except SQLAlchemyError:
                        await websocket.close(code=1011)
                        return
                if event and event.get("type") == "resource-changed":
                    if AccessRole.ADMINISTRATOR in ws_roles:
                        # Preserve the existing complete admin event stream.
                        await websocket.send_json(event)
                    else:
                        changed_path = event.get("path", "")
                        if isinstance(changed_path, str) and changed_path.startswith("/api/admin/"):
                            capability = required_admin_capability(changed_path, "GET")
                            if has_permission(ws_roles, capability):
                                await websocket.send_json(event)
                if backups_subscribed:
                    try:
                        revision = await asyncio.to_thread(_portal_backup_revision)
                        if revision != last_backup_revision:
                            last_backup_revision = revision
                            await websocket.send_json({"type": "resource-changed", "path": "/api/admin/backups/history"})
                    except Exception as exc:
                        logger.warning("Realtime backup history snapshot failed (%s)", type(exc).__name__)
                heartbeat_sent = False
                now = asyncio.get_running_loop().time()
                heartbeat_due = event is None or now - last_heartbeat_at >= PORTAL_REALTIME_SAMPLE_INTERVAL_SECONDS
                if subscribed:
                    try:
                        status = await asyncio.to_thread(_portal_status_for_stream)
                        # checked_at tracks when a snapshot is generated, not a
                        # state change. Do not send unchanged data on every probe.
                        stable = dict(status)
                        stable.pop("checked_at", None)
                        fingerprint = json.dumps(stable, sort_keys=True, default=str)
                        if fingerprint != last_status or (event and event.get("type") == "refresh-status"):
                            await websocket.send_json({"type": "system-status", "data": status})
                            last_status = fingerprint
                            heartbeat_sent = True
                            last_heartbeat_at = now
                        elif heartbeat_due:
                            await websocket.send_json({
                                "type": "heartbeat",
                                "status_checked_at": status.get("checked_at"),
                            })
                            heartbeat_sent = True
                            last_heartbeat_at = now
                    except Exception as exc:
                        if last_status != "error":
                            reference = new_reference()
                            logger.warning("Realtime status failed: code=OSW-WS-001 reference=%s", reference)
                            await websocket.send_json({"type": "system-status-error", "message": "System status unavailable",
                                                       "error_code": "OSW-WS-001", "correlation_id": reference})
                        last_status = "error"
                if heartbeat_due and not heartbeat_sent:
                    await websocket.send_json({"type": "heartbeat"})
                    last_heartbeat_at = now
        except asyncio.CancelledError:
            raise

    sender = asyncio.create_task(push_events())
    try:
        while True:
            message = await websocket.receive_json()
            if not isinstance(message, dict):
                continue
            # Recheck inbound operations as well as periodic outbound events.
            try:
                if (not session_identity_is_active(user) or
                        ("session_expires_at" in user and not await to_thread.run_sync(_browser_policy_is_current, user)) or
                        (user.get("auth_source") in {"ldap", "oidc"} and not await to_thread.run_sync(_managed_session_is_current, user))):
                    await websocket.close(code=1008)
                    return
            except SQLAlchemyError:
                await websocket.close(code=1011)
                return
            action = message.get("type")
            if action == "subscribe-status" and can_system:
                subscribed = True
                portal_realtime_hub.enqueue(queue, {"type": "refresh-status"})
            elif action == "unsubscribe-status":
                subscribed = False
            elif action == "refresh-status" and can_system:
                subscribed = True
                portal_realtime_hub.enqueue(queue, {"type": "refresh-status"})
            elif action == "subscribe-backups" and can_backup:
                backups_subscribed = True
                portal_realtime_hub.enqueue(queue, {"type": "refresh-backups"})
            elif action == "unsubscribe-backups":
                backups_subscribed = False
    except (WebSocketDisconnect, RuntimeError, ValueError):
        pass
    finally:
        sender.cancel()
        await asyncio.gather(sender, return_exceptions=True)
        portal_realtime_hub.unsubscribe(queue)


def _retired_backup_api(request: Request):
    """Legacy host socket API is gone; use in-application rules and locations."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    raise HTTPException(
        status_code=410,
        detail="Host-operated backup API retired. Use Backup Locations, Rules and History.",
        headers=diagnostic_headers("OSW-REQ-009"),
    )


def _require_backup_location_admin(request: Request) -> None:
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")


def _backup_location_or_404(db: Session, location_id: str) -> BackupLocationDB:
    if not re.fullmatch(r"[a-f0-9]{32}", location_id):
        raise HTTPException(status_code=404, detail="Backup location not found", headers=diagnostic_headers("OSW-BKP-001"))
    row = db.get(BackupLocationDB, location_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Backup location not found", headers=diagnostic_headers("OSW-BKP-001"))
    return row


def _unique_backup_location_name(db: Session, name: str, current_id: str = "") -> None:
    row = db.query(BackupLocationDB).filter(func.lower(BackupLocationDB.name) == name.strip().lower()).first()
    if row is not None and row.id != current_id:
        raise HTTPException(status_code=409, detail="A backup location with this name already exists", headers=diagnostic_headers("OSW-BKP-002"))


@app.get("/api/admin/backups/locations")
def list_backup_locations(request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    return [public_location(row) for row in db.query(BackupLocationDB).order_by(BackupLocationDB.name).all()]


@app.post("/api/admin/backups/locations", status_code=201)
def create_backup_location(payload: BackupLocationInput, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    _unique_backup_location_name(db, payload.name)
    row = BackupLocationDB(id=uuid.uuid4().hex, type="local")
    try:
        apply_location(row, payload.model_dump(), creating=True)
        if row.type == "local":
            ensure_local_directory(row.id)
        db.add(row)
        db.commit()
    except BackupLocationError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Backup location already exists", headers=diagnostic_headers("OSW-BKP-003")) from None
    return public_location(row)


@app.put("/api/admin/backups/locations/{location_id}")
def update_backup_location(location_id: str, payload: BackupLocationInput, request: Request,
                           db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    row = _backup_location_or_404(db, location_id)
    _unique_backup_location_name(db, payload.name, row.id)
    if db.query(BackupRunDB).filter(
        BackupRunDB.location_id == location_id,
        BackupRunDB.status.in_(["pending", "running", "transferring"])
    ).first():
        raise HTTPException(status_code=409, detail="Location cannot change during a backup", headers=diagnostic_headers("OSW-BKP-004"))
    # Once an archive exists, changing destination details could cause retention
    # to delete an unrelated remote file. Name/enabled changes remain possible.
    archived = db.query(BackupRunDB).filter(
        BackupRunDB.location_id == location_id,
        BackupRunDB.status == "success", BackupRunDB.is_retained.is_(True)
    ).first()
    incoming = payload.model_dump()
    if archived and (
        incoming["type"] != row.type or
        (row.type == "smb" and any(
            incoming.get(k, "") != (getattr(row, k) or "") for k in
            ("server", "share", "directory", "username", "domain")
        )) or (row.type == "smb" and incoming.get("password"))
    ):
        raise HTTPException(status_code=409, detail="Destination cannot change while retained archives exist", headers=diagnostic_headers("OSW-BKP-005"))
    try:
        apply_location(row, payload.model_dump())
        if row.type == "local":
            ensure_local_directory(row.id)
        db.commit()
    except BackupLocationError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Backup location already exists", headers=diagnostic_headers("OSW-BKP-003")) from None
    return public_location(row)


@app.delete("/api/admin/backups/locations/{location_id}")
def delete_backup_location(location_id: str, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    row = _backup_location_or_404(db, location_id)
    if db.query(BackupRuleDB).filter(BackupRuleDB.location_id == location_id).first():
        raise HTTPException(status_code=409, detail="Location is referenced by backup rules", headers=diagnostic_headers("OSW-BKP-006"))
    if db.query(BackupRunDB).filter(
        BackupRunDB.location_id == location_id,
        BackupRunDB.status.in_(["pending", "running", "transferring"])
    ).first():
        raise HTTPException(status_code=409, detail="Location has an active backup", headers=diagnostic_headers("OSW-BKP-007"))
    if db.query(BackupRunDB).filter(
        BackupRunDB.location_id == location_id, BackupRunDB.is_retained.is_(True),
        BackupRunDB.status == "success"
    ).first():
        raise HTTPException(status_code=409, detail="Location contains retained backup archives", headers=diagnostic_headers("OSW-BKP-008"))
    # Never erase archives or directories through registry deletion.
    db.delete(row)
    db.commit()
    return {"status": "deleted"}


@app.post("/api/admin/backups/locations/{location_id}/test")
def test_backup_location_connection(location_id: str, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    row = _backup_location_or_404(db, location_id)
    try:
        return test_location(row)
    except BackupLocationError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None



def _backup_rule_or_404(db: Session, rule_id: str) -> BackupRuleDB:
    if not re.fullmatch(r"[a-f0-9]{32}", rule_id):
        raise HTTPException(status_code=404, detail="Backup rule not found", headers=diagnostic_headers("OSW-BKP-009"))
    rule = db.get(BackupRuleDB, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Backup rule not found", headers=diagnostic_headers("OSW-BKP-009"))
    return rule


def _check_rule_edit(db: Session, rule_id: str = "") -> None:
    lease = db.get(BackupRuntimeDB, 1)
    active = db.get(BackupRunDB, lease.active_run_id) if lease and lease.active_run_id else None
    if active and active.rule_id == rule_id:
        raise HTTPException(status_code=409, detail="Cannot change a backup rule during its execution", headers=diagnostic_headers("OSW-BKP-010"))


def _check_rule_name(db: Session, name: str, current: str = "") -> None:
    found = db.query(BackupRuleDB).filter(func.lower(BackupRuleDB.name) == name.strip().lower()).first()
    if found and found.id != current:
        raise HTTPException(status_code=409, detail="A backup rule with this name already exists", headers=diagnostic_headers("OSW-BKP-011"))


@app.get("/api/admin/backups/rules")
def get_backup_rules(request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    rules = db.query(BackupRuleDB).order_by(BackupRuleDB.name).all()
    return [public_rule(rule, db.get(BackupLocationDB, rule.location_id)) for rule in rules]


@app.post("/api/admin/backups/rules", status_code=201)
def create_backup_rule(payload: BackupRuleInput, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    location = _backup_location_or_404(db, payload.location_id)
    _check_rule_name(db, payload.name)
    rule = BackupRuleDB(id=uuid.uuid4().hex)
    try:
        apply_rule(rule, payload.model_dump())
        db.add(rule)
        db.commit()
    except BackupRuleError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Backup rule already exists", headers=diagnostic_headers("OSW-BKP-012")) from None
    return public_rule(rule, location)


@app.put("/api/admin/backups/rules/{rule_id}")
def update_backup_rule(rule_id: str, payload: BackupRuleInput, request: Request,
                       db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    rule = _backup_rule_or_404(db, rule_id)
    _check_rule_edit(db, rule_id)
    location = _backup_location_or_404(db, payload.location_id)
    _check_rule_name(db, payload.name, rule_id)
    try:
        apply_rule(rule, payload.model_dump())
        db.commit()
    except BackupRuleError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Backup rule already exists", headers=diagnostic_headers("OSW-BKP-012")) from None
    return public_rule(rule, location)


@app.delete("/api/admin/backups/rules/{rule_id}")
def delete_backup_rule(rule_id: str, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    rule = _backup_rule_or_404(db, rule_id)
    _check_rule_edit(db, rule_id)
    # Keep immutable run history and any encrypted archives for recovery.
    db.delete(rule)
    db.commit()
    return {"status": "deleted"}


@app.post("/api/admin/backups/rules/{rule_id}/run", status_code=202)
def run_backup_rule_now(rule_id: str, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    rule = _backup_rule_or_404(db, rule_id)
    location = _backup_location_or_404(db, rule.location_id)
    try:
        run = reserve_run(db, rule, location, "manual")
    except BackupRuleError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    dispatch_run(db, run)
    return public_run(run)


@app.get("/api/admin/backups/history")
def list_backup_history(request: Request, rule_id: Optional[str] = None,
                        status: Optional[str] = None, limit: int = 100,
                        page: Optional[int] = None, page_size: int = 7,
                        order: str = "newest", db: Session = Depends(get_db)):
    """Paged history for the UI; retain the legacy list response for API clients."""
    _require_backup_location_admin(request)
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="History limit must be between 1 and 500", headers=diagnostic_headers("OSW-BKP-013"))
    if page is not None and (page < 1 or page > 10000000):
        raise HTTPException(status_code=422, detail="History page must be positive", headers=diagnostic_headers("OSW-BKP-014"))
    if page_size < 1 or page_size > 100:
        raise HTTPException(status_code=422, detail="History page size must be between 1 and 100", headers=diagnostic_headers("OSW-BKP-015"))
    if order not in {"newest", "oldest"}:
        raise HTTPException(status_code=422, detail="Invalid history ordering", headers=diagnostic_headers("OSW-BKP-016"))
    if status is not None and status not in {"pending", "running", "success", "failed"}:
        raise HTTPException(status_code=422, detail="Invalid history status", headers=diagnostic_headers("OSW-BKP-017"))
    query = db.query(BackupRunDB)
    if rule_id is not None:
        if not re.fullmatch(r"[a-f0-9]{32}", rule_id):
            raise HTTPException(status_code=422, detail="Invalid backup rule ID", headers=diagnostic_headers("OSW-BKP-018"))
        query = query.filter(BackupRunDB.rule_id == rule_id)
    if status:
        query = query.filter(BackupRunDB.status.in_(["running", "transferring"] if status == "running" else [status]))
    sort_columns = (BackupRunDB.requested_at.asc(), BackupRunDB.id.asc()) if order == "oldest" else (
        BackupRunDB.requested_at.desc(), BackupRunDB.id.desc()
    )
    ordered = query.order_by(*sort_columns)
    if page is None:
        return [public_run(row) for row in ordered.limit(limit).all()]
    total = query.count()
    rows = ordered.offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [public_run(row) for row in rows], "total": total,
            "page": page, "page_size": page_size}


@app.get("/api/admin/backups/history/{run_id}")
def backup_history_details(run_id: str, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise HTTPException(status_code=404, detail="Backup run not found", headers=diagnostic_headers("OSW-BKP-019"))
    run = db.get(BackupRunDB, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Backup run not found", headers=diagnostic_headers("OSW-BKP-019"))
    return public_run(run)


@app.get("/api/admin/backups/history/{run_id}/download")
def download_managed_backup(run_id: str, request: Request, db: Session = Depends(get_db)):
    _require_backup_location_admin(request)
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise HTTPException(status_code=404, detail="Backup run not found", headers=diagnostic_headers("OSW-BKP-019"))
    run = db.get(BackupRunDB, run_id)
    if run is None or run.status != "success":
        raise HTTPException(status_code=404, detail="Backup archive not found", headers=diagnostic_headers("OSW-BKP-020"))
    location = db.get(BackupLocationDB, run.location_id)
    if location is None:
        raise HTTPException(status_code=404, detail="Backup location not found", headers=diagnostic_headers("OSW-BKP-001"))
    try:
        size, stream = open_managed_archive(run, location)
    except (BackupRuleError, BackupLocationError) as exc:
        raise HTTPException(status_code=getattr(exc, "status", 503), detail=str(exc)) from None
    except OSError:
        raise HTTPException(status_code=503, detail="Encrypted archive is unavailable", headers=diagnostic_headers("OSW-BKP-021")) from None
    return StreamingResponse(stream, media_type="application/octet-stream", headers={
        "Content-Length": str(size),
        "Content-Disposition": f'attachment; filename="{run.file_key}"',
        "Cache-Control": "no-store, private", "X-Content-Type-Options": "nosniff",
    })


@app.get("/api/admin/backups")
def get_admin_backups(request: Request):
    return _retired_backup_api(request)


@app.put("/api/admin/backups/settings")
def save_admin_backup_settings(request: Request):
    return _retired_backup_api(request)


@app.post("/api/admin/backups/create")
def create_admin_backup(request: Request):
    return _retired_backup_api(request)


@app.delete("/api/admin/backups/{filename}")
def delete_admin_backup(filename: str, payload: BackupActionRequest, request: Request):
    return _retired_backup_api(request)


@app.post("/api/admin/backups/{filename}/restore")
def restore_admin_backup(filename: str, payload: BackupActionRequest, request: Request):
    return _retired_backup_api(request)


@app.get("/api/admin/backups/{filename}/download")
def download_admin_backup(filename: str, request: Request):
    return _retired_backup_api(request)


@app.get("/api/admin/branding")
def get_admin_branding(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    brand = branding_context(db)
    return {
        **brand,
        "logo_url": "/branding/logo.png",
        "dark_logo_url": "/branding/logo-dark.png",
        "favicon_url": "/branding/favicon",
    }


@app.put("/api/admin/branding")
def update_admin_branding(
    payload: BrandingUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    if not payload.app_name.strip() or any(ord(char) < 32 or ord(char) == 127 for char in payload.app_name):
        raise HTTPException(status_code=422, detail="Application name must contain printable characters", headers=diagnostic_headers("OSW-BRD-002"))
    if not re.fullmatch(r"#[0-9A-Fa-f]{6}", payload.app_color):
        raise HTTPException(status_code=422, detail="Brand color must be a six-digit hex color", headers=diagnostic_headers("OSW-BRD-003"))
    if payload.reset_logo and payload.logo_data_url:
        raise HTTPException(status_code=422, detail="Choose either a logo upload or reset", headers=diagnostic_headers("OSW-BRD-004"))
    if payload.reset_dark_logo and payload.dark_logo_data_url:
        raise HTTPException(status_code=422, detail="Choose either a dark-mode logo upload or reset", headers=diagnostic_headers("OSW-BRD-005"))
    if payload.reset_favicon and payload.favicon_data_url:
        raise HTTPException(status_code=422, detail="Choose either a favicon upload or reset", headers=diagnostic_headers("OSW-BRD-006"))

    settings = db.get(BrandingSettingsDB, 1)
    if settings is None:
        settings = BrandingSettingsDB(id=1)
        db.add(settings)
    settings.app_name = payload.app_name.strip()
    settings.app_color = payload.app_color.lower()
    allow_large = bool(settings.large_image_uploads) if payload.large_image_uploads is None else payload.large_image_uploads
    image_limit = MAX_SIGNATURE_IMAGE_BYTES if allow_large else DEFAULT_SIGNATURE_IMAGE_BYTES

    try:
        if payload.reset_logo:
            settings.logo_png = None
        elif payload.logo_data_url:
            logo, _mime = decode_branding_data_url(
                payload.logo_data_url,
                allowed_mimes={"image/png"},
                max_bytes=image_limit,
            )
            settings.logo_png = logo

        if payload.reset_dark_logo:
            settings.dark_logo_png = None
        elif payload.dark_logo_data_url:
            dark_logo, _mime = decode_branding_data_url(
                payload.dark_logo_data_url,
                allowed_mimes={"image/png"},
                max_bytes=image_limit,
            )
            settings.dark_logo_png = dark_logo

        if payload.reset_favicon:
            settings.favicon_data = None
            settings.favicon_mime = None
        elif payload.favicon_data_url:
            favicon, favicon_mime = decode_branding_data_url(
                payload.favicon_data_url,
                allowed_mimes={"image/png", "image/x-icon", "image/vnd.microsoft.icon"},
                max_bytes=image_limit,
            )
            settings.favicon_data = favicon
            settings.favicon_mime = "image/x-icon" if favicon_mime in {"image/x-icon", "image/vnd.microsoft.icon"} else "image/png"
        settings.large_image_uploads = allow_large
        db.commit()
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        db.rollback()
        raise

    return {
        **branding_context(db),
        "logo_url": "/branding/logo.png",
        "dark_logo_url": "/branding/logo-dark.png",
        "favicon_url": "/branding/favicon",
    }

@app.post("/api/admin/branding/reset")
def reset_admin_branding(request: Request, db: Session = Depends(get_db)):
    """Restore bundled branding without changing other application settings."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")

    settings = db.get(BrandingSettingsDB, 1)
    if settings is None:
        settings = BrandingSettingsDB(id=1)
        db.add(settings)
    settings.app_name = DEFAULT_APP_NAME
    settings.app_color = DEFAULT_APP_COLOR
    settings.large_image_uploads = False
    settings.logo_png = None
    settings.dark_logo_png = None
    settings.favicon_data = None
    settings.favicon_mime = None
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    return get_admin_branding(request, db)


SAFE_BACKUP_ADMIN_COMPONENTS = frozenset({"signatures", "groups", "rules"})


def _is_full_administrator(request: Request) -> bool:
    return has_valid_management_key(request) or AccessRole.ADMINISTRATOR in roles_from_session(
        request.session.get("user")
    )


def _verify_import_scope(request: Request, payload: bytes) -> None:
    if _is_full_administrator(request):
        return
    from admin_import import read_admin_import
    from admin_export import ALLOWED_COMPONENTS
    manifest, _ = read_admin_import(payload)
    components = manifest["components"]
    if not set(components).issubset(SAFE_BACKUP_ADMIN_COMPONENTS):
        raise HTTPException(status_code=403, detail="Import contains administrator-only components", headers=diagnostic_headers("OSW-IMP-001"))


@app.get("/api/admin/exports")
def export_admin_components(
    request: Request,
    components: str = "signatures,domains,rules,groups,identity_providers,oidc_role_mappings",
    db: Session = Depends(get_db),
):
    """Download selected non-secret administrator configuration components."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    selected = [item.strip() for item in components.split(",") if item.strip()]
    if not _is_full_administrator(request) and not set(selected).issubset(SAFE_BACKUP_ADMIN_COMPONENTS):
        raise HTTPException(status_code=403, detail="Export contains administrator-only components", headers=diagnostic_headers("OSW-EXP-001"))
    try:
        archive, filename = build_admin_export(db, signature_file_store, selected)
    except AdminExportError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return Response(
        content=archive,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store, private",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.post("/api/admin/imports/preview")
async def preview_admin_import(request: Request, db: Session = Depends(get_db)):
    """Validate an administrator ZIP and return an additive-import preview."""
    require_capability(request, AccessCapability.IMPORT_EXPORT)
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/zip":
        raise HTTPException(status_code=415, detail="Import archive must use application/zip", headers=diagnostic_headers("OSW-IMP-002"))
    try:
        payload = await request.body()
        _verify_import_scope(request, payload)
        return inspect_admin_import(db, signature_file_store, payload)
    except AdminImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post("/api/admin/imports/apply")
async def apply_admin_import_endpoint(request: Request, db: Session = Depends(get_db)):
    """Apply a previously reviewed archive after validating it again."""
    require_capability(request, AccessCapability.IMPORT_EXPORT)
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/zip":
        raise HTTPException(status_code=415, detail="Import archive must use application/zip", headers=diagnostic_headers("OSW-IMP-002"))
    try:
        payload = await request.body()
        _verify_import_scope(request, payload)
        return apply_admin_import(db, signature_file_store, payload)
    except AdminImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _signature_image_upload_limit(db: Session) -> int:
    """Resolve configured limit; direct calls without injection use the safe default."""
    if isinstance(db, Session) and branding_context(db)["large_image_uploads"]:
        return MAX_SIGNATURE_IMAGE_BYTES
    return DEFAULT_SIGNATURE_IMAGE_BYTES


def require_personal_signature_asset_editor(request: Request, db: Session) -> str:
    """Personal image writes must obey the same restrictions as override saves."""
    email = normalized_user_email(require_signature_user(request))
    domain_name = email.rsplit("@", 1)[-1]
    domain = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == domain_name).first()
    if not domain or not domain.is_active or not domain.allow_overrides:
        raise HTTPException(status_code=403, detail="Personal signature overrides are disabled for this domain", headers=diagnostic_headers("OSW-SIG-002"))
    override = db.query(UserOverrideDB).filter(func.lower(UserOverrideDB.user_email) == email).first()
    if override and override.is_disabled:
        raise HTTPException(status_code=403, detail="Your personal signature has been disabled by an administrator", headers=diagnostic_headers("OSW-SIG-003"))
    return email


async def _write_signature_image(request: Request, db: Session) -> dict:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    try:
        filename = signature_file_store.write_image(
            await request.body(), content_type, max_bytes=_signature_image_upload_limit(db)
        )
    except (SignatureStorageError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"url": f"/signature-assets/{filename}"}


@app.post("/api/admin/signature-assets", status_code=201)
async def upload_signature_asset(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    return await _write_signature_image(request, db)


@app.post("/api/signature-assets", status_code=201)
async def upload_personal_signature_asset(request: Request, db: Session = Depends(get_db)):
    require_personal_signature_asset_editor(request, db)
    return await _write_signature_image(request, db)


class ImageUrlImportRequest(BaseModel):
    url: str = Field(min_length=12, max_length=2048)


def _import_signature_image_url(payload: ImageUrlImportRequest, db: Session) -> dict:
    try:
        filename = import_image_from_url(
            signature_file_store, payload.url, max_bytes=_signature_image_upload_limit(db)
        )
    except SignatureImageImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"url": f"/signature-assets/{filename}"}


@app.post("/api/admin/signature-assets/import-url", status_code=201)
def import_signature_asset_url(request: Request, payload: ImageUrlImportRequest, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    return _import_signature_image_url(payload, db)


@app.post("/api/signature-assets/import-url", status_code=201)
def import_personal_signature_asset_url(
    request: Request, payload: ImageUrlImportRequest, db: Session = Depends(get_db)
):
    require_personal_signature_asset_editor(request, db)
    return _import_signature_image_url(payload, db)


@app.get("/api/admin/signatures")
def list_signatures(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    signatures = db.query(SignatureDB).order_by(SignatureDB.name.asc()).all()
    signature_ids = [item.id for item in signatures]
    domains_by_signature = {}
    versions_by_signature = {}
    if signature_ids:
        # Fetch associations and version counts in constant query count,
        # without hydrating signature HTML or changing the response shape.
        for signature_id, domain_id in (
            db.query(SignatureDomainDB.signature_id, SignatureDomainDB.domain_id)
            .filter(SignatureDomainDB.signature_id.in_(signature_ids))
            .order_by(SignatureDomainDB.signature_id, SignatureDomainDB.domain_id)
            .all()
        ):
            domains_by_signature.setdefault(signature_id, []).append(domain_id)
        versions_by_signature = dict(
            db.query(SignatureVersionDB.signature_id, func.count(SignatureVersionDB.id))
            .filter(SignatureVersionDB.signature_id.in_(signature_ids))
            .group_by(SignatureVersionDB.signature_id)
            .all()
        )
    return [
        {
            "id": item.id,
            "name": item.name,
            "marker_code": hashlib.sha256(item.name.casefold().encode("utf-8")).hexdigest()[:4],
            "domain_id": item.domain_id,
            "domain_ids": domains_by_signature.get(item.id, []),
            "scope": item.scope,
            "is_active": item.is_active,
            "versions": versions_by_signature.get(item.id, 0),
        }
        for item in signatures
    ]


@app.post("/api/admin/signatures", status_code=201)
def create_signature_endpoint(
    payload: SignatureCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    user = request.session.get("user") or {}
    try:
        signature, version = create_signature(
            db,
            signature_file_store,
            name=payload.name,
            domain_id=payload.domain_id,
            domain_ids=payload.domain_ids,
            html_content=payload.html_content,
            is_active=payload.is_active,
            created_by=user.get("email"),
        )
    except DuplicateSignatureNameError as exc:
        raise HTTPException(status_code=400, detail=str(exc), headers=diagnostic_headers("OSW-SIG-021")) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {
        "id": signature.id,
        "version_id": version.id,
        "version_number": version.version_number,
    }


@app.put("/api/admin/signatures/{signature_id}")
def update_signature_endpoint(
    signature_id: str,
    payload: SignatureUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    user = request.session.get("user") or {}
    try:
        signature = update_signature(
            db, signature_file_store, signature_id, name=payload.name,
            domain_id=payload.domain_id, domain_ids=payload.domain_ids,
            is_active=payload.is_active,
            html_content=payload.html_content,
            created_by=user.get("email"),
        )
    except SignatureNotFoundError:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    except DuplicateSignatureNameError as exc:
        raise HTTPException(status_code=422, detail=str(exc), headers=diagnostic_headers("OSW-SIG-021")) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    domain_ids = [row.domain_id for row in db.query(SignatureDomainDB).filter(SignatureDomainDB.signature_id == signature.id).order_by(SignatureDomainDB.domain_id).all()]
    return {"id": signature.id, "name": signature.name, "domain_id": signature.domain_id,
            "domain_ids": domain_ids, "scope": signature.scope, "is_active": signature.is_active}



@app.get("/api/admin/signatures/{signature_id}/deletion-impact")
def get_signature_deletion_impact(
    signature_id: str, request: Request, db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    try:
        return inspect_signature_deletion(db, signature_id)
    except SignatureNotFoundError:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))


@app.delete("/api/admin/signatures/{signature_id}")
def delete_signature_endpoint(
    signature_id: str, request: Request, db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    try:
        return delete_signature_with_cleanup(db, signature_file_store, signature_id)
    except SignatureNotFoundError:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    except SignatureStorageError as exc:
        # Never leak absolute storage paths or filesystem details.
        logger.error("Could not safely delete signature: %s", type(exc).__name__)
        raise HTTPException(status_code=409, detail=str(exc))


@app.get("/api/admin/signatures/{signature_id}/versions")
def list_signature_versions(signature_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    signature = db.get(SignatureDB, signature_id)
    if signature is None:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    versions = (
        db.query(SignatureVersionDB)
        .filter(SignatureVersionDB.signature_id == signature_id)
        .order_by(SignatureVersionDB.version_number.desc())
        .all()
    )
    current_version_id = versions[0].id if versions else None
    return [
        {
            "id": item.id,
            "version_number": item.version_number,
            "sha256": item.sha256,
            "size_bytes": item.size_bytes,
            "created_by": item.created_by,
            "created_at": item.created_at,
            "is_current": item.id == current_version_id,
        }
        for item in versions
    ]


@app.get("/api/admin/signatures/{signature_id}/versions/{version_id}")
def get_signature_version(
    signature_id: str,
    version_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    signature = db.get(SignatureDB, signature_id)
    version = db.get(SignatureVersionDB, version_id)
    if signature is None or version is None or version.signature_id != signature_id:
        raise HTTPException(status_code=404, detail="Signature version not found", headers=diagnostic_headers("OSW-SIG-005"))
    try:
        html_content = signature_file_store.read(
            signature.name, uuid.UUID(hex=version.id), version.sha256
        )
    except (SignatureStorageError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="Signature version asset unavailable", headers=diagnostic_headers("OSW-SIG-006"))
    latest_version_id = db.query(SignatureVersionDB.id).filter(
        SignatureVersionDB.signature_id == signature_id
    ).order_by(SignatureVersionDB.version_number.desc()).limit(1).scalar()
    return {
        "id": version.id,
        "version_number": version.version_number,
        "sha256": version.sha256,
        "size_bytes": version.size_bytes,
        "created_by": version.created_by,
        "created_at": version.created_at,
        "html_content": html_content,
        "is_current": version.id == latest_version_id,
        "template_validation": _template_validation_status(html_content),
    }


@app.post("/api/admin/signatures/{signature_id}/versions", status_code=201)
def create_signature_version_endpoint(
    signature_id: str,
    payload: SignatureVersionCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    user = request.session.get("user") or {}
    try:
        version = add_signature_version(
            db,
            signature_file_store,
            signature_id,
            payload.html_content,
            created_by=user.get("email"),
        )
    except SignatureNotFoundError:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    return {"id": version.id, "version_number": version.version_number, "sha256": version.sha256}


@app.post("/api/admin/signatures/{signature_id}/versions/{version_id}/restore", status_code=201)
def restore_signature_version_endpoint(
    signature_id: str,
    version_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    user = request.session.get("user") or {}
    try:
        source_version = db.get(SignatureVersionDB, version_id)
        version = restore_signature_version(
            db,
            signature_file_store,
            signature_id,
            version_id,
            created_by=user.get("email"),
        )
    except SignatureNotFoundError:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    except SignatureVersionNotFoundError:
        raise HTTPException(status_code=404, detail="Signature version not found", headers=diagnostic_headers("OSW-SIG-005"))
    except SignatureStorageError:
        raise HTTPException(status_code=503, detail="Signature version asset unavailable", headers=diagnostic_headers("OSW-SIG-006"))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {
        "id": version.id,
        "version_number": version.version_number,
        "sha256": version.sha256,
        "restored_from_version_id": version_id,
        "restored_from_version_number": source_version.version_number if source_version is not None else None,
    }


def _render_catalog_preview(db: Session, raw_html: str, domain_id: int | None, values: dict) -> str:
    """Preview stored signature HTML with safe sample values and stable group members."""
    source, group_slots = prepare_group_placeholders(sanitize_signature_html(raw_html))
    group_values = {}
    for slug, token in group_slots.items():
        group_values[token] = Markup("")
        if domain_id is None:
            continue
        group = db.query(SignatureGroupDB).filter(
            SignatureGroupDB.slug == slug, SignatureGroupDB.is_active.is_(True)
        ).first()
        if group is None:
            continue
        selected = get_group_preview_signature(db, group.id, domain_id)
        if selected is None:
            continue
        version = db.query(SignatureVersionDB).filter(
            SignatureVersionDB.signature_id == selected.id
        ).order_by(SignatureVersionDB.version_number.desc()).first()
        if version is None:
            raise HTTPException(status_code=503, detail="Group signature version is unavailable", headers=diagnostic_headers("OSW-SIG-007"))
        try:
            nested = signature_file_store.read(
                selected.name, uuid.UUID(hex=version.id), version.sha256
            )
        except (SignatureStorageError, ValueError, TypeError):
            raise HTTPException(status_code=503, detail="Group signature asset unavailable", headers=diagnostic_headers("OSW-SIG-008"))
        nested = strip_group_placeholders(sanitize_signature_html(nested))
        # Nested HTML is allowlist-sanitized; profile values stay Jinja-autoescaped.
        group_values[token] = Markup(render_signature_template(nested, values))  # nosec B704
    return render_signature_template(source, {**values, **group_values})


@app.get("/api/admin/signatures/{signature_id}/preview")
def preview_catalog_signature(signature_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    signature = db.get(SignatureDB, signature_id)
    if signature is None:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    version = db.query(SignatureVersionDB).filter(
        SignatureVersionDB.signature_id == signature.id
    ).order_by(SignatureVersionDB.version_number.desc()).first()
    if version is None:
        raise HTTPException(status_code=503, detail="Signature version metadata is missing", headers=diagnostic_headers("OSW-SIG-009"))
    try:
        raw = signature_file_store.read(
            signature.name, uuid.UUID(hex=version.id), version.sha256
        )
    except (SignatureStorageError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="Signature asset unavailable", headers=diagnostic_headers("OSW-SIG-010"))
    assigned = db.query(SignatureDomainDB).filter(
        SignatureDomainDB.signature_id == signature.id
    ).order_by(SignatureDomainDB.domain_id).first()
    domain = db.get(DomainDB, assigned.domain_id) if assigned else db.query(DomainDB).filter(
        DomainDB.is_active.is_(True)
    ).order_by(DomainDB.id).first()
    domain_name = domain.domain_name if domain else "example.org"
    values = {
        "first_name": "Alex", "last_name": "Example",
        "title": "Position (Preview)", "phone": "+49 123 456789",
        "email": f"alex@{domain_name}", "domain_name": domain_name,
    }
    try:
        html = _render_catalog_preview(db, raw, domain.id if domain else None, values)
    except SignatureTemplateValidationError:
        raise
    except TemplateError:
        raise HTTPException(status_code=422, detail="Invalid signature template", headers=diagnostic_headers("OSW-SIG-011"))
    return {"html": html, "signature_id": signature.id, "rotation_state_changed": False}


@app.get("/api/admin/signature-groups/{group_id}/preview")
def preview_signature_group(
    group_id: str,
    domain_id: int,
    request: Request,
    db: Session = Depends(get_db),
):
    """Render a stable group preview without consuming a user's rotation state."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    group = db.get(SignatureGroupDB, group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Group not found", headers=diagnostic_headers("OSW-SIG-012"))
    selected = get_group_preview_signature(db, group_id, domain_id)
    if selected is None:
        raise HTTPException(status_code=404, detail="No eligible signature for this group and domain", headers=diagnostic_headers("OSW-SIG-013"))
    latest_version = (
        db.query(SignatureVersionDB)
        .filter(SignatureVersionDB.signature_id == selected.id)
        .order_by(SignatureVersionDB.version_number.desc())
        .first()
    )
    if latest_version is None:
        raise HTTPException(status_code=503, detail="Signature version metadata is missing", headers=diagnostic_headers("OSW-SIG-009"))
    try:
        raw_html = signature_file_store.read(
            selected.name, uuid.UUID(hex=latest_version.id), latest_version.sha256
        )
    except (SignatureStorageError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="Signature asset unavailable", headers=diagnostic_headers("OSW-SIG-010"))
    domain = db.get(DomainDB, domain_id)
    preview_values = {
        "first_name": "Alex",
        "last_name": "Example",
        "title": "Position (Preview)",
        "phone": "+49 123 456789",
        "email": f"alex@{domain.domain_name}",
        "domain_name": domain.domain_name,
    }
    try:
        html = _render_catalog_preview(db, raw_html, domain_id, preview_values)
    except SignatureTemplateValidationError:
        raise
    except TemplateError:
        raise HTTPException(status_code=422, detail="Invalid signature template", headers=diagnostic_headers("OSW-SIG-011"))
    return {
        "group_id": group.id,
        "group_slug": group.slug,
        "signature_id": selected.id,
        "signature_name": selected.name,
        "html": html,
        "rotation_state_changed": False,
    }


@app.get("/api/admin/signature-groups")
def list_signature_groups(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    groups = db.query(SignatureGroupDB).order_by(SignatureGroupDB.name.asc()).all()
    group_ids = [item.id for item in groups]
    members_by_group = {}
    domains_by_group = {}
    if group_ids:
        for member in (
            db.query(SignatureGroupMemberDB)
            .filter(SignatureGroupMemberDB.group_id.in_(group_ids))
            .order_by(SignatureGroupMemberDB.group_id, SignatureGroupMemberDB.signature_id)
            .all()
        ):
            members_by_group.setdefault(member.group_id, []).append({
                "signature_id": member.signature_id,
                "weight": member.weight,
                "is_enabled": member.is_enabled,
            })
        for group_id, domain_id in (
            db.query(SignatureGroupDomainDB.group_id, SignatureGroupDomainDB.domain_id)
            .filter(SignatureGroupDomainDB.group_id.in_(group_ids))
            .order_by(SignatureGroupDomainDB.group_id, SignatureGroupDomainDB.domain_id)
            .all()
        ):
            domains_by_group.setdefault(group_id, []).append(domain_id)
    return [
        {
            "id": group.id,
            "name": group.name,
            "slug": group.slug,
            "selection_policy": group.selection_policy,
            "is_active": group.is_active,
            "domain_ids": domains_by_group.get(group.id, []),
            "members": members_by_group.get(group.id, []),
        }
        for group in groups
    ]


@app.post("/api/admin/signature-groups", status_code=201)
def create_signature_group(payload: SignatureGroupCreateRequest, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    slug = (payload.slug or slugify(payload.name))[:64]
    if not slug or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", slug):
        raise HTTPException(status_code=422, detail="Invalid group slug", headers=diagnostic_headers("OSW-SIG-014"))
    if db.query(SignatureGroupDB).filter(SignatureGroupDB.slug == slug).first():
        raise HTTPException(status_code=409, detail="Group slug already exists", headers=diagnostic_headers("OSW-SIG-015"))
    domains = db.query(DomainDB).filter(DomainDB.id.in_(payload.domain_ids)).all() if payload.domain_ids else []
    if len(domains) != len(set(payload.domain_ids)):
        raise HTTPException(status_code=422, detail="One or more domains do not exist", headers=diagnostic_headers("OSW-DOM-004"))
    group = SignatureGroupDB(id=uuid.uuid4().hex, name=payload.name.strip(), slug=slug, is_active=payload.is_active)
    try:
        db.add(group)
        db.flush()
        db.add_all([SignatureGroupDomainDB(group_id=group.id, domain_id=item.id) for item in domains])
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"id": group.id, "slug": group.slug}


@app.put("/api/admin/signature-groups/{group_id}")
def update_signature_group(group_id: str, payload: SignatureGroupCreateRequest, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    group = db.get(SignatureGroupDB, group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Group not found", headers=diagnostic_headers("OSW-SIG-012"))
    slug = (payload.slug or slugify(payload.name))[:64]
    if not slug or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", slug):
        raise HTTPException(status_code=422, detail="Invalid group slug", headers=diagnostic_headers("OSW-SIG-014"))
    if db.query(SignatureGroupDB).filter(SignatureGroupDB.slug == slug, SignatureGroupDB.id != group_id).first():
        raise HTTPException(status_code=409, detail="Group slug already exists", headers=diagnostic_headers("OSW-SIG-015"))
    domains = db.query(DomainDB).filter(DomainDB.id.in_(payload.domain_ids)).all() if payload.domain_ids else []
    if len(domains) != len(set(payload.domain_ids)):
        raise HTTPException(status_code=422, detail="One or more domains do not exist", headers=diagnostic_headers("OSW-DOM-004"))
    group.name, group.slug, group.is_active = payload.name.strip(), slug, payload.is_active
    db.query(SignatureGroupDomainDB).filter(SignatureGroupDomainDB.group_id == group_id).delete(synchronize_session=False)
    db.add_all([SignatureGroupDomainDB(group_id=group_id, domain_id=item.id) for item in domains])
    db.commit()
    return {"status": "updated"}


@app.post("/api/admin/signature-groups/{group_id}/members", status_code=201)
def add_signature_group_member(group_id: str, payload: SignatureGroupMemberRequest, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    if db.get(SignatureGroupDB, group_id) is None:
        raise HTTPException(status_code=404, detail="Group not found", headers=diagnostic_headers("OSW-SIG-012"))
    if db.get(SignatureDB, payload.signature_id) is None:
        raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
    if db.get(SignatureGroupMemberDB, (group_id, payload.signature_id)):
        raise HTTPException(status_code=409, detail="Signature is already a member", headers=diagnostic_headers("OSW-SIG-016"))
    db.add(SignatureGroupMemberDB(group_id=group_id, signature_id=payload.signature_id, weight=payload.weight, is_enabled=payload.is_enabled))
    db.commit()
    return {"status": "created"}


@app.put("/api/admin/signature-groups/{group_id}/members/{signature_id}")
def update_signature_group_member(group_id: str, signature_id: str, payload: SignatureGroupMemberRequest, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    if payload.signature_id != signature_id:
        raise HTTPException(status_code=422, detail="Path and payload signature IDs must match", headers=diagnostic_headers("OSW-SIG-017"))
    member = db.get(SignatureGroupMemberDB, (group_id, signature_id))
    if member is None:
        raise HTTPException(status_code=404, detail="Group membership not found", headers=diagnostic_headers("OSW-SIG-018"))
    member.weight, member.is_enabled = payload.weight, payload.is_enabled
    db.commit()
    return {"status": "updated"}


@app.delete("/api/admin/signature-groups/{group_id}/members/{signature_id}")
def remove_signature_group_member(group_id: str, signature_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    member = db.get(SignatureGroupMemberDB, (group_id, signature_id))
    if member is None:
        raise HTTPException(status_code=404, detail="Group membership not found", headers=diagnostic_headers("OSW-SIG-018"))
    db.delete(member)
    db.commit()
    return {"status": "deleted"}


@app.delete("/api/admin/signature-groups/{group_id}")
def delete_signature_group(group_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    group = db.get(SignatureGroupDB, group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Group not found", headers=diagnostic_headers("OSW-SIG-012"))
    if db.query(SignatureRuleDB).filter(SignatureRuleDB.group_id == group_id).first():
        raise HTTPException(status_code=409, detail="Group is referenced by a rule; update the rule first", headers=diagnostic_headers("OSW-SIG-019"))
    if db.query(SignatureScheduleDB).filter(SignatureScheduleDB.group_id == group_id).first():
        raise HTTPException(status_code=409, detail="Group is referenced by a schedule; update the schedule first", headers=diagnostic_headers("OSW-SIG-020"))
    db.delete(group)
    db.commit()
    return {"status": "deleted"}


def _normalized_schedule_window(payload: SignatureScheduleRequest):
    if payload.starts_at.tzinfo is None or payload.starts_at.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Schedule start must include a timezone", headers=diagnostic_headers("OSW-RULE-001"))
    if payload.ends_at.tzinfo is None or payload.ends_at.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Schedule end must include a timezone", headers=diagnostic_headers("OSW-RULE-002"))
    starts_at = payload.starts_at.astimezone(timezone.utc)
    ends_at = payload.ends_at.astimezone(timezone.utc)
    if starts_at >= ends_at:
        raise HTTPException(status_code=422, detail="Schedule end must be after start", headers=diagnostic_headers("OSW-RULE-003"))
    return starts_at, ends_at


def _schedule_target_scope(db: Session, payload: SignatureScheduleRequest):
    if payload.domain_id is not None and db.get(DomainDB, payload.domain_id) is None:
        raise HTTPException(status_code=404, detail="Schedule domain not found", headers=diagnostic_headers("OSW-RULE-004"))

    if payload.target_type == "SIGNATURE":
        if not payload.signature_id or payload.group_id:
            raise HTTPException(status_code=422, detail="SIGNATURE schedules require signature_id only", headers=diagnostic_headers("OSW-RULE-005"))
        target = db.get(SignatureDB, payload.signature_id)
        if target is None or not target.is_active:
            raise HTTPException(status_code=422, detail="Active target signature not found", headers=diagnostic_headers("OSW-RULE-006"))
        assigned = {
            row.domain_id for row in db.query(SignatureDomainDB)
            .filter(SignatureDomainDB.signature_id == target.id).all()
        }
    else:
        if not payload.group_id or payload.signature_id:
            raise HTTPException(status_code=422, detail="GROUP schedules require group_id only", headers=diagnostic_headers("OSW-RULE-007"))
        target = db.get(SignatureGroupDB, payload.group_id)
        if target is None or not target.is_active:
            raise HTTPException(status_code=422, detail="Active target group not found", headers=diagnostic_headers("OSW-RULE-008"))
        assigned = {
            row.domain_id for row in db.query(SignatureGroupDomainDB)
            .filter(SignatureGroupDomainDB.group_id == target.id).all()
        }

    if payload.domain_id is None and assigned:
        raise HTTPException(status_code=422, detail="All-domain schedules require a globally scoped target", headers=diagnostic_headers("OSW-RULE-009"))
    if payload.domain_id is not None and assigned and payload.domain_id not in assigned:
        raise HTTPException(status_code=422, detail="Scheduled target is not assigned to the selected domain", headers=diagnostic_headers("OSW-RULE-010"))


def _serialize_schedule(item: SignatureScheduleDB):
    def iso_utc(value):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    return {
        "id": item.id,
        "name": item.name,
        "target_type": item.target_type,
        "signature_id": item.signature_id,
        "group_id": item.group_id,
        "domain_id": item.domain_id,
        "starts_at": iso_utc(item.starts_at),
        "ends_at": iso_utc(item.ends_at),
        "priority": item.priority,
        "is_enabled": item.is_enabled,
    }


@app.get("/api/admin/schedules")
def list_signature_schedules(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    items = (
        db.query(SignatureScheduleDB)
        .order_by(SignatureScheduleDB.starts_at.asc(), SignatureScheduleDB.priority.desc(), SignatureScheduleDB.id.asc())
        .all()
    )
    return [_serialize_schedule(item) for item in items]


@app.post("/api/admin/schedules", status_code=201)
def create_signature_schedule(
    payload: SignatureScheduleRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    starts_at, ends_at = _normalized_schedule_window(payload)
    if not payload.name.strip():
        raise HTTPException(status_code=422, detail="Schedule name must not be blank", headers=diagnostic_headers("OSW-RULE-011"))
    _schedule_target_scope(db, payload)
    item = SignatureScheduleDB(
        id=uuid.uuid4().hex,
        name=payload.name.strip(),
        target_type=payload.target_type,
        signature_id=payload.signature_id,
        group_id=payload.group_id,
        domain_id=payload.domain_id,
        starts_at=starts_at,
        ends_at=ends_at,
        priority=payload.priority,
        is_enabled=payload.is_enabled,
    )
    db.add(item)
    db.commit()
    return _serialize_schedule(item)


@app.put("/api/admin/schedules/{schedule_id}")
def update_signature_schedule(
    schedule_id: str,
    payload: SignatureScheduleRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    item = db.get(SignatureScheduleDB, schedule_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Schedule not found", headers=diagnostic_headers("OSW-RULE-012"))
    starts_at, ends_at = _normalized_schedule_window(payload)
    if not payload.name.strip():
        raise HTTPException(status_code=422, detail="Schedule name must not be blank", headers=diagnostic_headers("OSW-RULE-011"))
    _schedule_target_scope(db, payload)
    item.name = payload.name.strip()
    item.target_type = payload.target_type
    item.signature_id = payload.signature_id
    item.group_id = payload.group_id
    item.domain_id = payload.domain_id
    item.starts_at = starts_at
    item.ends_at = ends_at
    item.priority = payload.priority
    item.is_enabled = payload.is_enabled
    db.commit()
    return _serialize_schedule(item)


@app.delete("/api/admin/schedules/{schedule_id}")
def delete_signature_schedule(schedule_id: str, request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    item = db.get(SignatureScheduleDB, schedule_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Schedule not found", headers=diagnostic_headers("OSW-RULE-012"))
    db.delete(item)
    db.commit()
    return {"status": "deleted"}


@app.post("/api/admin/schedules/{schedule_id}/convert-rule", status_code=201)
def convert_legacy_schedule_to_rule(
    schedule_id: str, payload: SignatureRuleCreateRequest,
    request: Request, db: Session = Depends(get_db),
):
    """Replace a legacy schedule and insert a timed rule in one transaction."""
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    old = db.get(SignatureScheduleDB, schedule_id)
    if old is None:
        raise HTTPException(status_code=404, detail="Schedule not found", headers=diagnostic_headers("OSW-RULE-012"))
    _validate_rule_time_windows(payload.conditions)
    if not any(item.kind == "time_window" for item in payload.conditions):
        raise HTTPException(status_code=422, detail="A time window is required", headers=diagnostic_headers("OSW-RULE-013"))
    if payload.action_mode == "GROUP":
        target = db.get(SignatureGroupDB, payload.group_id) if payload.group_id and not payload.signature_id else None
        if target is None or not target.is_active:
            raise HTTPException(status_code=422, detail="Active target group not found", headers=diagnostic_headers("OSW-RULE-008"))
    elif payload.action_mode == "SIGNATURE":
        target = db.get(SignatureDB, payload.signature_id) if payload.signature_id and not payload.group_id else None
        if target is None or not target.is_active:
            raise HTTPException(status_code=422, detail="Active target signature not found", headers=diagnostic_headers("OSW-RULE-006"))
    elif payload.signature_id or payload.group_id:
        raise HTTPException(status_code=422, detail="NONE rules cannot target a signature or group", headers=diagnostic_headers("OSW-RULE-014"))
    rule = SignatureRuleDB(
        id=uuid.uuid4().hex, name=payload.name.strip(),
        priority=payload.priority, action_mode=payload.action_mode,
        signature_id=payload.signature_id, group_id=payload.group_id,
        is_enabled=payload.is_enabled,
    )
    try:
        db.add(rule)
        db.flush()
        db.add_all([
            SignatureRuleConditionDB(rule_id=rule.id, kind=c.kind, key=c.key, value=c.value)
            for c in payload.conditions
        ])
        db.delete(old)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"id": rule.id, "status": "converted"}


@app.get("/api/admin/rules")
def list_signature_rules(request: Request, db: Session = Depends(get_db)):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    rules = (
        db.query(SignatureRuleDB)
        .order_by(SignatureRuleDB.priority.desc(), SignatureRuleDB.id.asc())
        .all()
    )
    rule_ids = [rule.id for rule in rules]
    conditions_by_rule = {}
    if rule_ids:
        for item in (
            db.query(SignatureRuleConditionDB)
            .filter(SignatureRuleConditionDB.rule_id.in_(rule_ids))
            .order_by(SignatureRuleConditionDB.rule_id, SignatureRuleConditionDB.id)
            .all()
        ):
            conditions_by_rule.setdefault(item.rule_id, []).append({
                "kind": item.kind, "key": item.key, "value": item.value,
            })
    return [
        {
            "id": rule.id,
            "name": rule.name,
            "priority": rule.priority,
            "action_mode": rule.action_mode,
            "signature_id": rule.signature_id,
            "group_id": rule.group_id,
            "is_enabled": rule.is_enabled,
            "conditions": conditions_by_rule.get(rule.id, []),
        }
        for rule in rules
    ]


def _validate_rule_time_windows(conditions: List[SignatureRuleConditionRequest]) -> None:
    windows = [condition for condition in conditions if condition.kind == "time_window"]
    if len(windows) > 1:
        raise HTTPException(status_code=422, detail="Only one time window is allowed", headers=diagnostic_headers("OSW-RULE-015"))
    for condition in windows:
        try:
            start = datetime.fromisoformat(condition.key.replace("Z", "+00:00"))
            end = datetime.fromisoformat(condition.value.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            raise HTTPException(status_code=422, detail="Invalid time window", headers=diagnostic_headers("OSW-RULE-016"))
        if (start.tzinfo is None or start.utcoffset() is None or
                end.tzinfo is None or end.utcoffset() is None or start >= end):
            raise HTTPException(status_code=422, detail="Time window must use ordered timezone-aware dates", headers=diagnostic_headers("OSW-RULE-017"))


@app.post("/api/admin/rules", status_code=201)
def create_signature_rule(
    payload: SignatureRuleCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    _validate_rule_time_windows(payload.conditions)
    if payload.action_mode == "GROUP":
        if not payload.group_id or payload.signature_id:
            raise HTTPException(status_code=422, detail="GROUP rules require group_id only", headers=diagnostic_headers("OSW-RULE-018"))
        target_group = db.get(SignatureGroupDB, payload.group_id)
        if target_group is None or not target_group.is_active:
            raise HTTPException(status_code=422, detail="Active target group not found", headers=diagnostic_headers("OSW-RULE-008"))
    elif payload.action_mode == "SIGNATURE":
        if not payload.signature_id or payload.group_id:
            raise HTTPException(status_code=422, detail="SIGNATURE rules require signature_id only", headers=diagnostic_headers("OSW-RULE-019"))
        target_signature = db.get(SignatureDB, payload.signature_id)
        if target_signature is None:
            raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
        if not target_signature.is_active:
            raise HTTPException(status_code=422, detail="Inactive signatures cannot be rule targets", headers=diagnostic_headers("OSW-RULE-020"))
    elif payload.signature_id or payload.group_id:
        raise HTTPException(status_code=422, detail="NONE rules cannot target a signature or group", headers=diagnostic_headers("OSW-RULE-014"))
    rule = SignatureRuleDB(
        id=uuid.uuid4().hex,
        name=payload.name.strip(),
        priority=payload.priority,
        action_mode=payload.action_mode,
        signature_id=payload.signature_id,
        group_id=payload.group_id,
        is_enabled=payload.is_enabled,
    )
    try:
        db.add(rule)
        db.flush()
        db.add_all([
            SignatureRuleConditionDB(
                rule_id=rule.id,
                kind=condition.kind,
                key=condition.key,
                value=condition.value,
            )
            for condition in payload.conditions
        ])
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"id": rule.id}


@app.put("/api/admin/rules/{rule_id}")
def update_signature_rule(
    rule_id: str,
    payload: SignatureRuleCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    rule = db.get(SignatureRuleDB, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found", headers=diagnostic_headers("OSW-RULE-021"))
    _validate_rule_time_windows(payload.conditions)
    if payload.action_mode == "GROUP":
        if not payload.group_id or payload.signature_id:
            raise HTTPException(status_code=422, detail="GROUP rules require group_id only", headers=diagnostic_headers("OSW-RULE-018"))
        target_group = db.get(SignatureGroupDB, payload.group_id)
        if target_group is None or not target_group.is_active:
            raise HTTPException(status_code=422, detail="Active target group not found", headers=diagnostic_headers("OSW-RULE-008"))
    elif payload.action_mode == "SIGNATURE":
        if not payload.signature_id or payload.group_id:
            raise HTTPException(status_code=422, detail="SIGNATURE rules require signature_id only", headers=diagnostic_headers("OSW-RULE-019"))
        target_signature = db.get(SignatureDB, payload.signature_id)
        if target_signature is None:
            raise HTTPException(status_code=404, detail="Signature not found", headers=diagnostic_headers("OSW-SIG-004"))
        if not target_signature.is_active:
            raise HTTPException(status_code=422, detail="Inactive signatures cannot be rule targets", headers=diagnostic_headers("OSW-RULE-020"))
    elif payload.signature_id or payload.group_id:
        raise HTTPException(status_code=422, detail="NONE rules cannot target a signature or group", headers=diagnostic_headers("OSW-RULE-014"))
    try:
        rule.name = payload.name.strip()
        rule.priority = payload.priority
        rule.action_mode = payload.action_mode
        rule.signature_id = payload.signature_id
        rule.group_id = payload.group_id
        rule.is_enabled = payload.is_enabled
        db.query(SignatureRuleConditionDB).filter(
            SignatureRuleConditionDB.rule_id == rule_id
        ).delete(synchronize_session=False)
        db.add_all([
            SignatureRuleConditionDB(
                rule_id=rule_id,
                kind=condition.kind,
                key=condition.key,
                value=condition.value,
            )
            for condition in payload.conditions
        ])
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"status": "updated"}


@app.delete("/api/admin/rules/{rule_id}")
def delete_signature_rule(
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    if not is_admin_user(request):
        raise HTTPException(status_code=403, detail="Admins only")
    rule = db.get(SignatureRuleDB, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found", headers=diagnostic_headers("OSW-RULE-021"))
    db.delete(rule)
    db.commit()
    return {"status": "deleted"}

# ==========================================
# SHARED SIGNATURE ENGINE
# ==========================================
async def _verify_signature_provisioning(db: Session, email: str, domain: DomainDB) -> bool:
    return await authorized_for_mail_signature(
        db, email, domain, identity_provider_registry
    )


def _signature_engine_service() -> SignatureEngineService:
    """Build the shared service from application-owned collaborators."""
    return SignatureEngineService(
        identity_resolver=get_identity_attributes,
        file_store=signature_file_store,
        provisioning_guard=_verify_signature_provisioning,
    )


async def resolve_signature_engine(
    db: Session,
    engine_request: SignatureEngineRequest,
    *,
    commit_selection: bool = True,
    preview_only: bool = False,
    preview_template_html: str | None = None,
) -> SignatureEngineResult:
    """Run synchronous SQLAlchemy and rendering work outside the ASGI event loop.

    A private event loop in the worker supports the existing async identity
    providers without sharing this SQLAlchemy Session across simultaneous tasks.
    Both HTTP routes and mail adapters use this same execution path.
    """
    # SQLite connections may be bound to the creating thread and in-memory
    # databases are per-connection. Transferring an injected SQLite Session
    # to a worker can corrupt request isolation or fail to find its tables.
    # Keep SQLite session work on its originating event loop; PostgreSQL is
    # the supported scalable production path with worker offloading.
    preview_options = {"preview_only": True} if preview_only else {}
    if preview_template_html is not None:
        preview_options["preview_template_html"] = preview_template_html
    if isinstance(db, Session) and db.get_bind().dialect.name == "sqlite":
        return await _signature_engine_service().resolve(
            db, engine_request, commit_selection=commit_selection, **preview_options
        )

    def process():
        return asyncio.run(_signature_engine_service().resolve(
            db, engine_request, commit_selection=commit_selection, **preview_options
        ))

    try:
        return await to_thread.run_sync(process)
    except DatabasePoolTimeout as exc:
        logger.warning("Engine database connection pool exhausted")
        raise SignatureEngineError(
            "DATABASE_POOL_EXHAUSTED", "Database connection pool is temporarily busy"
        ) from exc
    except SQLAlchemyError as exc:
        # PostgreSQL 55P03: bounded lock timeout; keep the failure
        # explicit, safe and retryable without leaking database details.
        if getattr(getattr(exc, "orig", None), "sqlstate", None) == "55P03":
            raise SignatureEngineError(
                "ROTATION_CONTENTION", "Signature selection is temporarily busy"
            ) from exc
        raise


_ENGINE_ERROR_HTTP_STATUS = {
    "SIGNATURE_VERSION_METADATA_MISSING": 503,
    "SIGNATURE_ASSET_UNAVAILABLE": 503,
    "INVALID_STORED_RULE": 500,
    "GROUP_SIGNATURE_VERSION_METADATA_MISSING": 503,
    "GROUP_SIGNATURE_ASSET_UNAVAILABLE": 503,
    "INVALID_TEMPLATE": 422,
    "IDENTITY_PROVIDER_UNAVAILABLE": 503,
    "PROVISIONING_DENIED": 503,
    "ROTATION_CONTENTION": 503,
    "DATABASE_POOL_EXHAUSTED": 503,
    "INLINE_IMAGE_ASSET_UNAVAILABLE": 503,
    "INLINE_IMAGE_LIMIT": 422,
    "UNMANAGED_INLINE_IMAGE": 422,
    "INVALID_INLINE_IMAGE": 422,
}


def _engine_http_exception(error: SignatureEngineError) -> HTTPException:
    return HTTPException(
        status_code=_ENGINE_ERROR_HTTP_STATUS.get(error.code, 500),
        detail=error.safe_message,
        headers=diagnostic_headers(ENGINE_CODES.get(error.code, "OSW-SYS-002")),
    )


@app.get("/api/v1/engine/signatures/{email}", name="get_engine_signature_v1")
@app.get("/api/signature/{email}", name="get_rspamd_signature_legacy")
async def get_engine_signature(
    email: str,
    response: Response,
    x_engine_key: Optional[str] = Header(None),
    x_signature_name: Optional[str] = Header(None, alias="X-OpenSigWeave-Signature"),
    x_signature_code: Optional[str] = Header(None, alias="X-OpenSigWeave-Signature-Code"),
    db: Session = Depends(get_db),
    x_inline_images: Optional[str] = Header(None, alias="X-OpenSigWeave-Inline-Images"),
    x_domain_images: Optional[str] = Header(None, alias="X-OpenSigWeave-Domain-Images"),
):
    """HTTP transport wrapper; all selection and rendering lives in the service."""
    response.headers["Cache-Control"] = "no-store, private"
    auth_kind, _ = _authorize_adapter_request(
        db, x_engine_key, required_scope="adapter:signatures"
    )
    if not auth_kind:
        raise HTTPException(status_code=401, detail="Unauthorized Engine Request", headers=diagnostic_headers("OSW-ENG-001"))

    try:
        # FastAPI resolves Header defaults to str/None in HTTP requests. Direct
        # Python callers (including legacy API regression tests) instead receive
        # the Header descriptor for omitted optional arguments; treat only that
        # framework sentinel as absent, never arbitrary malformed values.
        selector_name = None if isinstance(x_signature_name, HeaderParameter) else x_signature_name
        selector_code = None if isinstance(x_signature_code, HeaderParameter) else x_signature_code
        engine_request = normalize_engine_request(
            email, selector_name, selector_code
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        # Keep positional in-process callers working: a direct Python call uses
        # the FastAPI Header descriptor as its omitted default value.
        inline_mode = x_inline_images if isinstance(x_inline_images, str) else None
        want_cid = inline_mode == "cid"
        if inline_mode is not None and not want_cid:
            raise HTTPException(status_code=400, detail="Unsupported inline image mode", headers=diagnostic_headers("OSW-ENG-002"))
        # New managed Rspamd declares domain-mode capability alongside CID.
        # Older engines ignore that extra header and safely retain CID behavior;
        # old/manual adapters keep their explicit transport-level behavior.
        if isinstance(x_domain_images, str):
            if x_domain_images != "1" or not want_cid:
                raise HTTPException(status_code=400, detail="Unsupported domain image capability", headers=diagnostic_headers("OSW-ENG-003"))
            sender_domain = engine_request.sender_email.rsplit("@", 1)[1]
            domain = db.query(DomainDB).filter(func.lower(DomainDB.domain_name) == sender_domain).first()
            if domain is not None:
                want_cid = domain.inline_image_mode == "cid"
        result = await resolve_signature_engine(
            db, engine_request, commit_selection=not want_cid
        )
        payload = result.to_payload()
        if want_cid and payload["html"]:
            payload["html"], payload["inline_assets"] = build_cid_payload(
                payload["html"], signature_file_store
            )
        if want_cid:
            db.commit()
    except SignatureEngineError as exc:
        db.rollback()
        raise _engine_http_exception(exc)
    record_verified_adapter_activity(
        SessionLocal, "engine",
        on_change=lambda: portal_realtime_hub.publish("/api/admin/mail-adapter-setup"))
    return payload


# ==========================================
# STALWART MTA HOOK ADAPTER
# ==========================================
@app.post("/api/v1/adapters/stalwart/mta-hook", name="stalwart_mta_hook")
async def stalwart_mta_hook(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    db: Session = Depends(get_db),
):
    hook_token = os.environ.get("STALWART_HOOK_TOKEN", "")
    scheme, separator, credentials = authorization.partition(" ") if isinstance(authorization, str) else ("", "", "")
    supplied_token = credentials.strip() if separator and scheme.casefold() == "bearer" else ""
    if not hook_token or not hmac.compare_digest(supplied_token, hook_token):
        raise HTTPException(status_code=401, detail="Unauthorized Stalwart hook request", headers=diagnostic_headers("OSW-AUTH-010"))

    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid Stalwart hook JSON", headers=diagnostic_headers("OSW-MIME-001"))
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid Stalwart hook payload", headers=diagnostic_headers("OSW-MIME-002"))

    context = payload.get("context")
    envelope = payload.get("envelope")
    message = payload.get("message")
    if not isinstance(context, dict) or context.get("stage") != "data":
        raise HTTPException(status_code=400, detail="Only Stalwart DATA-stage requests are supported", headers=diagnostic_headers("OSW-MIME-003"))
    sasl = context.get("sasl")
    if not isinstance(sasl, dict) or not isinstance(sasl.get("login"), str) or not sasl["login"].strip():
        # Do not inject into unauthenticated inbound mail. Stalwart must also
        # enforce authenticated sender/alias authorization in its SMTP policy.
        return {"action": "accept"}
    if not isinstance(envelope, dict) or not isinstance(envelope.get("from"), dict):
        raise HTTPException(status_code=400, detail="Missing Stalwart envelope sender", headers=diagnostic_headers("OSW-MIME-004"))
    sender = envelope["from"].get("address")
    if not isinstance(sender, str) or not sender.strip():
        raise HTTPException(status_code=400, detail="Missing Stalwart envelope sender address", headers=diagnostic_headers("OSW-MIME-005"))
    if not isinstance(message, dict) or not isinstance(message.get("headers"), list):
        raise HTTPException(status_code=400, detail="Missing Stalwart message", headers=diagnostic_headers("OSW-MIME-006"))

    def header_values(name: str) -> list[str]:
        values = []
        for item in message["headers"]:
            if (
                isinstance(item, list)
                and len(item) == 2
                and isinstance(item[0], str)
                and item[0].casefold() == name.casefold()
                and isinstance(item[1], str)
            ):
                values.append(item[1].strip())
        return values

    signature_values = header_values("X-OpenSigWeave-Signature")
    code_values = header_values("X-OpenSigWeave-Signature-Code")
    signature_name = signature_values[0] if len(signature_values) == 1 else None
    signature_code = code_values[0] if len(code_values) == 1 else None

    try:
        # Internal-only provenance and capability validation. The header From
        # is *never* allowed to override the authenticated envelope sender.
        # Unauthenticated inbound requests returned above without processing.
        from_values = header_values("From")
        kind = (MessageKind.REPLY
                if header_values("In-Reply-To") or header_values("References")
                else MessageKind.NEW)
        engine_request = prepare_adapter_context(
            sender,
            authenticated_principal=sasl["login"],
            adapter_name="stalwart",
            adapter_version="experimental-1",
            message_kind=kind,
            capabilities=AdapterCapabilities(frozenset({
                Capability.PLAIN, Capability.HTML,
                Capability.REPLY_PLACEMENT, Capability.FORWARD_PLACEMENT,
            })),
            header_from=from_values[0] if len(from_values) == 1 else None,
            signature_name=signature_name,
            signature_code=signature_code,
        ).engine_request
    except ValueError as exc:
        # Context failures must not leave the caller-owned SQLAlchemy session
        # in a potentially dirty state. This also covers malformed From input
        # rejected earlier than the MIME rewriter after the new preflight.
        db.rollback()
        raise HTTPException(status_code=400, detail="Invalid authenticated adapter context", headers=diagnostic_headers("OSW-ADP-016")) from exc
    try:
        # The adapter may still decline to modify this MIME message (for example,
        # signed mail or a reply excluded by policy). Keep rotation updates pending
        # until the adapter confirms that it will replace the message body.
        engine_result = await resolve_signature_engine(
            db, engine_request, commit_selection=False
        )
    except SignatureEngineError as exc:
        db.rollback()
        raise _engine_http_exception(exc)

    try:
        signature_payload = engine_result.to_payload()
        inline_mode = os.environ.get("STALWART_INLINE_IMAGES", "external").strip().casefold()
        if inline_mode not in {"external", "cid"}:
            raise ValueError("Invalid STALWART_INLINE_IMAGES")
        if inline_mode == "cid" and signature_payload["html"]:
            signature_payload["html"], signature_payload["inline_assets"] = build_cid_payload(
                signature_payload["html"], signature_file_store
            )
        hook_response = build_stalwart_hook_response(payload, signature_payload)
    except SignatureEngineError as exc:
        db.rollback()
        raise _engine_http_exception(exc)
    except (TypeError, ValueError):
        db.rollback()
        logger.warning("Rejected malformed Stalwart MTA hook message")
        raise HTTPException(status_code=400, detail="Invalid Stalwart message structure", headers=diagnostic_headers("OSW-MIME-007"))

    # Only the adapter's actual body replacement may advance rotation. An
    # Engine-selected template alone cannot be reported as successfully applied.
    modifications = hook_response.get("modifications", [])
    if any(
        isinstance(item, dict) and item.get("type") == "replaceContents"
        for item in modifications
    ):
        AdapterOutcome.applied(engine_result, mutation_verified=True)
        db.commit()
    else:
        db.rollback()
    record_verified_adapter_activity(
        SessionLocal, "stalwart",
        on_change=lambda: portal_realtime_hub.publish("/api/admin/mail-adapter-setup"))
    return hook_response
