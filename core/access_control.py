"""Release-2 authorization and session policy shared by browser and adapters.

This file does not create an IdP or introduce automatic implicit roles:
provider group claims are trusted only after authenticated login, within the
signed session cookie and within the configured domain/provider boundaries.
"""
from __future__ import annotations

import math
import time
from enum import Enum
from typing import Any


SESSION_TTL_SECONDS = 3600
PORTAL_GROUPS = frozenset({"signature-users", "signature-admins"})


class Role(str, Enum):
    ANONYMOUS = "anonymous"
    SIGNATURE_USER = "signature_user"
    ADMINISTRATOR = "administrator"
    MANAGEMENT = "management_machine"
    ENGINE = "engine_machine"


class Capability(str, Enum):
    PERSONAL_READ = "personal.read"
    PERSONAL_WRITE = "personal.write"
    PERSONAL_PREVIEW = "personal.preview"
    ADMIN_READ = "admin.read"
    ADMIN_WRITE = "admin.write"
    IMPORT_EXPORT = "admin.import_export"
    BACKUP = "admin.backup"
    SYSTEM_STATUS = "admin.system_status"
    PROVIDER_CONFIG = "admin.identity_configuration"
    ENGINE_RESOLVE = "engine.resolve"


PERMISSIONS: dict[Role, frozenset[Capability]] = {
    Role.ANONYMOUS: frozenset(),
    Role.SIGNATURE_USER: frozenset({
        Capability.PERSONAL_READ, Capability.PERSONAL_WRITE,
        Capability.PERSONAL_PREVIEW,
    }),
    Role.ADMINISTRATOR: frozenset(Capability) - {Capability.ENGINE_RESOLVE},
    Role.MANAGEMENT: frozenset({
        Capability.ADMIN_READ, Capability.ADMIN_WRITE, Capability.IMPORT_EXPORT,
        Capability.BACKUP, Capability.SYSTEM_STATUS, Capability.PROVIDER_CONFIG,
    }),
    Role.ENGINE: frozenset({Capability.ENGINE_RESOLVE}),
}


def valid_group_claim(groups: Any) -> bool:
    return (
        isinstance(groups, (list, tuple, set, frozenset))
        and len(groups) <= 128
        and all(isinstance(item, str) and 0 < len(item) <= 255 for item in groups)
    )


def session_identity_is_active(user: Any, *, now: float | None = None) -> bool:
    """Validate signed-session identity and expiry independently of roles.

    A signed, temporally valid account without valid role groups is
    authenticated but forbidden (403), not an unauthenticated caller (401).
    """
    if not isinstance(user, dict):
        return False
    source = user.get("auth_source")
    if source is not None and source not in {"local", "ldap", "oidc"}:
        return False
    if source in {"ldap", "oidc"}:
        provider_id = user.get("auth_provider_id")
        if not isinstance(provider_id, str) or not provider_id or len(provider_id) > 64:
            return False
        # All new externally authenticated sessions have a bounded lifetime.
        # Older signed cookies retain their existing at-most-one-hour cookie TTL.
    instant = time.time() if now is None else now
    for field in ("issued_at", "auth_expires_at"):
        if field not in user:
            continue
        value = user[field]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return False
        if field == "issued_at" and value > instant + 60:
            return False
        if field == "auth_expires_at" and value <= instant:
            return False
    issued = user.get("issued_at")
    explicit_expiry = user.get("session_expires_at")
    if explicit_expiry is not None:
        # A new session must carry a fixed, bounded expiry signed by Starlette.
        if (isinstance(issued, bool) or not isinstance(issued, (int, float))
                or not math.isfinite(issued) or isinstance(explicit_expiry, bool)
                or not isinstance(explicit_expiry, (int, float))
                or not math.isfinite(explicit_expiry)
                or explicit_expiry <= instant or explicit_expiry <= issued
                or explicit_expiry > issued + 2592000):
            return False
    elif isinstance(issued, (int, float)) and issued + SESSION_TTL_SECONDS <= instant:
        # Old one-hour signed sessions never become longer after an upgrade.
        return False
    return True


def session_is_active(user: Any, *, now: float | None = None) -> bool:
    """An active signed session must also have structurally valid groups."""
    return (session_identity_is_active(user, now=now)
            and valid_group_claim(user.get("groups", [])))


def role_from_session(user: Any, *, now: float | None = None) -> Role:
    if not session_is_active(user, now=now):
        return Role.ANONYMOUS
    if user.get("auth_source") == "oidc":
        # Old signed OIDC cookies and raw provider labels never imply a role.
        # The middleware and WebSocket guard recheck this assertion against
        # current provider-scoped PostgreSQL mappings on every protected use.
        from core.oidc_role_mapping import browser_role_groups, valid_oidc_groups
        role_value = user.get("oidc_role")
        if role_value not in {Role.ADMINISTRATOR.value, Role.SIGNATURE_USER.value}:
            return Role.ANONYMOUS
        if not valid_oidc_groups(user.get("oidc_groups")):
            return Role.ANONYMOUS
        role = Role(role_value)
        return role if user.get("groups") == browser_role_groups(role) else Role.ANONYMOUS
    groups = set(user.get("groups", ()))
    if "signature-admins" in groups:
        return Role.ADMINISTRATOR
    if "signature-users" in groups:
        return Role.SIGNATURE_USER
    return Role.ANONYMOUS


def allowed(role: Role, capability: Capability) -> bool:
    return capability in PERMISSIONS[role]


def managed_login_still_authorized(db, user: dict) -> bool:
    """Only checks locally managed assignments; never pretends to query an IdP.

    Deleted/disabled domain or provider revoke the cached browser session on
    its next HTTP access. A user disabled at the external IdP after login is
    bounded by the signed cookie lifetime, not instantaneously discovered.
    """
    if not session_is_active(user):
        return False
    if user.get("auth_source") not in {"ldap", "oidc"}:
        return False
    email = user.get("email", "")
    if not isinstance(email, str) or email.count("@") != 1:
        return False
    from sqlalchemy import func
    from models import DomainDB, IdentityProviderDB

    domain_name = email.rsplit("@", 1)[-1].casefold()
    domain = db.query(DomainDB).filter(
        func.lower(DomainDB.domain_name) == domain_name
    ).first()
    provider_id = user["auth_provider_id"]
    if (domain is None or not domain.is_active or
            domain.authentication_provider_id != provider_id):
        return False
    provider = db.get(IdentityProviderDB, provider_id)
    if provider is None or not provider.is_enabled:
        return False
    if user["auth_source"] == "ldap":
        return provider.provider_type == "ldap"
    if provider.provider_type not in {"oidc", "authentik"}:
        return False
    # A local mapping deletion/disable/downgrade must revoke the cookie on the
    # next protected operation. Neither cached profile groups nor the cookie's
    # own claimed role can keep a permission alive.
    from core.oidc_role_mapping import resolve_oidc_role
    asserted_role = role_from_session(user)
    return (
        asserted_role in {Role.SIGNATURE_USER, Role.ADMINISTRATOR}
        and resolve_oidc_role(db, provider_id, user.get("oidc_groups")) == asserted_role
    )
