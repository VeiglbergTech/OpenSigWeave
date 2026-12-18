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
    SIGNATURE_ADMINISTRATOR = "signature_administrator"
    AUDITOR = "auditor"
    BACKUP_ADMINISTRATOR = "backup_administrator"
    MANAGEMENT = "management_machine"
    ENGINE = "engine_machine"


WEB_ROLES = frozenset({
    Role.SIGNATURE_USER, Role.ADMINISTRATOR, Role.SIGNATURE_ADMINISTRATOR,
    Role.AUDITOR, Role.BACKUP_ADMINISTRATOR,
})


class Capability(str, Enum):
    PERSONAL_READ = "personal.read"
    PERSONAL_WRITE = "personal.write"
    PERSONAL_PREVIEW = "personal.preview"
    SIGNATURE_READ = "signatures.read"
    SIGNATURE_WRITE = "signatures.write"
    GROUP_READ = "signature_groups.read"
    GROUP_WRITE = "signature_groups.write"
    RULE_READ = "signature_rules.read"
    RULE_WRITE = "signature_rules.write"
    ADMIN_READ = "admin.read"
    ADMIN_WRITE = "admin.write"
    IMPORT_EXPORT = "admin.import_export"
    BACKUP = "admin.backup"
    SYSTEM_STATUS = "admin.system_status"
    PROVIDER_CONFIG = "admin.identity_configuration"
    ENGINE_RESOLVE = "engine.resolve"


_SIGNATURES = frozenset({Capability.SIGNATURE_READ, Capability.SIGNATURE_WRITE,
                         Capability.GROUP_READ, Capability.GROUP_WRITE,
                         Capability.RULE_READ, Capability.RULE_WRITE})
_PERSONAL = frozenset({Capability.PERSONAL_READ, Capability.PERSONAL_WRITE,
                       Capability.PERSONAL_PREVIEW})
PERMISSIONS: dict[Role, frozenset[Capability]] = {
    Role.ANONYMOUS: frozenset(),
    Role.SIGNATURE_USER: _PERSONAL,
    Role.ADMINISTRATOR: frozenset(Capability) - _PERSONAL - {Capability.ENGINE_RESOLVE},
    Role.SIGNATURE_ADMINISTRATOR: _SIGNATURES,
    Role.AUDITOR: frozenset({Capability.SYSTEM_STATUS, Capability.SIGNATURE_READ,
                             Capability.GROUP_READ, Capability.RULE_READ}),
    Role.BACKUP_ADMINISTRATOR: frozenset({Capability.SYSTEM_STATUS,
                                          Capability.IMPORT_EXPORT, Capability.BACKUP}),
    Role.MANAGEMENT: (frozenset(Capability) - _PERSONAL -
                      {Capability.ENGINE_RESOLVE}),
    Role.ENGINE: frozenset({Capability.ENGINE_RESOLVE}),
}


def allowed(role: Role, capability: Capability) -> bool:
    return capability in PERMISSIONS.get(role, frozenset())


def has_permission(roles: object, capability: Capability) -> bool:
    """Union of explicit grants. Missing grants never cancel another role."""
    if not isinstance(roles, (list, tuple, set, frozenset)):
        return False
    return any(isinstance(role, Role) and allowed(role, capability) for role in roles)


def effective_permissions(roles: object) -> frozenset[Capability]:
    if not isinstance(roles, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(capability for role in roles
                     if isinstance(role, Role) and role in WEB_ROLES
                     for capability in PERMISSIONS[role])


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
        # Token expiry remains a ceiling for legacy cookies only. New OSW
        # sessions bind to their own absolute server-side expiry and revocation.
        if field == "auth_expires_at" and "session_type" not in user and value <= instant:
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


def roles_from_session(user: Any, *, now: float | None = None) -> frozenset[Role]:
    """Only signed sessions created by a valid login assert roles.

    Managed sessions are revalidated against live local provider mappings by the
    HTTP/WebSocket guards; the stored assertions alone are never enough.
    """
    if not session_is_active(user, now=now):
        return frozenset()
    source = user.get("auth_source")
    if source == "local":
        return frozenset({Role.ADMINISTRATOR}) if "signature-admins" in user.get("groups", []) else frozenset()
    if source not in {"oidc", "ldap"}:
        return frozenset()
    from core.oidc_role_mapping import valid_oidc_groups, browser_role_groups_for_roles
    groups_key = "oidc_groups" if source == "oidc" else "ldap_groups"
    if not valid_oidc_groups(user.get(groups_key)):
        return frozenset()
    raw_roles = user.get("idp_roles")
    if (not isinstance(raw_roles, list) or not raw_roles
            or len(raw_roles) > len(WEB_ROLES)
            or len(raw_roles) != len(set(str(item) for item in raw_roles))
            or any(not isinstance(item, str) or item not in {r.value for r in WEB_ROLES}
                   for item in raw_roles)):
        return frozenset()
    roles = frozenset(Role(role) for role in raw_roles)
    if user.get("groups") != browser_role_groups_for_roles(roles):
        return frozenset()
    return roles


def role_from_session(user: Any, *, now: float | None = None) -> Role:
    """Legacy one-role view only; use roles_from_session for authorization."""
    roles = roles_from_session(user, now=now)
    for role in (Role.ADMINISTRATOR, Role.SIGNATURE_ADMINISTRATOR,
                 Role.AUDITOR, Role.BACKUP_ADMINISTRATOR, Role.SIGNATURE_USER):
        if role in roles:
            return role
    return Role.ANONYMOUS


def managed_login_still_authorized(db, user: dict) -> bool:
    """Revalidate local provider, domain and EXACT effective roles per request.

    Removing IdP memberships remotely cannot be detected until the next trusted
    login/identity refresh; this guard provides immediate *local* mapping
    revocation only. Never authorize from identity-attribute caches.
    """
    if not session_is_active(user) or user.get("auth_source") not in {"ldap", "oidc"}:
        return False
    email = user.get("email", "")
    if not isinstance(email, str) or email.count("@") != 1:
        return False
    from sqlalchemy import func
    from models import DomainDB, IdentityProviderDB
    from core.oidc_role_mapping import resolve_provider_roles
    domain = db.query(DomainDB).filter(
        func.lower(DomainDB.domain_name) == email.rsplit("@", 1)[-1].casefold()
    ).first()
    provider_id = user.get("auth_provider_id")
    if not isinstance(provider_id, str) or not provider_id:
        return False
    if (domain is None or not domain.is_active or
            domain.authentication_provider_id != provider_id):
        return False
    provider = db.get(IdentityProviderDB, provider_id)
    if (provider is None or not provider.is_enabled
            or (user["auth_source"] == "ldap" and provider.provider_type != "ldap")
            or (user["auth_source"] == "oidc" and provider.provider_type not in {"oidc", "authentik"})):
        return False
    asserted = roles_from_session(user)
    if not asserted:
        return False
    group_field = "oidc_groups" if user["auth_source"] == "oidc" else "ldap_groups"
    current = resolve_provider_roles(db, provider_id, user.get(group_field))
    return bool(current and current == asserted)
