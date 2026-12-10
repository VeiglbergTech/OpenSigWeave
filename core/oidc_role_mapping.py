"""Provider-isolated additive RBAC for validated IdP group assertions.

OIDC values must originate from a signature-verified callback/UserInfo flow;
LDAP values must originate from a successful TLS-verified password bind. Profile
caches and arbitrary HTTP headers never grant roles. Exact case-sensitive match.
"""
from __future__ import annotations

from core.access_control import Role, WEB_ROLES
from models import OIDCGroupRoleMappingDB

ROLE_PRECEDENCE = (
    Role.ADMINISTRATOR, Role.SIGNATURE_ADMINISTRATOR, Role.AUDITOR,
    Role.BACKUP_ADMINISTRATOR, Role.SIGNATURE_USER,
)
ASSIGNABLE_ROLES = frozenset(role.value for role in WEB_ROLES)
ROLE_LABELS = {
    Role.ADMINISTRATOR: "Administrator",
    Role.SIGNATURE_ADMINISTRATOR: "Signature administrator",
    Role.AUDITOR: "Auditor",
    Role.SIGNATURE_USER: "User",
    Role.BACKUP_ADMINISTRATOR: "Backup administrator",
}


def valid_oidc_groups(groups: object) -> bool:
    """Bounded flat array of exact, non-control group identifiers."""
    return (
        isinstance(groups, list)
        and 0 < len(groups) <= 128
        and all(isinstance(group, str) and 0 < len(group) <= 255 and
                bool(group.strip()) and
                not any(ord(ch) < 32 or ord(ch) == 127 for ch in group)
                for group in groups)
    )


def resolve_provider_roles(db, provider_id: str, verified_groups: object) -> frozenset[Role]:
    """Union of all ENABLED grants for the provider and verified group set."""
    if (not isinstance(provider_id, str) or not provider_id
            or not valid_oidc_groups(verified_groups)):
        return frozenset()
    groups = set(verified_groups)
    rows = db.query(OIDCGroupRoleMappingDB).filter(
        OIDCGroupRoleMappingDB.provider_id == provider_id,
        OIDCGroupRoleMappingDB.is_enabled.is_(True),
    ).all()
    return frozenset(
        Role(row.role) for row in rows
        if row.group_value in groups and row.role in ASSIGNABLE_ROLES
    )


def resolve_oidc_role(db, provider_id: str, verified_groups: object) -> Role | None:
    """Backward-compatible single-role view; never use for access decisions."""
    active = resolve_provider_roles(db, provider_id, verified_groups)
    return next((role for role in ROLE_PRECEDENCE if role in active), None)


def browser_role_groups_for_roles(roles: object) -> list[str]:
    """Internal markers for browser compatibility; never raw provider group names."""
    if not isinstance(roles, (set, frozenset, list, tuple)):
        raise ValueError("Invalid browser roles")
    values = frozenset(roles)
    if (not values or any(not isinstance(role, Role) for role in values)
            or not values.issubset(WEB_ROLES)):
        raise ValueError("Unsupported browser roles")
    markers = []
    if Role.ADMINISTRATOR in values:
        markers.append("signature-admins")
    if Role.SIGNATURE_USER in values:
        markers.append("signature-users")
    return markers


def browser_role_groups(role: Role) -> list[str]:
    """Legacy one-role adapter."""
    return browser_role_groups_for_roles(frozenset({role}))
