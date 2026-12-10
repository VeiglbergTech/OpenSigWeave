"""Provider-isolated, fail-closed authorization for validated OIDC group claims.

Provider tokens are verified by the OIDC callback before any group reaches this
module. These helpers never authorize profile/directory/cache group data.
"""
from __future__ import annotations

from core.access_control import Role
from models import OIDCGroupRoleMappingDB


ROLE_PRECEDENCE = (Role.ADMINISTRATOR, Role.SIGNATURE_USER)
ASSIGNABLE_ROLES = frozenset(role.value for role in ROLE_PRECEDENCE)


def valid_oidc_groups(groups: object) -> bool:
    """OIDC contract: a nonempty bounded array of exact, non-control strings."""
    return (
        isinstance(groups, list)
        and 0 < len(groups) <= 128
        and all(
            isinstance(group, str)
            and 0 < len(group) <= 255
            and group.strip()
            and not any(ord(ch) < 32 or ord(ch) == 127 for ch in group)
            for group in groups
        )
    )


def resolve_oidc_role(db, provider_id: str, verified_groups: object) -> Role | None:
    """Read enabled mappings from the current database, never from a session role.

    A group's raw string is matched with Python's exact, case-sensitive equality.
    Privilege precedence is fixed; a group cannot imply administrator access.
    """
    if not isinstance(provider_id, str) or not provider_id or not valid_oidc_groups(verified_groups):
        return None
    permitted = set(verified_groups)
    rows = db.query(OIDCGroupRoleMappingDB).filter(
        OIDCGroupRoleMappingDB.provider_id == provider_id,
        OIDCGroupRoleMappingDB.is_enabled.is_(True),
    ).all()
    active_roles = {
        row.role for row in rows
        if row.group_value in permitted and row.role in ASSIGNABLE_ROLES
    }
    for role in ROLE_PRECEDENCE:
        if role.value in active_roles:
            return role
    return None


def browser_role_groups(role: Role) -> list[str]:
    """Internal, legacy-compatible role labels; never raw provider group names."""
    if role == Role.ADMINISTRATOR:
        return ["signature-admins", "signature-users"]
    if role == Role.SIGNATURE_USER:
        return ["signature-users"]
    raise ValueError("An unsupported browser role cannot be serialized")
