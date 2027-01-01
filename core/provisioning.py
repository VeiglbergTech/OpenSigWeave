"""Independent provider-scoped sign-at-send provisioning. No browser-role grants.

Only a fresh, TLS-authenticated directory lookup is sufficient. OIDC-only
providers have no standard mail-only directory API and must fail closed until
a trusted source of current group membership is configured.
"""
from __future__ import annotations

from core.oidc_role_mapping import valid_oidc_groups
from models import IdPProvisioningGroupDB, IdentityProviderDB


async def authorized_for_mail_signature(db, email: str, domain, registry) -> bool:
    """Return True only for exact, enabled allowlist groups from a fresh IdP.

    No identity cache, browser cookie, unverified OIDC claim, fallback domain
    attribute, or role mapping is used. Provisioning never deletes existing
    signatures or overrides.
    """
    provider_id = domain.identity_provider_id or domain.authentication_provider_id
    if not provider_id:
        return False
    enabled_groups = {
        row.group_value for row in db.query(IdPProvisioningGroupDB).filter(
            IdPProvisioningGroupDB.provider_id == provider_id,
            IdPProvisioningGroupDB.is_enabled.is_(True),
        ).all()
    }
    if not enabled_groups:
        return False
    provider_meta = db.get(IdentityProviderDB, provider_id)
    if (provider_meta is None or not provider_meta.is_enabled
            or provider_meta.provider_type not in {"ldap", "authentik"}):
        return False
    provider = registry.get(provider_id)
    if provider is None or not callable(getattr(provider, "get_attributes", None)):
        return False
    # Propagate unavailable-directory errors to the engine: a configured
    # mandatory signature must then trigger the existing failure policy.
    fresh = await provider.get_attributes(email)
    if not getattr(fresh, "principal_id", None):
        return False
    groups = getattr(fresh, "groups", None)
    if not isinstance(groups, (frozenset, set, list, tuple)):
        return False
    values = list(groups)
    return valid_oidc_groups(values) and not enabled_groups.isdisjoint(values)
