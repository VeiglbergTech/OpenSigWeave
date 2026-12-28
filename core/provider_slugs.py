"""Purpose-scoped identity-provider slugs.

``IdentityProviderDB.id`` is the immutable internal key: it names the private
``.idp/<id>/`` directory and is referenced by domains, role mappings, sessions
and caches. The administrator-facing slug is claimed separately for each
purpose, so a web login and a provisioning provider may use the same slug. A
provider that serves both purposes (every pre-existing LDAP or Authentik
record) claims it twice. Unique indexes on both columns are authoritative.
"""
from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from models import (
    DomainDB, IdentityProviderDB, IdPProvisioningGroupDB, OIDCGroupRoleMappingDB,
)

WEB = "web"
PROVISIONING = "provisioning"
_COLUMN = {WEB: "web_slug", PROVISIONING: "provisioning_slug"}
_OIDC_FIELDS = ("OIDC_DISCOVERY_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URI")


class SlugConflict(ValueError):
    """The slug is already claimed by another provider for the same purpose."""


def has_oidc_login(provider_type: str, settings: dict) -> bool:
    """Whether these settings need the public ``/auth/<slug>`` callback route."""
    return provider_type == "oidc" or (
        provider_type == "authentik" and any(settings.get(key) for key in _OIDC_FIELDS))


def purposes_for(provider_type: str, section: str | None, settings: dict) -> tuple[str, ...]:
    """Purposes claimed by a new provider; no section means an older API client."""
    if provider_type == "oidc":
        return (WEB,)
    if section == WEB:
        return (WEB,)
    if has_oidc_login(provider_type, settings) or (section is None and provider_type == "ldap"):
        return (WEB, PROVISIONING)
    return (PROVISIONING,)


def web_provider(db, slug: str) -> IdentityProviderDB | None:
    """Resolve a public login/callback slug; never matches provisioning slugs."""
    return db.query(IdentityProviderDB).filter(IdentityProviderDB.web_slug == slug).one_or_none()


def _in_use(db, registry, provider: IdentityProviderDB, purpose: str) -> bool:
    if purpose == WEB:
        if (provider.provider_type == "oidc"
                or db.query(DomainDB.id).filter(
                    DomainDB.authentication_provider_id == provider.id).first()
                or db.query(OIDCGroupRoleMappingDB.id).filter(
                    OIDCGroupRoleMappingDB.provider_id == provider.id).first()):
            return True
    elif (db.query(DomainDB.id).filter(DomainDB.identity_provider_id == provider.id).first()
            or db.query(IdPProvisioningGroupDB.id).filter(
                IdPProvisioningGroupDB.provider_id == provider.id).first()):
        return True
    if provider.provider_type != "authentik":
        return False
    try:
        config = registry.get_config(provider.id)
    except (ValueError, OSError):
        return True  # Unreadable configuration is never proof of an unused purpose.
    return (has_oidc_login("authentik", config) if purpose == WEB
            else bool(config.get("AUTHENTIK_API_TOKEN")))


def claim(db, registry, slug: str, purpose: str) -> None:
    """Make ``slug`` available for one purpose or raise SlugConflict.

    Migrated LDAP/Authentik records claim both purposes because their actual use
    is not recorded in SQL. Release such a claim only when that purpose is
    demonstrably unused and the provider keeps its other claim.
    """
    column = _COLUMN[purpose]
    owner = db.query(IdentityProviderDB).filter(
        getattr(IdentityProviderDB, column) == slug).one_or_none()
    if owner is None:
        return
    if (owner.web_slug is None or owner.provisioning_slug is None
            or _in_use(db, registry, owner, purpose)):
        raise SlugConflict(slug)
    setattr(owner, column, None)
    db.flush()


def allocate_id(db, slug: str) -> str:
    """Keep ``id == slug`` where possible; otherwise derive a free internal key."""
    candidate = slug
    while db.get(IdentityProviderDB, candidate) is not None:
        candidate = f"{slug[:50].rstrip('-')}-{secrets.token_hex(6)}"
    return candidate


def public_origin(engine_url: str) -> str:
    """HTTPS origin of an already validated Engine URL, or an empty string."""
    parts = urlsplit(engine_url)
    return f"https://{parts.netloc}" if parts.scheme == "https" and parts.hostname else ""
