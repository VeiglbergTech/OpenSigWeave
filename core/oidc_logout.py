"""OIDC back-channel logout: validate signed events before revoking OSW state."""
import hashlib
import time

from authlib.jose import JsonWebToken
from sqlalchemy.exc import IntegrityError
from models import BrowserSessionDB, PendingBrowserAuthenticationDB, OIDCLogoutReplayDB

EVENT = "http://schemas.openid.net/event/backchannel-logout"
MAX_AGE = 300
# Never accept symmetric keys from discovery or attacker-selected algorithms.
ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
              "ES256", "ES384", "ES512", "EdDSA")

def correlation_hash(value):
    if not isinstance(value, str) or not 0 < len(value) <= 1024:
        raise ValueError("Invalid logout correlation")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def validate_logout_token(token, metadata, jwks, audience, *, now=None):
    instant = int(time.time()) if now is None else now
    issuer = metadata.get("issuer")
    if not isinstance(issuer, str) or not issuer or not audience:
        raise ValueError("Missing issuer or audience")
    if not isinstance(token, str) or len(token) > 16384:
        raise ValueError("Invalid logout token")
    claims = JsonWebToken(list(ALGORITHMS)).decode(token, jwks)
    claims.validate(now=instant, leeway=30)
    aud = claims.get("aud")
    iat = claims.get("iat")
    if (claims.get("iss") != issuer or
            not (aud == audience or isinstance(aud, list) and audience in aud)
            or type(iat) is not int or not instant - MAX_AGE <= iat <= instant + 30
            or "nonce" in claims or claims.get("events") != {EVENT: {}}
            or not ("sub" in claims or "sid" in claims)):
        raise ValueError("Invalid logout claims")
    return {"jti": correlation_hash(claims.get("jti")),
            "sub": correlation_hash(claims["sub"]) if "sub" in claims else None,
            "sid": correlation_hash(claims["sid"]) if "sid" in claims else None}

def revoke_logout_event(db, provider_id, event, *, now=None):
    instant = int(time.time()) if now is None else now
    replay_key = correlation_hash(provider_id + ":" + event["jti"])
    db.query(OIDCLogoutReplayDB).filter(OIDCLogoutReplayDB.expires_at <= instant).delete(
        synchronize_session=False)
    db.add(OIDCLogoutReplayDB(token_hash=replay_key, expires_at=instant + MAX_AGE + 60))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return False
    # Delete pending rows FIRST. A concurrent confirmation holds the pending
    # row lock until its browser-session INSERT commits. PostgreSQL READ
    # COMMITTED then sees that issued session in the following DELETE.
    # SQLite serializes the write transactions.
    for model in (PendingBrowserAuthenticationDB, BrowserSessionDB):
        query = db.query(model).filter(model.auth_source == "oidc",
                                       model.auth_provider_id == provider_id)
        if event["sub"] is not None:
            query = query.filter(model.oidc_subject_hash == event["sub"])
        if event["sid"] is not None:
            query = query.filter(model.oidc_sid_hash == event["sid"])
        query.delete(synchronize_session=False)
    db.commit()
    return True
