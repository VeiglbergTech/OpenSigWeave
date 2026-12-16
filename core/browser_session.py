"""Bounded browser-session policy shared by local, LDAP and OIDC logins.

The cookie is signed by Starlette, not encrypted. Never add credentials or OIDC
tokens to it. Policy changes can shorten sessions but can never prolong them.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import re
import time
from http.cookies import CookieError, SimpleCookie

from sqlalchemy.orm import Session as SQLAlchemySession
from itsdangerous import BadSignature
from starlette.middleware.sessions import SessionMiddleware

from core.access_control import SESSION_TTL_SECONDS, session_identity_is_active
from models import BrowserSessionSettingsDB, BrowserSessionDB, IdPBrowserSessionPolicyDB, IdentityProviderDB

SESSION_DURATIONS = (900, 1800, 3600, 28800, 86400, 604800, 2592000)
MAX_SESSION_SECONDS = max(SESSION_DURATIONS)


def _valid_settings(duration, offered, remembered):
    if (type(duration) is not int or duration not in SESSION_DURATIONS
            or type(remembered) is not int or remembered not in SESSION_DURATIONS
            or type(offered) is not bool or (offered and remembered <= duration)):
        raise ValueError("Invalid browser session policy")
    return {"duration_seconds": duration, "offer_remember_me": offered,
            "remember_duration_seconds": remembered}


def read_browser_settings(db) -> dict:
    """Local administrator policy; legacy global settings remain upgrade-compatible."""
    row = db.get(BrowserSessionSettingsDB, 1) if hasattr(db, "get") else None
    if row is None:
        return _valid_settings(SESSION_TTL_SECONDS, False, 28800)
    duration = row.duration_seconds if row.duration_seconds in SESSION_DURATIONS else SESSION_TTL_SECONDS
    remembered = getattr(row, "remember_duration_seconds", None)
    if remembered not in SESSION_DURATIONS:
        remembered = next((v for v in SESSION_DURATIONS if v > duration), duration)
    offered = row.offer_remember_me is True and remembered > duration
    return _valid_settings(duration, offered, remembered)


def read_provider_session_policy(db, source: str, provider_id: str | None = None) -> dict:
    """Resolve solely from verified login source and immutable Web Interface provider ID."""
    if source == "local" and provider_id is None:
        return read_browser_settings(db)
    if source not in {"ldap", "oidc"} or not isinstance(provider_id, str) or not provider_id:
        raise ValueError("Unknown authentication source")
    meta = db.get(IdentityProviderDB, provider_id)
    if (meta is None or not meta.is_enabled or
            (source == "ldap" and meta.provider_type != "ldap") or
            (source == "oidc" and meta.provider_type not in {"oidc", "authentik"})):
        raise ValueError("Identity provider is not available for browser authentication")
    row = db.get(IdPBrowserSessionPolicyDB, provider_id)
    if row is None:
        raise ValueError("Identity provider has no browser session policy")
    return _valid_settings(row.duration_seconds, row.offer_remember_me,
                           row.remember_duration_seconds)


def session_policy_for_user(db, user: object) -> dict:
    if not isinstance(user, dict):
        raise ValueError("Invalid browser session identity")
    return read_provider_session_policy(db, user.get("auth_source"),
                                        user.get("auth_provider_id"))


def finish_browser_login(session: dict, settings: dict, *, db=None, remember: bool = False,
                         now: int | None = None) -> None:
    """Establish one fixed, revocable OSW lifetime without extending it on requests."""
    user = session["user"]
    issued = int(time.time()) if now is None else int(now)
    policy = _valid_settings(settings["duration_seconds"], settings["offer_remember_me"],
                             settings.get("remember_duration_seconds",
                                          next((v for v in SESSION_DURATIONS
                                                if v > settings["duration_seconds"]),
                                               settings["duration_seconds"])))
    remembered = bool(remember and policy["offer_remember_me"])
    duration = policy["remember_duration_seconds"] if remembered else policy["duration_seconds"]
    expires = issued + duration
    user.pop("auth_expires_at", None)  # Token proof was checked at sign-in, not at each OSW request.
    user["issued_at"] = issued
    user["session_expires_at"] = expires
    user["session_type"] = "remember" if remembered else "standard"
    session["remember_me"] = remembered
    if isinstance(db, SQLAlchemySession):
        db.query(BrowserSessionDB).filter(BrowserSessionDB.expires_at <= issued).delete(
            synchronize_session=False)
        session_id = secrets.token_urlsafe(32)
        user["session_id"] = session_id
        db.add(BrowserSessionDB(
            session_hash=hashlib.sha256(session_id.encode("ascii")).hexdigest(),
            issued_at=issued, expires_at=expires,
            auth_source=user.get("auth_source"), auth_provider_id=user.get("auth_provider_id"),
            session_type=user["session_type"], effective_expires_at=expires,
            oidc_subject_hash=user.get("oidc_subject_hash"),
            oidc_sid_hash=user.get("oidc_sid_hash"),
        ))
        db.commit()


def browser_session_allowed(user: object, settings: dict, *, now: float | None = None) -> bool:
    """Current policy may shorten, but never lengthen, an issued absolute ceiling."""
    instant = time.time() if now is None else now
    if not session_identity_is_active(user, now=instant):
        return False
    issued = user.get("issued_at")
    if not isinstance(issued, (int, float)) or isinstance(issued, bool) or not math.isfinite(issued):
        return True  # Historic cookies are still limited to one hour by signature age.
    session_type = user.get("session_type", "standard")
    if session_type not in {"standard", "remember"}:
        return False
    ttl = (settings["remember_duration_seconds"] if session_type == "remember"
           and settings["offer_remember_me"] else settings["duration_seconds"])
    return issued + ttl > instant


def browser_session_record_valid(db, user: object, *, now: float | None = None) -> bool:
    if not isinstance(user, dict):
        return False
    if "session_expires_at" not in user:
        return True  # Legacy cookie has a fixed one-hour ceiling.
    session_id = user.get("session_id")
    if (not isinstance(session_id, str)
            or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", session_id)):
        return False
    digest = hashlib.sha256(session_id.encode("ascii")).hexdigest()
    row = db.get(BrowserSessionDB, digest)
    instant = time.time() if now is None else now
    if not (row is not None and row.expires_at > instant
            and row.expires_at == user.get("session_expires_at")
            and (row.effective_expires_at is None or row.effective_expires_at > instant)):
        return False
    # Pre-migration issued sessions have no source/type stored. Keep their
    # old absolute ceiling and their standard-policy limit; do not extend.
    if row.session_type is None:
        return user.get("session_type") is None
    return (row.session_type == user.get("session_type")
            and row.auth_source == user.get("auth_source")
            and row.auth_provider_id == user.get("auth_provider_id")
            and row.issued_at == user.get("issued_at"))


def revoke_browser_session(db, user: object) -> None:
    """Revoke one browser login without affecting other devices or SSO."""
    if not isinstance(user, dict):
        return
    session_id = user.get("session_id")
    if not isinstance(session_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", session_id):
        return
    digest = hashlib.sha256(session_id.encode("ascii")).hexdigest()
    row = db.get(BrowserSessionDB, digest)
    if row is not None:
        db.delete(row)
        db.commit()


class BrowserSessionMiddleware(SessionMiddleware):
    """Starlette-compatible signed cookies with session-only/persistent attributes.

    Starlette always adds Max-Age when max_age is given. Remove it for ordinary
    browser-session cookies. The cryptographic upper bound stays 30 days, while
    explicit user expiry and live server-side policy enforce the actual duration.
    """

    async def __call__(self, scope, receive, send):
        if scope["type"] not in {"http", "websocket"}:
            return await super().__call__(scope, receive, send)
        # Legacy cookies that did not contain issuance metadata must not gain
        # 30-day validity merely because the middleware maximum increased.
        headers = dict(scope.get("headers", []))
        raw_cookie = headers.get(b"cookie", b"").decode("latin-1", "replace")
        parsed = SimpleCookie()
        try:
            parsed.load(raw_cookie)
            cookie = parsed.get(self.session_cookie)
            if cookie:
                signed = cookie.value.encode("utf-8")
                unsigned, signed_at = self.signer.unsign(signed, return_timestamp=True)
                data = json.loads(base64.b64decode(unsigned))
                user = data.get("user") if isinstance(data, dict) else None
                if isinstance(user, dict) and "issued_at" not in user:
                    # Preserve the ORIGINAL signed-cookie timestamp as an
                    # absolute ceiling. Without stamping issuance, Starlette's
                    # normal per-response re-signing would extend legacy users.
                    self.signer.unsign(signed, max_age=SESSION_TTL_SECONDS)
                    user["issued_at"] = int(signed_at.timestamp())
                    upgraded = self.signer.sign(base64.b64encode(
                        json.dumps(data, separators=(",", ":")).encode("utf-8"),
                    )).decode("ascii")
                    previous = (self.session_cookie + "=" + cookie.value).encode("latin-1")
                    replacement = (self.session_cookie + "=" + upgraded).encode("latin-1")
                    scope = dict(scope)
                    scope["headers"] = [
                        (k, v.replace(previous, replacement, 1) if k.lower() == b"cookie" else v)
                        for k, v in scope["headers"]
                    ]
        except (BadSignature, CookieError, ValueError, TypeError, UnicodeError):
            # Invalid signatures are also rejected by Starlette. For legacy
            # over-age signatures, hide the cookie before Starlette can load it.
            scope = dict(scope)
            scope["headers"] = [(k, v) for k, v in scope["headers"] if k.lower() != b"cookie"]

        async def send_with_cookie_policy(message):
            if message["type"] == "http.response.start":
                session = scope.get("session") or {}
                user = session.get("user") if isinstance(session, dict) else None
                expires = user.get("session_expires_at") if isinstance(user, dict) else None
                remaining = max(0, min(MAX_SESSION_SECONDS, int(expires - time.time()))) if (
                    isinstance(expires, (int, float))
                    and not isinstance(expires, bool) and math.isfinite(expires)
                ) else 0
                output = []
                prefix = (self.session_cookie + "=").encode()
                for key, value in message.get("headers", []):
                    if key.lower() == b"set-cookie" and value.startswith(prefix) and session:
                        value = re.sub(rb";\s*Max-Age=\d+", b"", value, flags=re.IGNORECASE)
                        if remaining:
                            value += ("; Max-Age=" + str(remaining)).encode()
                    output.append((key, value))
                message["headers"] = output
            await send(message)

        return await super().__call__(scope, receive, send_with_cookie_policy)


def constrain_issued_sessions(db, source, provider_id, standard, offered, remembered):
    """Persist a monotonically nonincreasing bound in the policy transaction."""
    from sqlalchemy import case, func
    query = db.query(BrowserSessionDB).filter(
        BrowserSessionDB.auth_source == source,
        BrowserSessionDB.auth_provider_id == provider_id,
        BrowserSessionDB.issued_at.is_not(None))
    ttl = case((BrowserSessionDB.session_type == "remember",
                remembered if offered else standard), else_=standard)
    candidate = BrowserSessionDB.issued_at + ttl
    previous = func.coalesce(BrowserSessionDB.effective_expires_at,
                             BrowserSessionDB.expires_at)
    query.filter(candidate < previous).update(
        {BrowserSessionDB.effective_expires_at: candidate},
        synchronize_session=False)
