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
from models import BrowserSessionSettingsDB, BrowserSessionDB

SESSION_DURATIONS = (900, 1800, 3600, 28800, 86400, 604800, 2592000)
MAX_SESSION_SECONDS = max(SESSION_DURATIONS)


def read_browser_settings(db) -> dict:
    """A missing row (including upgrade from older installations) is one hour."""
    row = db.get(BrowserSessionSettingsDB, 1) if hasattr(db, "get") else None
    if not isinstance(row, BrowserSessionSettingsDB):
        return {"duration_seconds": SESSION_TTL_SECONDS, "offer_remember_me": False}
    duration = row.duration_seconds
    return {
        "duration_seconds": duration if duration in SESSION_DURATIONS else SESSION_TTL_SECONDS,
        "offer_remember_me": row.offer_remember_me is True,
    }


def finish_browser_login(session: dict, settings: dict, *, db=None, remember: bool = False,
                         now: int | None = None) -> None:
    """Stamp the absolute ceiling once; never refresh it on subsequent requests."""
    user = session["user"]
    issued = int(time.time()) if now is None else now
    duration = settings["duration_seconds"]
    user["issued_at"] = issued
    expires = issued + duration
    token_expiry = user.get("auth_expires_at")
    if token_expiry is not None:
        if isinstance(token_expiry, bool) or not isinstance(token_expiry, (int, float)) or not math.isfinite(token_expiry):
            raise ValueError("Invalid identity token expiration")
        expires = min(expires, int(token_expiry))
    if expires <= issued:
        raise ValueError("Identity token already expired")
    user["session_expires_at"] = expires
    if isinstance(db, SQLAlchemySession):
        # Prune expired records when new logins occur; this does not change
        # active sessions and avoids unbounded session-table accumulation.
        db.query(BrowserSessionDB).filter(
            BrowserSessionDB.expires_at <= issued,
        ).delete(synchronize_session=False)
        # Only the SHA-256 digest is stored; the unpredictable identifier never
        # appears in database dumps. A deleted record revokes even copied cookies.
        session_id = secrets.token_urlsafe(32)
        user["session_id"] = session_id
        db.add(BrowserSessionDB(
            session_hash=hashlib.sha256(session_id.encode("ascii")).hexdigest(),
            expires_at=expires,
        ))
        db.commit()
    session["remember_me"] = bool(remember and settings["offer_remember_me"])


def browser_session_allowed(user: object, settings: dict, *, now: float | None = None) -> bool:
    """Enforce both issuance-time expiry and the CURRENT shorter administrator limit."""
    instant = time.time() if now is None else now
    if not session_identity_is_active(user, now=instant):
        return False
    issued = user.get("issued_at")
    if not isinstance(issued, (int, float)) or isinstance(issued, bool) or not math.isfinite(issued):
        # Historic cookies have a one-hour cryptographic signature validity.
        return True
    ttl = settings["duration_seconds"]
    return issued + ttl > instant


def browser_session_record_valid(db, user: object, *, now: float | None = None) -> bool:
    """New-style cookie sessions are valid only while registered server-side."""
    if not isinstance(user, dict):
        return False
    if "session_expires_at" not in user:
        return True  # Legacy (at most one-hour) signatures during migration.
    session_id = user.get("session_id")
    if (not isinstance(session_id, str)
            or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", session_id)):
        return False
    digest = hashlib.sha256(session_id.encode("ascii")).hexdigest()
    row = db.get(BrowserSessionDB, digest)
    instant = time.time() if now is None else now
    return (row is not None and row.expires_at > instant
            and row.expires_at == user.get("session_expires_at"))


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
                remember = bool(session.get("remember_me")) if isinstance(session, dict) else False
                expires = user.get("session_expires_at") if isinstance(user, dict) else None
                remaining = max(0, min(MAX_SESSION_SECONDS, int(expires - time.time()))) if (
                    remember and isinstance(expires, (int, float))
                    and not isinstance(expires, bool) and math.isfinite(expires)
                ) else 0
                output = []
                prefix = (self.session_cookie + "=").encode()
                for key, value in message.get("headers", []):
                    if key.lower() == b"set-cookie" and value.startswith(prefix) and session:
                        value = re.sub(rb";\s*Max-Age=\d+", b"", value, flags=re.IGNORECASE)
                        if remember and remaining:
                            value += ("; Max-Age=" + str(remaining)).encode()
                    output.append((key, value))
                message["headers"] = output
            await send(message)

        return await super().__call__(scope, receive, send_with_cookie_policy)
