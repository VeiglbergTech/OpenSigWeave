"""Encrypted, single-use verified login awaiting OSW session-duration selection.

A browser receives only random signed pending handle + CSRF; no identity
assertions, credentials or OIDC token are retained in the browser or plaintext
pending-state database record.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import re
import time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from models import PendingBrowserAuthenticationDB

PENDING_AUTH_SECONDS = 300
AAD = b"opensigweave:pending-browser-auth:v1"


def safe_return_path(path: str | None) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return "/"
    if any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in path) or len(path) > 1024:
        return "/"
    parts = urlsplit(path)
    if parts.scheme or parts.netloc or parts.fragment or parts.username or parts.password:
        return "/"
    if parts.path not in {"/", "/user", "/admin"} and not parts.path.startswith("/admin/"):
        return "/"
    return path


def _key(secret: str) -> bytes:
    if not isinstance(secret, str) or len(secret) < 32:
        raise ValueError("Invalid pending authentication encryption key")
    return hashlib.sha256(b"osw-pending-auth-v1:" + secret.encode("utf-8")).digest()


def start_pending_authentication(session: dict, db, identity: dict, secret: str,
                                 *, redirect_path: str = "/") -> None:
    source = identity.get("auth_source")
    provider_id = identity.get("auth_provider_id")
    if (source not in {"local", "ldap", "oidc"}
            or (source == "local" and provider_id is not None)
            or (source != "local" and (not isinstance(provider_id, str) or not provider_id))):
        raise ValueError("Missing verified login source")
    ticket = secrets.token_urlsafe(32)
    nonce = secrets.token_bytes(12)
    # Ensure no external token or raw secret is persisted accidentally.
    protected = {k: v for k, v in identity.items()
                 if k not in {"auth_expires_at", "access_token", "id_token",
                              "refresh_token", "password", "credentials", "session_id"}}
    payload = json.dumps({
        "identity": protected, "redirect_path": safe_return_path(redirect_path),
    }, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    token_hash = hashlib.sha256(ticket.encode("ascii")).hexdigest()
    sealed = nonce + AESGCM(_key(secret)).encrypt(nonce, payload, AAD + token_hash.encode("ascii"))
    now = int(time.time())
    db.query(PendingBrowserAuthenticationDB).filter(
        PendingBrowserAuthenticationDB.expires_at <= now).delete(synchronize_session=False)
    previous = session.get("pending_browser_auth")
    if isinstance(previous, str) and len(previous) == 43:
        db.query(PendingBrowserAuthenticationDB).filter(
            PendingBrowserAuthenticationDB.token_hash == hashlib.sha256(previous.encode("utf-8")).hexdigest()
        ).delete(synchronize_session=False)
    db.add(PendingBrowserAuthenticationDB(
        token_hash=token_hash,
        sealed_identity=base64.urlsafe_b64encode(sealed).decode("ascii"),
        expires_at=now + PENDING_AUTH_SECONDS, auth_source=source,
        auth_provider_id=provider_id, oidc_subject_hash=identity.get("oidc_subject_hash"),
        oidc_sid_hash=identity.get("oidc_sid_hash")))
    db.commit()
    # Discard OIDC state, login CSRF and all prior session credentials.
    session.clear()
    session["pending_browser_auth"] = ticket
    session["pending_browser_csrf"] = secrets.token_urlsafe(32)


def consume_pending_authentication(session: dict, db, secret: str, csrf_token: str,
                                   selection: str, *, commit: bool = True) -> tuple[dict, str, bool]:
    """Atomically consume exactly once; caller validates current provider policy.

    The HTTP caller uses commit=False and commits consumption together with
    final session issuance, so logout cannot miss the transition.
    """
    ticket = session.get("pending_browser_auth")
    csrf = session.get("pending_browser_csrf")
    if (not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", ticket)
            or not isinstance(csrf, str) or len(csrf) != 43
            or not isinstance(csrf_token, str) or not hmac.compare_digest(csrf, csrf_token)
            or selection not in {"standard", "remember"}):
        raise ValueError("Invalid pending authentication selection")
    now = int(time.time())
    token_hash = hashlib.sha256(ticket.encode("ascii")).hexdigest()
    row = db.get(PendingBrowserAuthenticationDB, token_hash)
    if row is None or row.expires_at <= now:
        raise ValueError("Pending authentication expired or already used")
    try:
        sealed = base64.urlsafe_b64decode(row.sealed_identity.encode("ascii"))
        payload = json.loads(AESGCM(_key(secret)).decrypt(sealed[:12], sealed[12:], AAD + token_hash.encode("ascii")))
        identity = payload["identity"]
        if (not isinstance(identity, dict) or identity.get("auth_source") != row.auth_source
                or identity.get("auth_provider_id") != row.auth_provider_id
                or identity.get("oidc_subject_hash") != row.oidc_subject_hash
                or identity.get("oidc_sid_hash") != row.oidc_sid_hash):
            raise ValueError("Pending authentication source mismatch")
        redirect_path = safe_return_path(payload.get("redirect_path", "/"))
    except (ValueError, KeyError, TypeError, UnicodeError, InvalidTag) as exc:
        raise ValueError("Invalid pending authentication") from exc
    # Conditional DELETE is portable to SQLite and PostgreSQL and enforces a
    # single winner even when concurrent requests both read the same row.
    changed = db.query(PendingBrowserAuthenticationDB).filter(
        PendingBrowserAuthenticationDB.token_hash == token_hash,
        PendingBrowserAuthenticationDB.expires_at > now).delete(synchronize_session=False)
    if changed != 1:
        raise ValueError("Pending authentication already used")
    if commit:
        db.commit()
    session.clear()
    return identity, redirect_path, selection == "remember"
