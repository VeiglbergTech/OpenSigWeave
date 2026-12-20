"""One-time adapter registration tokens and per-adapter scoped credentials.

Registration tokens are short-lived (default 10 minutes), single-use, bound to
an adapter identity and target configuration, and atomically consumed upon
redemption. Issued adapter credentials are stored only as salted
PBKDF2-HMAC-SHA256 digests and are scoped strictly to adapter operations.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import re
import secrets

from sqlalchemy import update
from sqlalchemy.orm import Session

from models import AdapterCredentialDB, AdapterRegistrationTokenDB

DEFAULT_TOKEN_TTL_SECONDS = 600
MAX_TOKEN_TTL_SECONDS = 3600
PBKDF2_ITERATIONS = 100_000

TOKEN_PREFIX_TAG = "oswreg_"
CREDENTIAL_PREFIX_TAG = "oswadp_"
TOKEN_RE = re.compile(r"^oswreg_([0-9a-f]{16})_([0-9a-f]{48})$")
CREDENTIAL_RE = re.compile(r"^oswadp_([0-9a-f]{16})_([0-9a-f]{64})$")
ADAPTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")

DEFAULT_SCOPES = (
    "adapter:status",
    "adapter:policy",
    "adapter:signatures",
    "adapter:config",
    "adapter:manifest",
    "adapter:compatibility",
    "adapter:self_revoke",
)


class RegistrationError(ValueError):
    """Structured registration or credential lifecycle error."""

    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _derive_digest(secret: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        secret.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    ).hex()


def derive_adapter_id(adapter_type: str, target_root: str) -> str:
    """Derive a stable, non-secret adapter identity for a type + root."""
    tag = re.sub(r"[^a-z0-9]+", "-", (adapter_type or "mailcow").lower()).strip("-")[:20] or "adapter"
    root_hash = hashlib.sha256(f"{adapter_type}:{target_root}".encode("utf-8")).hexdigest()[:16]
    return f"{tag}-{root_hash}"


def issue_registration_token(
    db: Session,
    *,
    adapter_id: str,
    adapter_type: str,
    action: str,
    target_root: str,
    config_revision: str,
    created_by: str | None = None,
    replaces_credential_id: str | None = None,
    ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
) -> tuple[AdapterRegistrationTokenDB, str]:
    """Create a short-lived, single-use registration token."""
    if not ADAPTER_ID_RE.fullmatch(adapter_id or ""):
        raise RegistrationError("OSW-ADP-025", "Invalid adapter identity", 422)
    if action not in ("install", "repair", "replace", "migrate"):
        raise RegistrationError("OSW-ADP-025", "Invalid registration action", 422)
    ttl = max(60, min(int(ttl_seconds), MAX_TOKEN_TTL_SECONDS))
    now = _now()
    prefix = secrets.token_hex(8)
    secret_part = secrets.token_hex(24)
    raw_token = f"{TOKEN_PREFIX_TAG}{prefix}_{secret_part}"
    salt = secrets.token_hex(16)
    row = AdapterRegistrationTokenDB(
        id=secrets.token_hex(16),
        token_prefix=prefix,
        token_salt=salt,
        token_hash=_derive_digest(raw_token, salt),
        adapter_id=adapter_id,
        adapter_type=adapter_type,
        action=action,
        target_root=target_root,
        config_revision=config_revision,
        replaces_credential_id=replaces_credential_id,
        created_by=created_by,
        created_at=now,
        expires_at=now + timedelta(seconds=ttl),
        consumed_at=None,
    )
    db.add(row)
    db.flush()
    return row, raw_token


def redeem_registration_token(
    db: Session,
    raw_token: str,
    *,
    target_root: str | None = None,
    adapter_type: str | None = None,
) -> tuple[AdapterCredentialDB, str]:
    """Atomically consume a single-use registration token and issue adapter credentials."""
    match = TOKEN_RE.fullmatch((raw_token or "").strip())
    if not match:
        raise RegistrationError("OSW-ADP-025", "Invalid or malformed registration token", 401)
    prefix = match.group(1)
    now = _now()

    candidates = (
        db.query(AdapterRegistrationTokenDB)
        .filter(AdapterRegistrationTokenDB.token_prefix == prefix)
        .all()
    )
    matched_row: AdapterRegistrationTokenDB | None = None
    for row in candidates:
        expected = _derive_digest(raw_token.strip(), row.token_salt)
        if hmac.compare_digest(expected, row.token_hash):
            matched_row = row
            break
    if matched_row is None:
        raise RegistrationError("OSW-ADP-025", "Registration token is invalid or unknown", 401)

    if matched_row.consumed_at is not None:
        raise RegistrationError("OSW-ADP-026", "Registration token has already been used; generate a new token", 409)

    expires_at = matched_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        raise RegistrationError("OSW-ADP-026", "Registration token has expired; generate a new token", 410)

    if target_root is not None and matched_row.target_root != target_root:
        raise RegistrationError("OSW-ADP-025", "Registration token does not match the target Mailcow root", 403)
    if adapter_type is not None and matched_row.adapter_type != adapter_type:
        raise RegistrationError("OSW-ADP-025", "Registration token does not match the adapter type", 403)

    # Atomic single-use consumption: prevents concurrent redemption and replay.
    result = db.execute(
        update(AdapterRegistrationTokenDB)
        .where(
            AdapterRegistrationTokenDB.id == matched_row.id,
            AdapterRegistrationTokenDB.consumed_at.is_(None),
            AdapterRegistrationTokenDB.expires_at > now,
        )
        .values(consumed_at=now)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise RegistrationError("OSW-ADP-026", "Registration token was already consumed or expired", 409)

    # Issue dedicated adapter credential bound to this adapter identity.
    cred_prefix = secrets.token_hex(8)
    cred_secret = secrets.token_hex(32)
    raw_credential = f"{CREDENTIAL_PREFIX_TAG}{cred_prefix}_{cred_secret}"
    cred_salt = secrets.token_hex(16)
    credential = AdapterCredentialDB(
        id=secrets.token_hex(16),
        adapter_id=matched_row.adapter_id,
        adapter_type=matched_row.adapter_type,
        target_root=matched_row.target_root,
        secret_prefix=cred_prefix,
        secret_salt=cred_salt,
        secret_hash=_derive_digest(raw_credential, cred_salt),
        status="active",
        scopes=",".join(DEFAULT_SCOPES),
        created_at=now,
    )
    db.add(credential)

    # If this token was issued to replace a previous credential, revoke the old one atomically.
    if matched_row.replaces_credential_id:
        revoked = db.execute(
            update(AdapterCredentialDB)
            .where(
                AdapterCredentialDB.id == matched_row.replaces_credential_id,
                AdapterCredentialDB.adapter_id == matched_row.adapter_id,
                AdapterCredentialDB.adapter_type == matched_row.adapter_type,
                AdapterCredentialDB.target_root == matched_row.target_root,
                AdapterCredentialDB.status == "active",
            )
            .values(status="revoked", revoked_at=now, revoked_reason="replaced")
            .execution_options(synchronize_session=False)
        )
        if revoked.rowcount != 1:
            raise RegistrationError(
                "OSW-ADP-004",
                "The credential selected for replacement is no longer active; generate a new repair command",
                409,
            )

    db.flush()
    return credential, raw_credential


def verify_adapter_credential(
    db: Session,
    raw_secret: str | None,
    *,
    required_scope: str | None = None,
    adapter_id: str | None = None,
) -> AdapterCredentialDB | None:
    """Verify a per-adapter credential and enforce scope and adapter identity binding."""
    match = CREDENTIAL_RE.fullmatch((raw_secret or "").strip())
    if not match:
        return None
    prefix = match.group(1)
    candidates = (
        db.query(AdapterCredentialDB)
        .filter(
            AdapterCredentialDB.secret_prefix == prefix,
            AdapterCredentialDB.status == "active",
        )
        .all()
    )
    for row in candidates:
        expected = _derive_digest(raw_secret.strip(), row.secret_salt)
        if hmac.compare_digest(expected, row.secret_hash):
            if adapter_id is not None and row.adapter_id != adapter_id:
                return None
            if required_scope is not None:
                granted = {s.strip() for s in (row.scopes or "").split(",") if s.strip()}
                if required_scope not in granted:
                    return None
            row.last_used_at = _now()
            db.flush()
            return row
    return None


def self_revoke_adapter_credential(db: Session, raw_secret: str | None) -> AdapterCredentialDB | None:
    """Allow an adapter to revoke only its own active credential (used by uninstall --all)."""
    cred = verify_adapter_credential(db, raw_secret, required_scope="adapter:self_revoke")
    if cred is None:
        return None
    now = _now()
    cred.status = "revoked"
    cred.revoked_at = now
    cred.revoked_reason = "adapter_self_revoked"
    db.flush()
    return cred


def revoke_adapter_credential(
    db: Session,
    *,
    credential_id: str | None = None,
    adapter_id: str | None = None,
    reason: str = "admin_revoked",
) -> int:
    """Administratively revoke one or all active credentials for an adapter."""
    if not credential_id and not adapter_id:
        raise ValueError("credential_id or adapter_id is required")
    now = _now()
    stmt = update(AdapterCredentialDB).where(AdapterCredentialDB.status == "active")
    if credential_id:
        stmt = stmt.where(AdapterCredentialDB.id == credential_id)
    if adapter_id:
        stmt = stmt.where(AdapterCredentialDB.adapter_id == adapter_id)
    result = db.execute(stmt.values(status="revoked", revoked_at=now, revoked_reason=reason[:120]))
    db.flush()
    return int(result.rowcount or 0)


def serialize_credential_status(row: AdapterCredentialDB) -> dict:
    """Return non-secret credential metadata for administrative views."""
    return {
        "credential_id": row.id,
        "adapter_id": row.adapter_id,
        "adapter_type": row.adapter_type,
        "target_root": row.target_root,
        "status": row.status,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        "revoked_reason": row.revoked_reason,
        "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
    }


def list_adapter_credentials(db: Session, *, adapter_id: str | None = None) -> list[dict]:
    """List adapter credential metadata without ever returning secret values."""
    q = db.query(AdapterCredentialDB)
    if adapter_id:
        q = q.filter(AdapterCredentialDB.adapter_id == adapter_id)
    rows = q.order_by(AdapterCredentialDB.created_at.desc()).all()
    return [serialize_credential_status(row) for row in rows]
