"""Host-local pinned publisher trust and authenticated key rotation.

Only an operator can initialize trust with an independently obtained key
fingerprint. An existing trust root can only be replaced by a rotation
statement signed by that root. Release high-water marks are separate.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import tempfile
import time

if __package__:
    from . import adapter_package as pkg
    from . import osw_adapter as manager
else:
    import adapter_package as pkg
    import osw_adapter as manager

TRUST_FILE = Path("/etc/opensigweave-adapter/trust/publisher.json")
MAX_KEY = 8192
MAX_ROTATION_LIFETIME = 30 * 86400


@dataclass(frozen=True)
class Publisher:
    key_id: str
    public_key: bytes
    generation: int


def fingerprint(public_key: bytes) -> str:
    if not isinstance(public_key, bytes) or not 1 <= len(public_key) <= MAX_KEY:
        raise pkg.PackageError("INVALID_PUBLISHER_KEY")
    with tempfile.TemporaryDirectory(prefix="osw-publisher-") as name:
        return pkg._key_id(public_key, Path(name))


def _encode(publisher: Publisher) -> bytes:
    return pkg.canonical({"schema_version": 1, "repository": pkg.REPOSITORY,
                          "key_id": publisher.key_id, "generation": publisher.generation,
                          "public_key_pem_b64": base64.b64encode(publisher.public_key).decode("ascii")})


def read() -> Publisher | None:
    raw = manager._read_private(TRUST_FILE, limit=pkg.MAX_MANIFEST)
    if raw is None:
        return None
    try:
        row = pkg.decode(raw)
        if (set(row) != {"schema_version", "repository", "key_id", "generation", "public_key_pem_b64"}
                or type(row["schema_version"]) is not int or row["schema_version"] != 1
                or row["repository"] != pkg.REPOSITORY or not pkg._match(pkg.SHA256, row["key_id"])
                or not pkg._integer(row["generation"], 1)
                or not isinstance(row["public_key_pem_b64"], str)):
            raise ValueError
        public_key = base64.b64decode(row["public_key_pem_b64"], validate=True)
        if fingerprint(public_key) != row["key_id"]:
            raise ValueError
        return Publisher(row["key_id"], public_key, row["generation"])
    except (ValueError, TypeError, UnicodeError):
        raise pkg.PackageError("INVALID_LOCAL_PUBLISHER_TRUST") from None


def require() -> Publisher:
    result = read()
    if result is None:
        raise pkg.PackageError("PUBLISHER_TRUST_NOT_INITIALIZED")
    return result


def initialize(public_key: bytes, expected_id: str) -> Publisher:
    """One-time trust provisioning with an independently supplied pin."""
    if not pkg._match(pkg.SHA256, expected_id) or fingerprint(public_key) != expected_id:
        raise pkg.PackageError("PUBLISHER_FINGERPRINT_MISMATCH")
    with manager.lifecycle_lock():
        previous = read()
        if previous is not None:
            if previous.key_id == expected_id:
                return previous
            raise pkg.PackageError("EXISTING_ROOT_REQUIRES_SIGNED_ROTATION")
        if os.path.lexists(manager.RELEASE_HISTORY):
            raise pkg.PackageError("MISSING_ROOT_WITH_EXISTING_RELEASE_HISTORY")
        result = Publisher(expected_id, public_key, 1)
        manager._write_private(TRUST_FILE, _encode(result), exclusive=True)
        return result


def rotate(statement: bytes, signature: bytes, new_public_key: bytes,
           *, now: int | None = None) -> Publisher:
    """Verify an exact old-key authorization; persist one atomic trust record."""
    with manager.lifecycle_lock():
        old = require()
        pkg.verify_signature(statement, signature, old.public_key, old.key_id)
        row = pkg.decode(statement)
        expected = {"schema_version", "repository", "purpose", "old_key_id",
                    "new_key_id", "generation", "issued_at", "expires_at"}
        if (set(row) != expected or type(row["schema_version"]) is not int or row["schema_version"] != 1
                or row["repository"] != pkg.REPOSITORY or row["purpose"] != "adapter-publisher-rotation"
                or row["old_key_id"] != old.key_id or not pkg._match(pkg.SHA256, row["new_key_id"])
                or row["new_key_id"] == old.key_id
                or not pkg._integer(row["generation"], 2) or row["generation"] != old.generation + 1):
            raise pkg.PackageError("INVALID_KEY_ROTATION_IDENTITY")
        issued, expires = row["issued_at"], row["expires_at"]
        current = int(time.time()) if now is None else now
        if (not pkg._integer(issued, 1) or not pkg._integer(expires, 1)
                or not 0 < expires - issued <= MAX_ROTATION_LIFETIME
                or issued > current + 300 or current >= expires):
            raise pkg.PackageError("KEY_ROTATION_EXPIRED_OR_INVALID")
        if fingerprint(new_public_key) != row["new_key_id"]:
            raise pkg.PackageError("NEW_PUBLISHER_FINGERPRINT_MISMATCH")
        result = Publisher(row["new_key_id"], new_public_key, row["generation"])
        manager._write_private(TRUST_FILE, _encode(result))
        return result


def read_input(path: Path, limit: int) -> bytes:
    """Explicit local inputs, never a network-supplied key or arbitrary URL."""
    if path.is_symlink() or not path.is_file():
        raise pkg.PackageError("INVALID_TRUST_INPUT")
    return pkg._read_regular(path, limit)
