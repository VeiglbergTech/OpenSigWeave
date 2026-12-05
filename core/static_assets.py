"""Content-based revision for the immutable frontend files in a deployment."""
from functools import lru_cache
import hashlib
from pathlib import Path

STATIC_ROOT = Path(__file__).resolve().parents[1] / "static"


@lru_cache(maxsize=1)
def static_asset_revision() -> str:
    """Hash the deployed JS/CSS once per process, not on every request."""
    digest = hashlib.sha256()
    for path in sorted(STATIC_ROOT.rglob("*")):
        if path.is_file() and path.suffix.lower() in {".js", ".css"}:
            digest.update(path.relative_to(STATIC_ROOT).as_posix().encode())
            digest.update(b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:16]
