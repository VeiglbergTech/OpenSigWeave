"""Persist managed Beta Compose identity atomically in the protected .env.

This modifies only three lifecycle-owned settings, never credentials. The
caller must hold the existing host deployment lock and must invoke this only
for a fresh, verified Beta installation prior to the first Compose command.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile

try:
    from scripts.deploy_common import DeploymentError, parse_env
except ImportError:
    from deploy_common import DeploymentError, parse_env

BETA_IMAGE = "opensigweave-beta:local"
VALUES = {
    "OSW_IMAGE_REF": BETA_IMAGE,
    "OSW_LOCAL_IMAGE": BETA_IMAGE,
    "OSW_PULL_POLICY": "never",
}


def assert_beta_pinned(env: dict[str, str]) -> None:
    if any(env.get(key) != value for key, value in VALUES.items()):
        raise DeploymentError("Managed Beta requires persistent local Compose image selection", 4)


def pin_fresh_beta_env(path: Path) -> None:
    """Safely add Beta selectors; existing conflicting values are rejected."""
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise DeploymentError("Beta configuration must be a regular 0600 .env file", 4)
    current = parse_env(path)
    for key, value in VALUES.items():
        if key in current and current[key] != value:
            raise DeploymentError("Conflicting Beta Compose selector: " + key, 4)
    pending = {key: value for key, value in VALUES.items() if key not in current}
    if not pending:
        assert_beta_pinned(current)
        return
    original = path.read_text(encoding="utf-8")
    updated = original.rstrip("\n") + "\n\n# Verified managed Beta local image (persistent for plain docker compose)\n"
    updated += "".join(f'{key}="{value}"\n' for key, value in pending.items())
    fd, filename = tempfile.mkstemp(prefix=".env-beta-", dir=path.parent)
    temporary = Path(filename)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(updated)
            file.flush()
            os.fsync(file.fileno())
        assert_beta_pinned(parse_env(temporary))
        if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise DeploymentError("Beta .env changed during protected image selection", 4)
        os.replace(temporary, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        temporary.unlink(missing_ok=True)
