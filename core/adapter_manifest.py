"""Engine-bundled Mailcow source inventory; no network or publisher trust."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat

REPOSITORY = "VeiglbergTech/OpenSigWeave"
ROOT = Path(__file__).resolve().parents[1]
VERSION = re.compile(r"20[0-9]{2}\.(0[1-9]|1[0-2])(?:\.[1-9][0-9]*)?(?:-beta(?:[1-9][0-9]*)?|-sec[1-9][0-9]*)?\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
MAX_FILE = 1024 * 1024
# The shell lifecycle and existing Lua modules form the exact source inventory.
FILES = (
    "adapters/mailcow/rspamd/opensigweave.lua",
    "adapters/mailcow/rspamd/opensigweave_cid.lua",
    "adapters/mailcow/rspamd/opensigweave_domain_policy.lua",
    "adapters/mailcow/rspamd/opensigweave_mime.lua",
    "adapters/mailcow/rspamd/opensigweave_runtime.lua",
    "adapters/mailcow/osw-adapter.sh",
)


def engine_identity() -> tuple[str, str, str]:
    version = os.environ.get("OSW_RELEASE_TAG", "").strip()
    revision = os.environ.get("OSW_RELEASE_SHA", "").strip().lower()
    if not VERSION.fullmatch(version) or not COMMIT.fullmatch(revision):
        return "", "", ""
    return version, revision, "beta" if "-beta" in version else "stable"


def build_manifest(root: Path = ROOT) -> dict:
    """Use only the trusted Engine tree, never arbitrary remote metadata."""
    version, revision, channel = engine_identity()
    if not version:
        raise ValueError("ENGINE_IDENTITY_UNAVAILABLE")
    rows = []
    for name in FILES:
        path = root / name
        if path.parent.is_symlink():
            raise ValueError("UNSAFE_ADAPTER_FILE")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_FILE:
                raise ValueError("UNSAFE_ADAPTER_FILE")
            data = stream.read(MAX_FILE + 1)
        if len(data) != info.st_size:
            raise ValueError("UNSAFE_ADAPTER_FILE")
        rows.append({"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                     "url": f"https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{name}"})
    identity = [{key: row[key] for key in ("path", "size", "sha256")} for row in rows]
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"schema_version": 1, "repository": REPOSITORY, "adapter_type": "mailcow_rspamd",
            "engine_version": version, "channel": channel, "source_commit": revision,
            "content_sha256": digest, "engine_api": "v1", "policy_write": "v2",
            "installable": channel == "beta", "files": rows}
