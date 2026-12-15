"""Bind adapter source inventory to the trusted Engine image at build time."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat

from core.adapter_manifest import ROOT, VERSION, build_manifest, engine_identity

BUILD_MANIFEST = Path("/usr/local/share/opensigweave/adapter-manifest.json")
MAX_MANIFEST = 64 * 1024


def write_build_manifest(path: Path = BUILD_MANIFEST, root: Path = ROOT, *, acceptance: bool = False) -> bool:
    """Freeze eligibility at image build time, never from runtime configuration."""
    tag = os.environ.get("OSW_RELEASE_TAG", "").strip()
    if acceptance and (not VERSION.fullmatch(tag) or "-beta" not in tag):
        raise ValueError("ACCEPTANCE_REQUIRES_BETA_IDENTITY")
    if not VERSION.fullmatch(tag):
        return False
    manifest = build_manifest(root)
    manifest["installable"] = acceptance
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    if len(data) > MAX_MANIFEST:
        raise ValueError("BUILD_MANIFEST_TOO_LARGE")
    with path.open("xb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), 0o444)
    return True


def load_build_manifest(path: Path = BUILD_MANIFEST, root: Path = ROOT, *, owner: int = 0) -> dict:
    """Refuse missing, modified, or inconsistent build metadata and source bytes."""
    if not engine_identity()[0]:
        raise ValueError("ENGINE_IDENTITY_UNAVAILABLE")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or stat.S_IMODE(info.st_mode) != 0o444 or not 0 < info.st_size <= MAX_MANIFEST):
            raise ValueError("UNSAFE_BUILD_MANIFEST")
        raw = stream.read(MAX_MANIFEST + 1)
    if len(raw) != info.st_size:
        raise ValueError("UNSAFE_BUILD_MANIFEST")
    expected = build_manifest(root)
    # The root-owned immutable build record, not runtime environment variables,
    # authorizes isolated beta acceptance. Production eligibility stays false.
    try:
        frozen = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("BUILD_MANIFEST_MISMATCH") from exc
    if not isinstance(frozen, dict) or type(frozen.get("installable")) is not bool:
        raise ValueError("BUILD_MANIFEST_MISMATCH")
    if frozen["installable"] and expected["channel"] != "beta":
        raise ValueError("BUILD_MANIFEST_MISMATCH")
    expected["installable"] = frozen["installable"]
    canonical = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    if raw != canonical:
        raise ValueError("BUILD_MANIFEST_MISMATCH")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Freeze the Engine adapter inventory during image build")
    parser.add_argument("--acceptance", action="store_true", help="Isolated beta acceptance build only")
    write_build_manifest(acceptance=parser.parse_args().acceptance)
