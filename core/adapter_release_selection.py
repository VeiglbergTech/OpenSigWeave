"""Select the adapter inventory embedded in this Engine, without discovery."""
from __future__ import annotations

from dataclasses import dataclass

from core.adapter_manifest import engine_identity
from core.adapter_build_manifest import load_build_manifest


@dataclass(frozen=True)
class ReleaseSelection:
    status: str
    engine_version: str = ""
    channel: str = ""
    source_commit: str = ""
    content_sha256: str = ""
    manifest_verified: bool = False

    installable: bool = False

    def public(self) -> dict:
        return {
            "status": self.status, "engine_version": self.engine_version or None,
            "channel": self.channel or None, "source_commit": self.source_commit or None,
            "content_sha256": self.content_sha256 or None,
            "manifest_verified": self.manifest_verified, "installable": self.installable,
        }


def resolve_release(*, detected: dict | None = None, allow_network: bool = True) -> ReleaseSelection:
    """The only target is the current Engine's verified source inventory.

    Host reports cannot choose a target. Both legacy arguments are retained
    until the coordinated status and lifecycle migration is complete. There
    is no remote discovery, fallback, or claim of host compatibility.
    """
    version, revision, channel = engine_identity()
    if not version:
        return ReleaseSelection("engine_identity_unavailable")
    try:
        manifest = load_build_manifest()
    except (OSError, ValueError):
        return ReleaseSelection("manifest_unavailable", version, channel)
    return ReleaseSelection("manifest_ready", version, channel, revision,
                            manifest["content_sha256"], True, manifest["installable"])
