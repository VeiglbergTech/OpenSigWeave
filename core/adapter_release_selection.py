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

    # The legacy installation command must not treat a source inventory as
    # a signed package or permission to execute a bootstrap.
    verified = False
    valid_until = 0
    manifest_sha256 = ""

    def effective_settings(self, stored):
        from core.adapter_bootstrap_settings import host_settings
        return host_settings(stored).without_release()

    def public(self) -> dict:
        return {
            "status": self.status, "engine_version": self.engine_version or None,
            "channel": self.channel or None, "source_commit": self.source_commit or None,
            "content_sha256": self.content_sha256 or None,
            "manifest_verified": self.manifest_verified, "installable": False,
            "version": None, "signature_verified": False, "valid_until": None,
            "compatibility_scope": "engine_source_only", "release_id": None,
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
                            manifest["content_sha256"], True)
