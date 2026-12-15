"""Automatic release discovery for the Engine; never execute downloaded code.

The publisher trust anchor is provisioned independently of GitHub release
downloads. Browser input, database-stored legacy pins and host reports are
not trust anchors. Cache only authenticated metadata for a bounded period.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import os
from pathlib import Path
import tempfile
import threading
import time

from scripts.adapter_publisher import bundled_publisher
from core.adapter_bootstrap_settings import BootstrapSettings, read_settings
from scripts import adapter_distribution as distribution, adapter_package as pkg

CACHE_SECONDS = 300
ERROR_CACHE_SECONDS = 30
DISCOVERY_SECONDS = 25
_lock = threading.Lock()
_cache = None


@dataclass(frozen=True)
class ReleaseSelection:
    status: str
    engine_version: str = ""
    channel: str = ""
    version: str = ""
    bootstrap_sha256: str = ""
    publisher_key_id: str = ""
    manifest_sha256: str = ""
    source_commit: str = ""
    valid_until: int = 0
    compatibility_scope: str = "engine_only"

    @property
    def verified(self) -> bool:
        return self.status == "verified" and self.valid_until > int(time.time())

    def effective_settings(self, stored) -> BootstrapSettings:
        base = read_settings(stored).without_release()
        if not self.verified:
            return base
        return BootstrapSettings.model_validate(dict(base.model_dump(),
            channel=self.channel, version=self.version,
            bootstrap_sha256=self.bootstrap_sha256, publisher_key_id=self.publisher_key_id))

    def public(self) -> dict:
        return {"status": self.status, "engine_version": self.engine_version or None,
                "channel": self.channel or None, "version": self.version or None,
                "signature_verified": self.verified, "valid_until": self.valid_until or None,
                "compatibility_scope": self.compatibility_scope,
                "release_id": pkg.release_id(self.version, self.channel) if self.verified else None}


def engine_identity() -> tuple[str, str, str]:
    version = os.environ.get("OSW_RELEASE_TAG", "").strip()
    revision = os.environ.get("OSW_RELEASE_SHA", "").strip().lower()
    if not pkg._match(pkg.ENGINE, version) or not pkg._match(pkg.COMMIT, revision):
        return "", "", ""
    return version, revision, "beta" if "-beta" in version else "stable"


def _trust_material() -> tuple[bytes, str]:
    # The public key and its independently approved SPKI SHA-256 are Engine
    # deployment settings, not a per-adapter web setting or downloaded key.
    encoded = os.environ.get("OSW_ADAPTER_PUBLISHER_PUBLIC_KEY_B64", "").strip()
    fingerprint = os.environ.get("OSW_ADAPTER_PUBLISHER_KEY_ID", "").strip()
    if not encoded and not fingerprint:
        return bundled_publisher()
    if not encoded or not fingerprint:
        raise pkg.PackageError("PUBLISHER_TRUST_NOT_CONFIGURED")
    if len(encoded) > 10924 or not pkg._match(pkg.SHA256, fingerprint):
        raise pkg.PackageError("INVALID_PUBLISHER_TRUST")
    try:
        public = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise pkg.PackageError("INVALID_PUBLISHER_TRUST") from None
    if not 1 <= len(public) <= 8192:
        raise pkg.PackageError("INVALID_PUBLISHER_TRUST")
    return public, fingerprint


def resolve_release(*, detected: dict | None = None, allow_network: bool = True) -> ReleaseSelection:
    global _cache
    version, revision, channel = engine_identity()
    if not version:
        return ReleaseSelection("engine_identity_unavailable")
    scope = "engine_only"
    if detected is not None:
        try:
            pkg._profile(detected, evidence=False)
            if detected["engine_version"] != version:
                detected = None
            else:
                scope = "host_reported_profile"
        except (ValueError, KeyError, TypeError):
            detected = None
    def unavailable(status: str) -> ReleaseSelection:
        return ReleaseSelection(status, version, channel, compatibility_scope=scope)
    try:
        public, fingerprint = _trust_material()
    except pkg.PackageError as exc:
        return unavailable("publisher_unconfigured" if str(exc) == "PUBLISHER_TRUST_NOT_CONFIGURED"
                           else "publisher_invalid")
    key = (version, revision, channel, fingerprint, pkg.digest(public),
           tuple(detected[k] for k in pkg.PROFILE_FIELDS) if detected is not None else ())
    cached = _cache
    if cached is not None and cached[0] == key and cached[1] > time.monotonic():
        selection = cached[2]
        if selection.status != "verified" or selection.verified:
            return selection
    if not allow_network:
        return unavailable("not_checked")
    if not _lock.acquire(blocking=False):
        return unavailable("checking")
    try:
        cached = _cache
        if cached is not None and cached[0] == key and cached[1] > time.monotonic():
            selection = cached[2]
            if selection.status != "verified" or selection.verified:
                return selection
        token = distribution.DISCOVERY_DEADLINE.set(time.monotonic() + DISCOVERY_SECONDS)
        try:
            # Fail before discovery if local trust settings do not match.
            with tempfile.TemporaryDirectory(prefix="osw-publisher-") as directory:
                if pkg._key_id(public, Path(directory)) != fingerprint:
                    raise pkg.PackageError("INVALID_PUBLISHER_TRUST")
            release = distribution.select_compatible_manifest(channel, public_key=public,
                pinned_key_id=fingerprint, engine_version=version, detected=detected)
            manifest = release.manifest
            current = int(time.time())
            valid_until = min(manifest["expires_at"], current + CACHE_SECONDS)
            if valid_until <= current:
                raise pkg.PackageError("RELEASE_METADATA_EXPIRED_OR_INVALID")
            selection = ReleaseSelection("verified", version, channel, manifest["adapter_version"],
                manifest["bootstrap"]["sha256"], fingerprint, pkg.digest(release.raw),
                manifest["source_commit"], valid_until, scope)
            # Apply the same version/fingerprint constraints as the command generator.
            selection.effective_settings(None)
            ttl = valid_until - current
        except (ValueError, OSError, TypeError, KeyError, RecursionError) as exc:
            code = str(exc) if isinstance(exc, pkg.PackageError) else ""
            status = {
                "NO_PUBLISHED_ADAPTER_RELEASE": "no_published_release",
                "NO_COMPATIBLE_ADAPTER_RELEASE": "no_compatible_release",
                "INVALID_PUBLISHER_TRUST": "publisher_invalid",
                "RELEASE_DISCOVERY_TIMEOUT": "discovery_unavailable",
                "GITHUB_DOWNLOAD_UNAVAILABLE": "discovery_unavailable",
            }.get(code, "verification_failed")
            selection = unavailable(status)
            ttl = ERROR_CACHE_SECONDS
        finally:
            distribution.DISCOVERY_DEADLINE.reset(token)
        _cache = (key, time.monotonic() + ttl, selection)
        return selection
    finally:
        _lock.release()
