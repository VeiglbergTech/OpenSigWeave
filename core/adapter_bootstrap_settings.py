"""Mailcow host preferences and ephemeral verified release settings."""
from __future__ import annotations

from pathlib import PurePosixPath
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.adapter_runtime import AdapterSettings
from scripts import adapter_package as pkg
from scripts.adapter_bootstrap_command import command


class BootstrapSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    root: str = Field(default="", max_length=512)
    channel: Literal["", "stable", "beta"] = ""
    version: str = Field(default="", max_length=32)
    bootstrap_sha256: str = Field(default="", max_length=64)
    publisher_key_id: str = Field(default="", max_length=64)
    action: Literal["auto", "install", "update"] = "auto"
    adopt_unmanaged: bool = False
    switch_channel: bool = False
    policy_sync_interval_seconds: int = Field(default=30, ge=30, le=3600)
    adapter_settings: AdapterSettings | None = None

    @field_validator("root")
    @classmethod
    def validate_root(cls, value: str) -> str:
        if value and not value.startswith("//"):
            value = value.rstrip("/") or "/"
        # Match the actual supported Mailcow activation/systemd path contract.
        if value and (not re.fullmatch(r"/[A-Za-z0-9_./-]+", value)
                      or value.startswith("//") or ".." in PurePosixPath(value).parts
                      or str(PurePosixPath(value)) != value or value == "/"):
            raise ValueError("Use a normalized absolute Mailcow directory without spaces")
        return value

    @field_validator("version")
    @classmethod
    def validate_version(cls, value: str) -> str:
        if value and (not pkg._match(pkg.SEMVER, value)
                      or any(int(part) >= 100000 for part in value.split("."))):
            raise ValueError("Use the exact published adapter SemVer")
        return value

    @field_validator("bootstrap_sha256", "publisher_key_id")
    @classmethod
    def validate_pin(cls, value: str) -> str:
        if value and not pkg._match(pkg.SHA256, value):
            raise ValueError("Use an independently approved lowercase SHA-256 fingerprint")
        return value

    @model_validator(mode="after")
    def validate_identity(self):
        values = (self.version, self.bootstrap_sha256, self.publisher_key_id)
        if any(values) and (not all(values) or not self.channel):
            raise ValueError("Release channel, version and both approved fingerprints are required together")
        if self.adopt_unmanaged and self.action == "update":
            raise ValueError("Legacy adoption requires automatic detection or installation")
        return self

    @property
    def identity(self) -> tuple[str, str, str, str]:
        return self.channel, self.version, self.bootstrap_sha256, self.publisher_key_id

    @property
    def has_identity(self) -> bool:
        return bool(self.version)

    @property
    def ready(self) -> bool:
        return bool(self.root and self.has_identity)

    def without_release(self) -> "BootstrapSettings":
        """Preserve desired host settings, never browser/database-provided trust."""
        return BootstrapSettings(root=self.root, action=self.action,
                                 adopt_unmanaged=self.adopt_unmanaged,
                                 switch_channel=self.switch_channel,
                                 policy_sync_interval_seconds=self.policy_sync_interval_seconds,
                                 adapter_settings=self.adapter_settings)

    def render(self, engine_url: str, failure_policy: str) -> str:
        if not self.ready:
            raise pkg.PackageError("APPROVED_BOOTSTRAP_CONFIGURATION_REQUIRED")
        return command(version=self.version, channel=self.channel,
                       bootstrap_sha256=self.bootstrap_sha256,
                       publisher_key_id=self.publisher_key_id, engine_url=engine_url,
                       root=self.root, action=self.action, failure_policy=failure_policy,
                       adopt_unmanaged=self.adopt_unmanaged, switch_channel=self.switch_channel)


def read_settings(value) -> BootstrapSettings:
    if value is None:
        return BootstrapSettings()
    return BootstrapSettings.model_validate(value)


def approved_change(previous, requested: BootstrapSettings, *, confirmed: bool) -> dict:
    # Old clients omit bootstrap entirely; only callers sending new settings
    # reach this helper. A malformed previous record cannot authorize a change.
    try:
        old = read_settings(previous)
    except ValueError:
        old = BootstrapSettings()
    if requested.has_identity and requested.identity != old.identity and not confirmed:
        raise ValueError("Independently verify and confirm the release and both fingerprints before saving")
    return requested.model_dump()

def host_settings(value) -> BootstrapSettings:
    """Migrate only stored host preferences, even with partial legacy pins."""
    if isinstance(value, dict):
        value = {k: v for k, v in value.items() if k not in {
            "version", "channel", "bootstrap_sha256", "publisher_key_id", "bootstrap_pins_confirmed"
        }}
    return read_settings(value)
