"""Engine-authoritative settings and bounded, host-reported runtime evidence."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

HEX32 = r"^[a-f0-9]{32}$"
HEX64 = r"^[a-f0-9]{64}$"
COMMIT = r"^[a-f0-9]{40}$"
ENGINE = r"^20[0-9]{2}\.(0[1-9]|1[0-2])(?:\.[1-9][0-9]*)?(?:-beta(?:[1-9][0-9]*)?|-sec[1-9][0-9]*)?$"
RSPAMD = r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$"
CLOCK_SKEW_MS = 300_000
MANAGED_MAX_INPUT_MIB = 100
MANAGED_MAX_OUTPUT_MIB = 125


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


class AdapterSettings(BaseModel):
    """The actual Rspamd options, including the previous managed defaults."""
    model_config = ConfigDict(extra="forbid", strict=True)
    inline_images: Literal["external", "cid"] = "external"
    max_response_size: int = Field(default=6291456, ge=1024, le=8388608)
    timeout: float = Field(default=5.0, ge=0.5, le=15.0, allow_inf_nan=False)
    max_message_size_mib: int = Field(default=50, ge=1, le=100)
    max_output_size_mib: int = Field(default=50, ge=1, le=125)
    system_mail_senders: list[str] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def coherent(self):
        if (("max_message_size_mib" in self.model_fields_set) != ("max_output_size_mib" in self.model_fields_set)
                or self.max_output_size_mib < self.max_message_size_mib):
            raise ValueError("Both MIME limits are required; output must be at least input")
        if (len(set(self.system_mail_senders)) != len(self.system_mail_senders)
                or any(len(sender) > 254 or not re.fullmatch(r"[a-z0-9._%+\-]+@[a-z0-9][a-z0-9.\-]*\.[a-z]{2,63}", sender)
                       for sender in self.system_mail_senders)):
            raise ValueError("Use unique exact system sender mailboxes")
        return self


def managed_adapter_settings(saved: AdapterSettings | None) -> AdapterSettings:
    """Central limits and CID capability, preserving legacy transport tuning.

    Keep old settings readable for migration, rollback and old API clients.
    Only the effective new managed configuration fixes the supported maxima.
    """
    return (saved or AdapterSettings()).model_copy(update={
        "inline_images": "cid", "max_message_size_mib": MANAGED_MAX_INPUT_MIB,
        "max_output_size_mib": MANAGED_MAX_OUTPUT_MIB,
    })


def desired_config(root: str, endpoint: str, failure_policy: str, interval: int,
                   adapter_settings: AdapterSettings | None = None) -> dict:
    # Root and endpoint have already passed the same administrative validators.
    if not root or not endpoint or failure_policy not in ("enabled", "disabled"):
        raise ValueError("MAILCOW_CONFIGURATION_INCOMPLETE")
    if type(interval) is not int or not 30 <= interval <= 3600:
        raise ValueError("INVALID_POLICY_SYNC_INTERVAL")
    settings = {"mailcow_root": root, "engine_url": endpoint, "failure_policy": failure_policy,
                "policy_sync_interval_seconds": interval}
    if adapter_settings is not None:
        settings["adapter_settings"] = adapter_settings.model_dump()
    return {"schema_version": 1, "adapter_type": "mailcow_rspamd", "settings": settings,
            "config_revision": digest(canonical(settings))}


class RuntimeReport(BaseModel):
    """Version 2 times are UTC epoch milliseconds (v1 used seconds)."""
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal[2]
    adapter: Literal["mailcow_rspamd"]
    installation_id: str = Field(pattern=HEX32, min_length=32, max_length=32)
    root_sha256: str = Field(pattern=HEX64, min_length=64, max_length=64)
    observed_at: int = Field(gt=0, le=2**53-1)
    installation_state: Literal["installed", "uninstalled", "damaged", "interrupted"]
    source_commit: str = Field(pattern=COMMIT, min_length=40, max_length=40)
    content_sha256: str = Field(pattern=HEX64, min_length=64, max_length=64)
    engine_version: str = Field(pattern=ENGINE, max_length=24)
    channel: Literal["stable", "beta"]
    rspamd_version: str | None = Field(default=None, pattern=RSPAMD, max_length=64)
    applied_config_revision: str | None = Field(default=None, pattern=HEX64, min_length=64, max_length=64)
    policy_version: str | None = Field(default=None, pattern=HEX64, min_length=64, max_length=64)
    last_sync_result: Literal["success", "failed", "unknown"] = "unknown"
    last_successful_sync_at: int | None = Field(default=None, gt=0, le=2**53-1)
    integrity: Literal["verified", "failed", "unknown"] = "unknown"
    integrity_checked_at: int | None = Field(default=None, gt=0, le=2**53-1)
    compatibility: Literal["host_preflight_passed", "failed", "unknown"] = "unknown"
    event: Literal["heartbeat", "install", "update", "sync", "verify", "rollback", "uninstall", "repair"]

    @model_validator(mode="after")
    def coherent(self):
        if type(self.schema_version) is not int or self.channel != ("beta" if "-beta" in self.engine_version else "stable"):
            raise ValueError("Invalid report identity")
        if self.installation_state == "installed" and not self.applied_config_revision:
            raise ValueError("Installed configuration revision required")
        if self.installation_state == "uninstalled" and self.applied_config_revision is not None:
            raise ValueError("Uninstalled adapter cannot claim an applied configuration")
        for timestamp in (self.last_successful_sync_at, self.integrity_checked_at):
            if timestamp is not None and timestamp > self.observed_at:
                raise ValueError("Evidence timestamp exceeds observation time")
        if self.last_sync_result == "success" and (not self.policy_version or not self.last_successful_sync_at):
            raise ValueError("Successful policy sync requires evidence")
        if (self.integrity == "unknown") != (self.integrity_checked_at is None):
            raise ValueError("Integrity evidence and timestamp must be paired")
        if self.event == "heartbeat" and self.integrity != "unknown":
            raise ValueError("Heartbeat cannot claim a fresh integrity scan")
        return self


def is_runtime_record(stored) -> bool:
    return isinstance(stored, dict) and isinstance(stored.get("report"), dict) and stored["report"].get("schema_version") == 2


def receive_runtime(previous, report: RuntimeReport, *, expected_root: str, now_ms: int):
    if abs(report.observed_at - now_ms) > CLOCK_SKEW_MS:
        raise ValueError("STALE_OR_FUTURE_HOST_REPORT")
    if not expected_root or report.root_sha256 != digest(expected_root.encode("utf-8")):
        raise ValueError("REPORT_ROOT_NOT_CONFIGURED")
    last_integrity = None
    last_compatibility = None
    last_sync = None
    if previous:
        old = previous["report"]
        if previous.get("conflict") or old["installation_id"] != report.installation_id:
            return {**previous, "conflict": True}, "host_conflict"
        old_ms = old["observed_at"] if is_runtime_record(previous) else old["observed_at"] * 1000
        if report.observed_at <= old_ms:
            raise ValueError("OUT_OF_ORDER_HOST_REPORT")
        if is_runtime_record(previous) and all(old.get(k) == getattr(report, k) for k in
                ("source_commit", "content_sha256", "applied_config_revision", "installation_state")):
            last_integrity = previous.get("last_integrity")
            last_compatibility = previous.get("last_compatibility")
            last_sync = previous.get("last_sync")
    if report.compatibility != "unknown":
        last_compatibility = {"result": report.compatibility, "checked_at": report.observed_at}
    if report.last_sync_result != "unknown":
        last_sync = {"result": report.last_sync_result, "policy_version": report.policy_version,
                     "last_successful_sync_at": report.last_successful_sync_at or (last_sync or {}).get("last_successful_sync_at")}
    elif last_sync and last_sync.get("policy_version") != report.policy_version:
        last_sync = None
    if report.integrity != "unknown":
        last_integrity = {"result": report.integrity, "checked_at": report.integrity_checked_at}
    return {"report": report.model_dump(), "received_at_ms": now_ms, "conflict": False,
            "last_integrity": last_integrity, "last_compatibility": last_compatibility,
            "last_sync": last_sync}, "accepted"


def summarize_runtime(stored, desired, selected, *, now_ms: int) -> dict:
    result = {"status": "invalid_evidence", "evidence": "host_self_reported", "smtp_verified": False,
              "installation_state": "unknown", "integrity": "unknown", "compatibility": "not_currently_verified",
              "update_status": "unknown", "update_available": None, "configuration_status": "unknown",
              "desired_config_revision": desired.get("config_revision") if desired else None,
              "applied_config_revision": None, "last_contact_at": None}
    try:
        report = RuntimeReport.model_validate(stored["report"])
        received = stored["received_at_ms"]
        if type(received) is not int or not 0 < received <= now_ms + CLOCK_SKEW_MS:
            return result
        if stored.get("conflict"):
            return dict(result, status="host_conflict")
        if not desired or report.root_sha256 != digest(desired["settings"]["mailcow_root"].encode("utf-8")):
            return dict(result, status="configuration_changed")
        stale_ms = (desired["settings"]["policy_sync_interval_seconds"] * 3 + 15) * 1000
        fresh = now_ms - received <= stale_ms
        evidence = stored.get("last_integrity") or {}
        compatibility = stored.get("last_compatibility") or {}
        sync = stored.get("last_sync") or {}
        last_success = report.last_successful_sync_at or sync.get("last_successful_sync_at")
        result.update(status="reported" if fresh else "stale", installation_state=report.installation_state,
                      fresh_until=(received + stale_ms) // 1000,
                      target_installable=bool(getattr(selected, "installable", False)),
                      last_contact_at=received // 1000, reported_at=report.observed_at // 1000,
                      installed_revision=report.source_commit, installed_engine_version=report.engine_version,
                      installed_content_sha256=report.content_sha256, channel=report.channel,
                      rspamd_version=report.rspamd_version, policy_version=report.policy_version,
                      sync_result=sync.get("result", report.last_sync_result), applied_config_revision=report.applied_config_revision,
                      last_successful_sync_at=(last_success // 1000 if last_success else None),
                      event=report.event, compatibility_checked_at=compatibility.get("checked_at"),
                      integrity=evidence.get("result", "unknown"), integrity_checked_at=evidence.get("checked_at"))
        if not fresh or report.installation_state != "installed":
            return result
        result["configuration_status"] = ("synchronized" if report.applied_config_revision == desired["config_revision"] else "out_of_sync")
        compatibility_result = compatibility.get("result", report.compatibility)
        if compatibility_result == "host_preflight_passed":
            result["compatibility"] = "host_reported_preflight_passed"
        elif compatibility_result == "failed":
            result["compatibility"] = "failed"
        if result["integrity"] == "failed":
            result["update_status"] = "local_review_required"
        elif selected and selected.manifest_verified:
            result["desired_channel"] = selected.channel
            if selected.channel != report.channel:
                result["update_status"] = "channel_mismatch"
            elif selected.content_sha256 == report.content_sha256:
                result.update(update_status="content_matches", update_available=False)
            else:
                result.update(update_status="content_differs", update_available=True)
        return result
    except (ValueError, KeyError, TypeError, AttributeError):
        return result
