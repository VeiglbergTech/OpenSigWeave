"""Authenticated but untrusted host-reported adapter evidence.

A shared Engine credential authenticates the connection, NOT the host's
integrity or a unique machine. One configured Mailcow installation is
supported by the current singleton setup. Conflicting host IDs invalidate
the summary until an explicit administrator reset. No remote commands.
"""
from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

STALE_SECONDS = 900
CLOCK_SKEW = 300
HEX32 = r"^[a-f0-9]{32}$"
HEX64 = r"^[a-f0-9]{64}$"
COMMIT = r"^[a-f0-9]{40}$"
SEMVER = r"^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$"


class CandidateEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    result: Literal["verified", "failed"]
    scope: Literal["latest", "exact"]
    version: str | None = Field(default=None, pattern=SEMVER, max_length=17)
    revision: str | None = Field(default=None, pattern=COMMIT, min_length=40, max_length=40)
    manifest_sha256: str | None = Field(default=None, pattern=HEX64, min_length=64, max_length=64)
    expires_at: int | None = Field(default=None, gt=0, le=2**53-1)
    profile: dict[str, str] | None = None

    @model_validator(mode="after")
    def coherent(self):
        if self.profile is not None:
            from scripts.adapter_package import _profile
            _profile(self.profile, evidence=False)
        values = (self.version, self.revision, self.manifest_sha256, self.expires_at)
        if self.result == "verified" and not all(values):
            raise ValueError("Verified candidate requires exact release evidence")
        if self.result == "failed" and any(value is not None for value in values):
            raise ValueError("Failed check cannot claim a verified candidate")
        return self


class AdapterStatusReport(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal[1]
    adapter: Literal["mailcow_rspamd"]
    installation_id: str = Field(pattern=HEX32, min_length=32, max_length=32)
    root_sha256: str = Field(pattern=HEX64, min_length=64, max_length=64)
    observed_at: int = Field(gt=0, le=2**53-1)
    manager_version: str = Field(pattern=SEMVER, max_length=17)
    channel: Literal["stable", "beta"] | None
    state: Literal["managed", "damaged", "migration_required", "interrupted", "conflict"]
    integrity: Literal["verified", "pending", "failed", "unknown"]
    activation: Literal["prepared", "configured-unverified", "uncertain"] | None
    revision: str | None = Field(default=None, pattern=COMMIT, min_length=40, max_length=40)
    version: str | None = Field(default=None, pattern=SEMVER, max_length=17)
    manifest_sha256: str | None = Field(default=None, pattern=HEX64, min_length=64, max_length=64)
    policy_version: str | None = Field(default=None, pattern=HEX64, min_length=64, max_length=64)
    sync_result: Literal["success", "failed", "not_checked"]
    candidate: CandidateEvidence | None = None
    publisher_key_id: str | None = Field(default=None, pattern=HEX64, min_length=64, max_length=64)

    @model_validator(mode="after")
    def coherent_evidence(self):
        if type(self.schema_version) is not int:
            raise ValueError("Invalid report schema version")
        if self.integrity == "verified" and (
                self.state != "managed" or self.activation != "configured-unverified" or not self.revision):
            raise ValueError("Invalid local integrity evidence")
        if bool(self.version) != bool(self.manifest_sha256) or (
                self.version and (self.integrity != "verified" or not self.channel or not self.publisher_key_id)):
            raise ValueError("Version requires a matching verified local installation receipt")
        if self.sync_result == "success" and not self.policy_version:
            raise ValueError("Successful sync requires a verified installed policy")
        if self.candidate is not None and (self.sync_result != "not_checked" or not self.channel):
            raise ValueError("Candidate evidence is separate from policy synchronization")
        if self.sync_result == "not_checked" and self.candidate is None:
            raise ValueError("Explicit check report requires candidate evidence")
        if self.candidate and self.candidate.result == "verified" and (
                self.integrity != "verified" or not self.publisher_key_id
                or self.candidate.expires_at <= self.observed_at):
            raise ValueError("Verified candidate requires current trusted local state")
        return self


def _version(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


def root_digest(root: str) -> str:
    return hashlib.sha256(root.encode("utf-8")).hexdigest()


def receive(previous, report: AdapterStatusReport, *, expected_root: str, now: int) -> tuple[dict, str]:
    if abs(report.observed_at - now) > CLOCK_SKEW:
        raise ValueError("STALE_OR_FUTURE_HOST_REPORT")
    if not expected_root or report.root_sha256 != root_digest(expected_root):
        raise ValueError("REPORT_ROOT_NOT_CONFIGURED")
    if previous:
        old = AdapterStatusReport.model_validate(previous["report"])
        if previous.get("conflict") or old.installation_id != report.installation_id:
            return {**previous, "conflict": True}, "host_conflict"
        if report.observed_at <= old.observed_at:
            raise ValueError("OUT_OF_ORDER_HOST_REPORT")
    last_sync = previous.get("last_successful_sync_at") if previous else None
    last_policy = previous.get("last_successful_policy_version") if previous else None
    sync_result = previous.get("last_sync_result") if previous else None
    if report.sync_result != "not_checked":
        sync_result = report.sync_result
    if report.sync_result == "success":
        last_sync, last_policy = report.observed_at, report.policy_version
    binding = [report.channel, report.revision, report.version,
               report.manifest_sha256, report.publisher_key_id]
    check = previous.get("candidate_check") if previous else None
    if check and (check.get("binding") != binding or report.integrity != "verified"):
        check = None
    if report.candidate is not None:
        check = {"candidate": report.candidate.model_dump(), "checked_at": report.observed_at,
                 "binding": binding}
    return {"report": report.model_dump(), "received_at": now, "conflict": False,
            "last_successful_sync_at": last_sync, "last_successful_policy_version": last_policy,
            "last_sync_result": sync_result, "candidate_check": check}, "accepted"


def current_host_profile(stored, root: str, *, now: int) -> dict | None:
    """Fresh, bound self-report may narrow selection, never establish trust."""
    try:
        if not stored or not root or stored.get("conflict"):
            return None
        r = AdapterStatusReport.model_validate(stored["report"])
        received = stored["received_at"]
        if (type(received) is not int or not -CLOCK_SKEW <= now-received <= STALE_SECONDS
                or r.root_sha256 != root_digest(root) or r.integrity != "verified"):
            return None
        check = stored["candidate_check"]
        candidate = CandidateEvidence.model_validate(check["candidate"])
        checked = check["checked_at"]
        if (type(checked) is not int or not -CLOCK_SKEW <= now-checked <= STALE_SECONDS
                or check["binding"] != [r.channel, r.revision, r.version, r.manifest_sha256, r.publisher_key_id]
                or (candidate.expires_at is not None and candidate.expires_at <= now)):
            return None
        return candidate.profile
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def summarize(stored, approved, *, now: int, selected_manifest: str | None = None,
              selected_revision: str | None = None) -> dict:
    result = {"status": "not_reported", "evidence": "host_self_reported", "smtp_verified": False,
              "compatibility": "not_currently_verified", "update_available": None,
              "update_status": "unknown", "installed_adapter_version": None,
              "approved_adapter_version": None, "release_channel": None,
              "desired_channel": None, "last_contact_at": None, "last_successful_sync_at": None,
              "policy_version": None, "integrity": "unknown", "installation_state": "unknown",
              "manager_version": None, "installed_revision": None, "sync_result": None,
              "last_successful_policy_version": None, "reported_at": None,
              "candidate_check_status": "not_checked", "candidate_scope": None,
              "candidate_version": None, "candidate_checked_at": None,
              "candidate_update_available": None}
    from core.adapter_bootstrap_settings import read_settings
    try:
        settings = read_settings(approved)
        result["approved_adapter_version"] = settings.version or None
        result["desired_channel"] = settings.channel or None
        if not stored:
            return result
        r = AdapterStatusReport.model_validate(stored["report"])
        received = stored["received_at"]
        if type(received) is not int or received <= 0 or received > now + CLOCK_SKEW:
            return result
        if stored.get("conflict"):
            result["status"] = "host_conflict"
            return result
        if not settings.root or r.root_sha256 != root_digest(settings.root):
            result["status"] = "configuration_changed"
            return result
        result.update(status="stale" if now-received > STALE_SECONDS else "reported",
                      last_contact_at=received, reported_at=r.observed_at,
                      last_successful_sync_at=stored.get("last_successful_sync_at"),
                      last_successful_policy_version=stored.get("last_successful_policy_version"),
                      installed_adapter_version=r.version, manager_version=r.manager_version,
                      installed_revision=r.revision, release_channel=r.channel, policy_version=r.policy_version,
                      integrity=r.integrity, installation_state=r.state,
                      sync_result=stored.get("last_sync_result", r.sync_result))
        if result["status"] != "reported":
            return result
        check = stored.get("candidate_check")
        if check:
            candidate = CandidateEvidence.model_validate(check["candidate"])
            checked = check["checked_at"]
            binding = [r.channel, r.revision, r.version, r.manifest_sha256, r.publisher_key_id]
            if (type(checked) is int and -CLOCK_SKEW <= now-checked <= STALE_SECONDS
                    and check["binding"] == binding and r.integrity == "verified"
                    and (candidate.expires_at is None or candidate.expires_at > now)):
                result.update(candidate_check_status=candidate.result, candidate_scope=candidate.scope,
                              candidate_version=candidate.version, candidate_checked_at=checked)
                if candidate.result == "verified":
                    if r.version:
                        result["candidate_update_available"] = _version(candidate.version) > _version(r.version)
                    if (settings.has_identity and settings.version == candidate.version
                            and settings.channel == r.channel and settings.publisher_key_id == r.publisher_key_id
                            and (selected_manifest is None or candidate.manifest_sha256 == selected_manifest)
                            and (selected_revision is None or candidate.revision == selected_revision)):
                        result["compatibility"] = "host_reported_candidate_compatible"
            else:
                result["candidate_check_status"] = "stale"
        if r.integrity != "verified":
            result["update_status"] = "local_review_required"
        elif not settings.has_identity or not r.version or not r.channel:
            result["update_status"] = "unknown"
        elif r.channel != settings.channel:
            result["update_status"] = "channel_mismatch"
        elif r.publisher_key_id != settings.publisher_key_id:
            result["update_status"] = "publisher_mismatch"
        elif _version(settings.version) < _version(r.version):
            result.update(update_status="approved_release_older", update_available=False)
        elif _version(settings.version) > _version(r.version):
            result.update(update_status="approved_update_candidate", update_available=True)
        else:
            result.update(update_status="approved_version_matches", update_available=False)
        return result
    except (ValueError, KeyError, TypeError, AttributeError):
        return {**result, "status": "invalid_evidence", "update_available": None}
