"""Historical signed-candidate evidence regressions, not production selection."""
from core.adapter_status import (AdapterStatusReport, CandidateEvidence, root_digest, _version,
                                 STALE_SECONDS, CLOCK_SKEW)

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
