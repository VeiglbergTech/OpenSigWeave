"""Read-only, evidence-scoped operational diagnosis (not SMTP enforcement).

No network requests, host-agent trust, real mailbox inspection or secret-bearing
values. These summaries NEVER establish that a mail was accepted or signed.
"""
from __future__ import annotations

from datetime import datetime, timezone

from core.domain_failure_policy import build_snapshot


_PROBE_OUTCOMES = {
    "configured": ("module_registered", "CONTROLLER_SYMBOL_REGISTERED",
                   "Rspamd reports the injector symbol. Confirm MIME processing with an approved real SMTP test."),
    "missing": ("module_missing", "INJECTOR_MISSING",
                "Inspect Mailcow-host module files, Rspamd configuration and service logs."),
    "auth_required": ("unknown", "CONTROLLER_AUTH_DENIED",
                      "Check the read-only controller credentials locally; never publish its port."),
    "unknown": ("unknown", "CONTROLLER_UNVERIFIED",
                "Check the private controller route and Rspamd logs; an unknown probe is not proof of an outage."),
    "unconfigured": ("not_configured", "CONTROLLER_NOT_CONFIGURED",
                     "Configure an existing private Rspamd controller if a module probe is needed."),
    "unsupported": ("not_supported", "PROBE_UNSUPPORTED",
                    "Use the adapter's own read-only local diagnostics."),
    "not_checked": ("unknown", "PROBE_NOT_RUN",
                    "Enable optional checks or run a manual probe; neither proves mail delivery."),
}


def _utc(value):
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def adapter_evidence(settings: dict, *, now=None) -> dict:
    """Distinguish observed activity, module registration and untested SMTP."""
    current = _utc(now) or datetime.now(timezone.utc)
    mail_server = settings.get("mail_server", "unconfigured")
    monitoring_enabled = bool(settings.get("monitoring_enabled", False))
    interval = settings.get("monitoring_interval", 300)
    interval = interval if type(interval) is int and 30 <= interval <= 3600 else 300
    checked = _utc(settings.get("last_monitored_at"))
    observed = _utc(settings.get("last_authenticated_at"))
    age = max(0, int((current - checked).total_seconds())) if checked else None
    activity_age = max(0, int((current - observed).total_seconds())) if observed else None
    raw = settings.get("last_monitor_status", "not_checked")
    state, code, action = _PROBE_OUTCOMES.get(
        raw, _PROBE_OUTCOMES["unknown"]
    )
    if mail_server == "unconfigured":
        state, code, action = ("not_configured", "ADAPTER_NOT_CONFIGURED",
                               "Choose and configure a mail server adapter.")
    elif checked is not None and (age > interval * 2 + 15 or
                                  (current - checked).total_seconds() < -60):
        state, code, action = ("stale", "PROBE_STALE",
                               "Repeat the optional read-only check; stale data cannot establish module status.")
    elif not monitoring_enabled and checked is None:
        state, code, action = ("disabled", "PROBE_DISABLED",
                               "Optional monitoring is disabled; it is not required for mail submission.")
    elif checked is None and raw not in ("unconfigured", "unsupported"):
        state, code, action = ("unknown", "PROBE_NOT_RUN",
                               "No controller check has been recorded.")
    return {
        "adapter": mail_server, "configured": mail_server != "unconfigured",
        "module": {"state": state, "code": code, "age_seconds": age,
                   "evidence": "registered_symbols_only" if state == "module_registered" else "not_verified",
                   "action": action},
        "activity": {"state": "last_authenticated_request_observed" if observed else "not_observed",
                     "age_seconds": activity_age,
                     "action": "No recent messages does not prove a failure; use a controlled SMTP test."},
        "adapter_version": None,
        "smtp": {"state": "not_verified", "evidence": "no_mailflow_test_recorded",
                 "action": "Check SMTP acceptance, signature placement, attachments and DKIM separately."},
    }


def desired_policy_evidence(rows) -> dict:
    """Desired core state only. Host-installed policy cannot be inferred here."""
    snapshot = build_snapshot(rows)
    return {
        "status": "host_unverified",
        "desired_version": snapshot["policy_version"],
        "desired_domain_count": len(snapshot["domains"]),
        "installed_version": None,
        "version_match": None,
        "last_successful_sync_at": None,
        "last_successful_sync_age_seconds": None,
        "action": ("Run the Mailcow host's protected offline domain-policy status "
                   "with --expect-version, and inspect its systemd sync timer; "
                   "do not infer host state from the desired Core configuration."),
    }


def unknown_policy_evidence() -> dict:
    return {"status": "unknown", "desired_version": None,
            "desired_domain_count": None, "installed_version": None,
            "version_match": None, "last_successful_sync_at": None,
            "last_successful_sync_age_seconds": None,
            "action": "Restore database status before comparing the host policy."}
