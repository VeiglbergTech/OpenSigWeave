"""Historical distribution regressions only; never imported by the Engine."""
from datetime import datetime, timezone
from core.adapter_bootstrap_settings import BootstrapSettings, host_settings
from tests.legacy_adapter_release_selection import resolve_release
from tests.legacy_adapter_status import current_host_profile, summarize as summarize_adapter_status

def adapter_instructions(server: str, engine_url: str = "",
                         failure_policy: str = "enabled", *, bootstrap=None, selection=None) -> dict[str, object]:
    """Admin-only copy instruction, no remote access or credential material."""
    if failure_policy not in ("enabled", "disabled"):
        raise ValueError("Failure Policy must be enabled or disabled")
    if server == "mailcow_rspamd":
        from tests.legacy_adapter_release_selection import resolve_release
        from scripts.adapter_package import PackageError

        selected = selection if selection is not None else resolve_release()
        commands = ""
        release_id = None
        issue = ""
        try:
            settings = selected.effective_settings(bootstrap)
            if not selected.verified:
                issue = {
                    "engine_identity_unavailable": "This Engine build has no supported release identity. Install a tagged stable image or rebuild the protected beta with the current updater.",
                    "manifest_ready": "The Engine source manifest is verified. The new host lifecycle is not yet available; installation commands remain disabled.",
                    "manifest_unavailable": "The Engine build manifest is missing or inconsistent. Verify the trusted Engine build before continuing.",
                    "publisher_unconfigured": "The trusted adapter publisher key has not been configured on this Engine. Request a publisher-enabled build from the maintainer.",
                    "publisher_invalid": "The independently configured publisher public key or fingerprint is invalid. Ask the maintainer to verify the Engine trust anchor.",
                    "no_published_release": "No signed adapter release has been published for this Engine channel yet. Wait for publication, then refresh.",
                    "no_compatible_release": "No authenticated adapter release matches the current Engine and known host profile. Ask the maintainer for a matching tested release.",
                    "discovery_unavailable": "Adapter release discovery is temporarily unavailable; refresh to retry.",
                    "checking": "Adapter release discovery is in progress; refresh to check again.",
                    "not_checked": "Refresh the release information before copying a command.",
                }.get(selected.status, "Adapter release metadata could not be verified; ask the maintainer to verify the signed assets before retrying.")
            elif not settings.root:
                issue = "Save the Mailcow directory to generate the install / update command."
            elif not engine_url:
                issue = "Save a valid Engine HTTPS endpoint first."
            else:
                commands = settings.render(engine_url, failure_policy)
                release_id = selected.public()["release_id"]
        except (ValueError, PackageError, TypeError):
            issue = "Invalid saved host settings. Review and save the Mailcow directory."
        return {
            "supported": True, "title": "Mailcow / Rspamd",
            "description": issue or (
                "The newest compatible signed release was selected automatically for this Engine. "
                "Copy the verified command and run it on the Mailcow host. The host independently "
                "verifies the bootstrap, publisher, complete package, exact compatibility profile "
                "and anti-rollback state before applying changes. Explicit approval is required. "
                "The Engine key is requested only if needed. No SMTP delivery is verified."
            ),
            "commands": commands, "verify": "", "config": "",
            "release_id": release_id,
            "distribution": "engine_manifest" if hasattr(selected, "manifest_verified") else "signed_bootstrap",
            "approval_source": "verified_release_metadata" if commands else None,
            "valid_until": selected.valid_until if commands else None,
            "smtp_verified": False,
        }
    if server == "rspamd":
        return {"supported": True, "title": "Rspamd / other MTA",
                "description": "Use the adapter documentation for manual Rspamd integration outside Mailcow. Never substitute a moving branch for a release.",
                "commands": "", "config": "", "verify": ""}
    if server == "stalwart":
        return {"supported": True, "title": "Stalwart",
                "description": "Configure the Stalwart DATA-stage hook using its Bearer token and the OpenSigWeave HTTPS URL described in docs/ADAPTERS.md. No Rspamd changes required.",
                "commands": "", "config": "", "verify": ""}
    return {"supported": False, "title": "Other mail server",
            "description": "Choose a supported adapter against the HTTPS engine API; see docs/ADAPTERS.md.",
            "commands": "", "config": "", "verify": ""}


def _selected_adapter_release(row, *, allow_network: bool):
    stored = row.adapter_bootstrap if row is not None else None
    try:
        settings = host_settings(stored).without_release()
    except ValueError:
        settings = BootstrapSettings()
    reported = row.adapter_status_report if row is not None else None
    now = int(datetime.now(timezone.utc).timestamp())
    if row is None or row.mail_server != "mailcow_rspamd":
        return settings, None, summarize_adapter_status(reported, settings.model_dump(), now=now)
    profile = current_host_profile(reported, settings.root, now=now)
    selection = resolve_release(detected=profile, allow_network=allow_network)
    effective = selection.effective_settings(settings.model_dump())
    summary = summarize_adapter_status(reported, effective.model_dump(), now=now,
        selected_manifest=selection.manifest_sha256 or None,
        selected_revision=selection.source_commit or None)
    return settings, selection, summary


def legacy_configuration(row, *, allow_network=True) -> dict:
    import main
    result = main._public_system_settings(row)
    settings, selection, summary = _selected_adapter_release(row, allow_network=allow_network)
    result["bootstrap"] = settings.model_dump()
    result["release_selection"] = selection.public() if selection is not None else None
    instructions = adapter_instructions(result["mail_server"], result["engine_url"],
        result["failure_policy"], bootstrap=settings.model_dump(), selection=selection)
    # A fresh host report can block an unsafe offered command. Local preflight
    # remains authoritative even if the Engine has no current report.
    blocked = {
        "host_conflict": "Review conflicting installations and credentials before resetting the host binding.",
        "invalid_evidence": "Review the invalid host report and reset the binding after checking the host.",
        "approved_release_older": "The reported installation is newer. Do not downgrade. Wait for a compatible update.",
        "publisher_mismatch": "Publisher mismatch. Verify signed key rotation on the host.",
        "local_review_required": "Check host integrity with sudo osw-adapter verify before updating.",
    }
    if not settings.switch_channel:
        blocked["channel_mismatch"] = "Review the installed channel before explicitly allowing a channel switch."
    reason = blocked.get(summary["status"]) or blocked.get(summary["update_status"])
    if result.get("review_fields"):
        reason = "Review and save the invalid stored address fields before continuing."
    if reason:
        instructions.update(commands="", approval_source=None, valid_until=None, description=reason)
    result["instructions"] = instructions
    result["host_report"] = summary
    try:
        desired = main._desired_mailcow_config(row)
    except (ValueError, TypeError, AttributeError):
        desired = None
    result["desired_config_revision"] = desired["config_revision"] if desired else None
    result["applied_config_revision"] = summary.get("applied_config_revision")
    return result

