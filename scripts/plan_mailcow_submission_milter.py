#!/usr/bin/env python3
"""Read-only plan for attaching a proof Milter to Mailcow SMTP Submission.

No configuration is edited, no SMTP traffic is sent, and no secret is needed.
Postfix service overrides must be applied and verified separately on an
isolated test host. Not a substitute for live end-of-message acceptance.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys

try:
    from . import audit_mailcow_submission as audit
except ImportError:
    import audit_mailcow_submission as audit

PROOF_ENDPOINT = re.compile(r"inet:[a-zA-Z0-9][a-zA-Z0-9._-]*:[0-9]{2,5}\Z")
MARKER = "OPENSIGWEAVE_SUBMISSION"


def _endpoints(setting: str | None) -> list[str] | None:
    if setting is None or "$" in setting:
        return None
    parts = [piece.strip() for piece in setting.split(",")]
    if not parts or any(not part or any(char.isspace() for char in part) for part in parts):
        return None
    return parts


def proposed_changes(main_text: str, services_text: str, overrides_text: str,
                     *, expected_rspamd: str = "inet:rspamd:9900",
                     proof_endpoint: str = "inet:opensigweave-submission-milter:10045") -> dict:
    """Return a reviewable, non-executable plan or explicit safety blockers."""
    if not PROOF_ENDPOINT.fullmatch(proof_endpoint):
        raise ValueError("Invalid proof endpoint: expected inet:hostname:port")
    if not PROOF_ENDPOINT.fullmatch(expected_rspamd):
        raise ValueError("Invalid Rspamd Milter endpoint")

    main = audit.parse_settings(main_text)
    overrides = audit.parse_settings(overrides_text)
    services = audit.parse_services(services_text)
    listeners = [name for name in audit.SUBMISSION_SERVICES if f"{name}/inet" in services]
    failures = []
    changes = []
    if not listeners:
        failures.append("No recognized SMTP Submission listeners found")

    # A globally configured proof Milter would also reach unauthenticated
    # port 25 (including the smtp/pass handler after postscreen).
    global_milters = _endpoints(main.get("smtpd_milters"))
    if global_milters is None:
        failures.append("Global smtpd_milters is absent, invalid or dynamic")
    elif proof_endpoint.casefold() in [item.casefold() for item in global_milters]:
        failures.append("Independent proof Milter must not be in global smtpd_milters")

    for inbound in ("smtp/inet", "smtp/pass", "10025/inet"):
        if inbound not in services:
            continue
        service, kind = inbound.split("/", 1)
        raw = overrides.get(f"{service}/{kind}/smtpd_milters", main.get("smtpd_milters", ""))
        present = _endpoints(raw)
        if present is None or proof_endpoint.casefold() in [item.casefold() for item in present]:
            failures.append(f"Inbound {inbound} has unsafe, unknown or proof Milter configuration")

    for name in listeners:
        current = audit.effective_setting(main, overrides, name, "smtpd_milters")
        endpoints = _endpoints(current)
        if endpoints is None:
            failures.append(f"{name}: missing, unresolved or invalid smtpd_milters")
            continue
        lower = [item.casefold() for item in endpoints]
        rspamd = expected_rspamd.casefold()
        proof = proof_endpoint.casefold()
        if lower.count(rspamd) != 1:
            failures.append(f"{name}: expected Rspamd endpoint must occur exactly once")
            continue
        if lower.count(proof) > 1:
            failures.append(f"{name}: duplicate independent proof Milter")
            continue
        if proof in lower and lower[-1] != proof:
            failures.append(f"{name}: existing proof Milter is not last in chain")
            continue
        current_marker = audit.effective_setting(main, overrides, name,
                                                  "milter_macro_daemon_name")
        if current_marker and current_marker != MARKER:
            failures.append(f"{name}: nonstandard daemon name marker requires review")
            continue
        target_milters = endpoints if proof in lower else endpoints + [proof_endpoint]
        current_action = audit.effective_setting(main, overrides, name,
                                                  "milter_default_action") or ""
        changes.append({
            "service": name, "type": "inet",
            "current_milters": ",".join(endpoints),
            "required_milters": ",".join(target_milters),
            "current_milter_default_action": current_action,
            "required_milter_default_action": "tempfail",
            "current_daemon_marker": current_marker or "",
            "required_daemon_marker": MARKER,
        })

    # The plan is deliberately ALL-OR-NOTHING. An incomplete list could
    # accidentally leave one authenticated client path unsigned.
    return {
        "ready_for_manual_review": not failures,
        "change_is_applied": False,
        "submission_services_detected": listeners,
        "proposed_service_overrides": changes if not failures else [],
        "blockers": failures,
        "notice": ("Read-only plan, NOT an applied configuration. "
                   "Back up master.cf, preserve all original overrides, configure "
                   "Submission only, validate with postconf/postfix check and "
                   "prove real SMTP 451 before relying on enforcement."),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postconf-command",
                        default="docker compose exec -T postfix-mailcow postconf",
                        help="Base postconf command, executed with -n/-M/-P")
    parser.add_argument("--expected-rspamd", default="inet:rspamd:9900")
    parser.add_argument("--proof-milter",
                        default="inet:opensigweave-submission-milter:10045")
    args = parser.parse_args(argv)
    try:
        base = shlex.split(args.postconf_command)
        if not base:
            raise ValueError("Missing postconf command")
        main_cf = audit.read_postconf(base, "-n")
        master_cf = audit.read_postconf(base, "-M")
        overrides = audit.read_postconf(base, "-P")
        result = proposed_changes(main_cf, master_cf, overrides,
                                  expected_rspamd=args.expected_rspamd,
                                  proof_endpoint=args.proof_milter)
    except (ValueError, RuntimeError) as exc:
        # Never output postconf stderr or arbitrary configuration values.
        print(json.dumps({"ready_for_manual_review": False,
                          "change_is_applied": False,
                          "blockers": [f"Inspection failed ({type(exc).__name__})"]}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ready_for_manual_review"] else 1


if __name__ == "__main__":
    sys.exit(main())
