#!/usr/bin/env python3
"""Surgical, fail-closed Postfix master.cf renderer for managed Mailcow Submission.

This module does NOT write files. Consume only a successful, read-only
plan_mailcow_submission_milter.proposed_changes() result. It never changes
inbound SMTP or global main.cf settings and refuses ambiguous master.cf syntax.
The caller must validate Postfix before activating its rendered bytes.
"""
from __future__ import annotations

import re

try:
    from . import audit_mailcow_submission as audit
except ImportError:
    import audit_mailcow_submission as audit

MANAGED = ("smtpd_milters", "milter_default_action", "milter_macro_daemon_name")
OPTION = re.compile(r"^([ \t]+)-o[ \t]+([a-z][a-z0-9_]*)=(\S+)[ \t]*(\n?)$")
SERVICE = re.compile(r"^([^\s#]+)[ \t]+(inet|pass|unix|fifo)[ \t]+")
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.,:@/\[\]$-]+$")


def render_master_cf(source: str, plan: dict) -> str:
    """Return master.cf with exactly three controlled overrides per listener.

    Every managed value is computed by the already validated Postfix planner.
    Any ambiguous inline -o setting, duplicate name, missing listener, or
    structural mismatch fails without returning a partial configuration.
    """
    if ("\r" in source or not source.endswith("\n")
            or not isinstance(plan, dict)
            or plan.get("ready_for_manual_review") is not True
            or plan.get("blockers")):
        raise ValueError("Missing safe Postfix plan or unsupported master.cf encoding")
    changes = plan.get("proposed_service_overrides")
    if not isinstance(changes, list) or not changes:
        raise ValueError("No authenticated Submission listeners in plan")
    expected = {}
    for entry in changes:
        if not isinstance(entry, dict) or entry.get("type") != "inet":
            raise ValueError("Invalid service description")
        name = entry.get("service")
        if name not in audit.SUBMISSION_SERVICES or name in expected:
            raise ValueError("Unknown or duplicate authenticated listener")
        required = {
            "smtpd_milters": entry.get("required_milters"),
            "milter_default_action": entry.get("required_milter_default_action"),
            "milter_macro_daemon_name": entry.get("required_daemon_marker"),
        }
        if any(not isinstance(value, str) or not SAFE_VALUE.fullmatch(value)
               for value in required.values()):
            raise ValueError("Unsafe generated Postfix override")
        if (required["milter_default_action"] != "tempfail"
                or required["milter_macro_daemon_name"] != "OPENSIGWEAVE_SUBMISSION"
                or not required["smtpd_milters"].split(",")[-1].startswith("inet:")):
            raise ValueError("Postfix plan does not enforce the independent Milter")
        expected[name] = required

    lines = source.splitlines(keepends=True)
    offsets = []
    for index, line in enumerate(lines):
        match = SERVICE.match(line)
        if match:
            offsets.append((index, match.group(1), match.group(2)))
        elif (line.strip() and not line.startswith(("#", " ", "\t"))):
            # A syntactically unusual master.cf directive is not safe to edit.
            raise ValueError("Unrecognized Postfix master service line")
    offsets.append((len(lines), None, None))
    found = set()
    output = []
    previous_end = 0

    for offset, (start, name, kind) in enumerate(offsets[:-1]):
        end = offsets[offset + 1][0]
        output.extend(lines[previous_end:start])
        block = lines[start:end]
        previous_end = end
        if name not in expected or kind != "inet":
            output.extend(block)
            continue
        if name in found:
            raise ValueError("Duplicate Postfix Submission service declaration")
        found.add(name)
        header = block[0].strip().split()
        if len(header) < 8 or header[7] != "smtpd" or "-o" in header[8:]:
            raise ValueError("Unexpected inline or non-smtpd service configuration")
        seen = set()
        updated = [block[0]]
        for line in block[1:]:
            opt = OPTION.fullmatch(line)
            if opt and opt.group(2) in MANAGED:
                option = opt.group(2)
                if option in seen:
                    raise ValueError("Duplicate Submission override")
                seen.add(option)
                # Retain exact indentation and line ending, but replace only
                # this specifically owned, reviewed key.
                updated.append(f"{opt.group(1)}-o {option}={expected[name][option]}\n")
            else:
                if ("-o" in line and any(k + "=" in line for k in MANAGED)
                        or line.lstrip().startswith("-o") and not opt):
                    raise ValueError("Ambiguous Postfix override syntax")
                updated.append(line)
        for setting in MANAGED:
            if setting not in seen:
                updated.append(f"    -o {setting}={expected[name][setting]}\n")
        output.extend(updated)

    output.extend(lines[previous_end:])
    if set(expected) != found:
        raise ValueError("Not every planned authenticated Submission service exists in master.cf")
    result = "".join(output)
    if result == source:
        return result
    for name in expected:
        # A basic structural postcondition is necessary but never substitutes
        # for running postconf -P and postfix check on the real host.
        if f"-o smtpd_milters={expected[name]['smtpd_milters']}" not in result:
            raise ValueError("Failed to render complete Postfix override set")
    return result
