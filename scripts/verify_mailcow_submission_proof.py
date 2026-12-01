#!/usr/bin/env python3
"""Read-only deployment gate for independent OpenSigWeave SMTP Submission proof.

This verifies wiring and host-side files, not SMTP acceptance. It never outputs
API keys, proof secrets, endpoint credentials, or message content. Run on the
Mailcow host in an isolated staging deployment.
"""
from __future__ import annotations

import argparse
import json
import hashlib
import os
from pathlib import Path
from urllib.parse import urlsplit
import re
import shlex
import stat
import sys

if __package__:
    from . import audit_mailcow_submission as audit
else:
    import audit_mailcow_submission as audit

REQUIRED_POLICY_FORMAT = "opensigweave-domain-policy-v2"
PROOF_MODULE = "opensigweave-submission-milter"
RECEIPT_SETTINGS = ("submission_receipt_url", "submission_receipt_key")


def safe_rspamd_settings(raw: str) -> dict[str, bool]:
    """Validate only one OpenSigWeave UCL block; never expose its values."""
    expected = ("failure_policy", "domain_policy_file", *RECEIPT_SETTINGS)
    missing = {key: False for key in expected}
    starts = list(re.finditer(r"(?m)^[ \\t]*opensigweave[ \\t]*\\{[ \\t]*(?:#.*)?$", raw))
    if len(starts) != 1:
        return missing
    tail = raw[starts[0].end():]
    closing = re.search(r"(?m)^[ \\t]*\\}[ \\t]*;?[ \\t]*(?:#.*)?$", tail)
    if closing is None:
        return missing
    stanza = tail[:closing.start()]
    if "{" in stanza or "}" in stanza:
        return missing
    out: dict[str, bool] = {}
    for key in expected:
        assigned = re.findall(r"(?m)^\s*" + re.escape(key) + r"\s*=\s*([^;\r\n]+);", raw)
        if len(assigned) != 1:
            out[key] = False
            continue
        try:
            value = json.loads(assigned[0].strip())
        except (ValueError, TypeError):
            out[key] = False
            continue
        if key == "failure_policy":
            out[key] = value == "enabled"
        elif key == "domain_policy_file":
            out[key] = value == "/etc/rspamd/local.d/opensigweave-policy/policy.json"
        elif key == "submission_receipt_key":
            out[key] = (isinstance(value, str) and len(value) >= 32
                        and all(33 <= ord(char) <= 126 for char in value))
        else:
            if not isinstance(value, str):
                out[key] = False
                continue
            try:
                url = urlsplit(value)
            except ValueError:
                out[key] = False
                continue
            out[key] = (url.scheme in ("http", "https")
                        and bool(url.hostname)
                        and url.hostname not in ("localhost", "127.0.0.1", "::1")
                        and url.path == "/receipt"
                        and not url.username and not url.password and not url.query
                        and not url.fragment)
    return out


def inspect_policy(path: Path) -> tuple[bool, str]:
    try:
        # Refuse symlinks and writable by group/others: the local digest is
        # only an integrity identifier, not authentication.
        if path.is_symlink():
            return False, "Domain policy snapshot is a symbolic link"
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                    or meta.st_mode & 0o022 or meta.st_size > 1024 * 1024):
                return False, "Domain policy ownership, permissions or size unsafe"
            with os.fdopen(fd, "rb", closefd=False) as handle:
                raw = handle.read(1024 * 1024 + 1)
        finally:
            os.close(fd)
        def unique_pairs(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("duplicate key")
                obj[key] = value
            return obj
        snapshot = json.loads(raw, object_pairs_hook=unique_pairs)
        if not isinstance(snapshot, dict) or snapshot.get("format") != REQUIRED_POLICY_FORMAT:
            return False, "Trusted v2 policy snapshot unavailable"
        domains = snapshot.get("domains")
        if not isinstance(domains, dict) or not isinstance(snapshot.get("policy_version"), str):
            return False, "Malformed v2 domain policy snapshot"
        if (len(domains) > 10000
                or any(not isinstance(key, str)
                       or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                                           r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", key)
                       or not isinstance(value, bool)
                       for key, value in domains.items())):
            return False, "Domain policy contains invalid entries"
        canonical = json.dumps(domains, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        version = hashlib.sha256(canonical.encode("ascii")).hexdigest()
        if version != snapshot["policy_version"]:
            return False, "Domain policy snapshot integrity mismatch"
        return True, "Protected v2 domain policy snapshot present"
    except (OSError, ValueError, UnicodeError, TypeError):
        return False, "Domain policy snapshot unavailable or invalid"


def inspect_config(conf: Path) -> list[tuple[str, str]]:
    if conf.is_symlink():
        return [("FAIL", "Rspamd local configuration is a symbolic link")]
    try:
        raw = conf.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return [("FAIL", "Rspamd local configuration not readable")]
    assigned = safe_rspamd_settings(raw)
    checks = [
        ("FAIL" if not assigned["failure_policy"] else "PASS",
         "Global OpenSigWeave Failure Policy is Enabled" if assigned["failure_policy"]
         else "Failure Policy is missing/ambiguous/not Enabled"),
        ("PASS" if assigned["domain_policy_file"] else "FAIL",
         "Offline domain policy configured" if assigned["domain_policy_file"]
         else "Offline domain policy configuration missing"),
    ]
    for setting in RECEIPT_SETTINGS:
        checks.append(("PASS" if assigned[setting] else "FAIL",
                       f"{setting}: {'configured' if assigned[setting] else 'missing'}"))
    return checks


def inspect(mailcow_root: Path, postconf_command: str,
            *, independent_milter: str = PROOF_MODULE) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    root = mailcow_root.resolve()
    try:
        args = shlex.split(postconf_command)
        if not args:
            raise ValueError("Missing postconf command")
        main = audit.read_postconf(args, "-n")
        services = audit.read_postconf(args, "-M")
        overrides = audit.read_postconf(args, "-P")
    except (RuntimeError, ValueError) as exc:
        return [("FAIL", f"Postfix inspection unavailable ({type(exc).__name__})")]
    findings.extend(audit.audit(main, services, overrides,
                               milter_hint="rspamd",
                               independent_milter_hint=independent_milter))
    conf = root / "data/conf/rspamd/rspamd.conf.local"
    findings.extend(inspect_config(conf))
    ok, detail = inspect_policy(root / "data/conf/rspamd/local.d/opensigweave-policy/policy.json")
    findings.append(("PASS" if ok else "FAIL", detail))
    findings.append(("INFO", "Configuration checks only: real authenticated SMTP DATA/EOM "
                     "and missing-both-modules 451 tests still required"))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mailcow-root", type=Path, required=True)
    parser.add_argument("--postconf-command",
                        default="docker compose exec -T postfix-mailcow postconf")
    parser.add_argument("--independent-milter", default=PROOF_MODULE,
                        help="Expected Postfix-facing proof Milter endpoint name")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not args.mailcow_root.is_dir() or not args.independent_milter.strip():
        parser.error("Provide a valid Mailcow root and independent Milter identifier")
    findings = inspect(args.mailcow_root, args.postconf_command,
                       independent_milter=args.independent_milter)
    if args.json:
        print(json.dumps({"findings": [{"level": level, "message": message}
                                       for level, message in findings],
                          "ready_for_live_test": not any(level == "FAIL" for level, _ in findings)},
                         sort_keys=True))
    else:
        for level, message in findings:
            print(f"[{level}] {message}")
    return 1 if any(level == "FAIL" for level, _ in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
