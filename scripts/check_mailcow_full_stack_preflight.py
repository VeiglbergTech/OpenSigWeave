#!/usr/bin/env python3
"""Read-only, no-secret, no-traffic Mailcow independent Milter deployment preflight.

A PASS is a prerequisite for implementing/activating the managed full-stack
installer, not permission to deploy or proof of SMTP acceptance. Only supports
explicit RFC1918 host-side Docker bridge IPv4 addresses.
"""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

try:
    from . import audit_mailcow_submission as audit
    from . import plan_mailcow_submission_milter as planner
    from . import render_mailcow_submission_master as renderer
    from . import mailcow_setup as setup
except ImportError:
    import audit_mailcow_submission as audit
    import plan_mailcow_submission_milter as planner
    import render_mailcow_submission_master as renderer
    import mailcow_setup as setup

ASSETS = (
    "scripts/mailcow_setup.py",
    "scripts/mailcow_full_stack.py",
    "scripts/mailcow_rollback_entrypoint.py",
    "scripts/mailcow_recovery.py",
    "scripts/mailcow_service_units.py",
    "scripts/opensigweave_submission_gate.py",
    "scripts/opensigweave_submission_milter.py",
    "scripts/opensigweave_receipt_secret.py",
    "scripts/plan_mailcow_submission_milter.py",
    "scripts/render_mailcow_submission_master.py",
    "scripts/audit_mailcow_submission.py",
    "scripts/sync_domain_policy.py",
    "rspamd/opensigweave.lua",
    "rspamd/opensigweave_mime.lua",
    "rspamd/opensigweave_cid.lua",
    "rspamd/opensigweave_domain_policy.lua",
)
BRIDGES = tuple(ipaddress.ip_network(cidr) for cidr in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def bridge_address(ip: str, interfaces: list[dict]) -> None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError("Bridge address must be a literal IPv4 address") from exc
    if not isinstance(addr, ipaddress.IPv4Address) or not any(addr in net for net in BRIDGES):
        raise ValueError("Bridge address must be a private RFC1918 IPv4 address")
    for iface in interfaces:
        ifname = iface.get("ifname", "")
        if not (ifname.startswith(("br-", "docker0", "br-mailcow"))):
            continue
        for info in iface.get("addr_info", []):
            if info.get("family") == "inet" and info.get("local") == ip:
                return
    raise ValueError("Address is not assigned to a Docker bridge interface on this host")


def inspect(root: Path, source: Path, bridge_ip: str,
            *, postconf=None, interfaces=None, has_milter=None) -> dict:
    findings = []
    def fail(detail):
        findings.append({"status": "FAIL", "check": detail})
    def passed(detail):
        findings.append({"status": "PASS", "check": detail})
    try:
        if not root.is_dir() or root.is_symlink():
            raise ValueError("Mailcow directory missing or symlinked")
        if not ((root / "docker-compose.yml").is_file() or
                (root / "compose.yaml").is_file()):
            raise ValueError("Mailcow Compose file missing")
        if not (root / "data/conf/rspamd").is_dir():
            raise ValueError("Mailcow Rspamd directory missing")
        if not (root / "data/conf/postfix/master.cf").is_file():
            raise ValueError("Persisted Postfix master.cf missing")
        passed("Mailcow host configuration files located")
    except (OSError, ValueError):
        fail("Mailcow host layout incomplete or unsafe")
    missing = [asset for asset in ASSETS if
               not (source / asset).is_file() or (source / asset).is_symlink()]
    if missing:
        fail("Verified source lacks required integration assets")
    else:
        passed("All independent proof and recovery source files present")
    try:
        found = interfaces
        if found is None:
            result = subprocess.run(["ip", "-j", "-4", "address", "show"],
                                    check=True, capture_output=True, text=True, timeout=10)
            found = json.loads(result.stdout)
        bridge_address(bridge_ip, found)
        passed("Private host Docker bridge address verified")
    except (OSError, ValueError, subprocess.SubprocessError, TypeError):
        fail("Private Docker bridge binding cannot be verified")
    enabled_milter = importlib.util.find_spec("Milter") is not None if has_milter is None else has_milter
    if enabled_milter:
        passed("Host Python libmilter binding available")
    else:
        fail("Host PyMilter/libmilter dependency unavailable")
    if not setup.STATE.exists():
        fail("Full-stack integration requires an existing managed Stage-A installation")
    else:
        try:
            stage_a = setup.load_state()
            if (not stage_a or stage_a.get("root") != str(root)
                    or stage_a.get("full_install_id")
                    or stage_a.get("failure_policy") != "enabled"):
                raise ValueError("No matching Enabled Stage-A installation")
            setup._require_legacy_backup(stage_a)
            passed("Existing Enabled Stage-A state matches the Mailcow root")
        except (ValueError, OSError, UnicodeError, TypeError):
            fail("Existing managed adapter state is unsafe or incompatible")
    if any(path.exists() or path.is_symlink() for path in
           (Path("/etc/opensigweave-mailcow/full-rollback-manifest.json"),
            Path("/opt/opensigweave/rollback.py"),
            Path("/etc/systemd/system/opensigweave-mailcow-gate.service"),
            Path("/etc/systemd/system/opensigweave-mailcow-milter.service"))):
        fail("Pre-existing independent proof/recovery files require manual review")
    else:
        passed("No conflicting proof-service or rollback entrypoint detected")
    try:
        if postconf is None:
            cmd = ["docker", "compose", "exec", "-T", "postfix-mailcow", "postconf"]
            def postconf(flag):
                return audit.read_postconf(cmd, flag)
        main = postconf("-n")
        services = postconf("-M")
        overrides = postconf("-P")
        plan = planner.proposed_changes(
            main, services, overrides,
            proof_endpoint=f"inet:{bridge_ip}:10045")
        if not plan["ready_for_manual_review"]:
            raise ValueError("Unsafe effective Postfix listener policy")
        old_master = (root / "data/conf/postfix/master.cf").read_text(encoding="utf-8")
        new_master = renderer.render_master_cf(old_master, plan)
        if old_master == new_master:
            passed("Submission-only Postfix Milter overrides already match expected plan")
        else:
            passed("Submission-only Postfix Milter overrides can be rendered without touching inbound")
    except (OSError, RuntimeError, ValueError, UnicodeError):
        fail("Postfix Submission plan or master.cf renderer cannot validate configuration")
    return {
        "preflight_passed": bool(findings) and not any(row["status"] == "FAIL" for row in findings),
        "integration_installed": False, "smtp_acceptance_tested": False,
        "findings": findings,
        "notice": ("Read-only only: does not install services, change Postfix/Rspamd "
                   "or prove final SMTP 451. Full-stack rollback must be completed "
                   "before Release 2 activation."),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mailcow-root", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--bridge-ip", required=True)
    args = parser.parse_args(argv)
    result = inspect(args.mailcow_root.resolve(strict=False),
                     args.source.resolve(strict=False), args.bridge_ip)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["preflight_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
