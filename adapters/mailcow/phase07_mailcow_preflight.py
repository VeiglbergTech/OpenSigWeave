#!/usr/bin/env python3
"""Read-only, fail-closed Mailcow capacity preflight for an ISOLATED staging host.

No SMTP, configuration mutation, restart, delivery, DKIM verification or load
test occurs here. A PASS only authorizes the NEXT manual staging test step.
Commands are fixed argv with bounded output; secrets/config contents never
appear in the structured report or user-visible error messages.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

if __package__:
    from .check_mailcow_modules import parse_modules
else:
    from check_mailcow_modules import parse_modules

MIB = 1048576
COMMIT = re.compile(r"[a-f0-9]{40}\Z")
BEGIN = "# BEGIN OpenSigWeave managed Mailcow adapter"
END = "# END OpenSigWeave managed Mailcow adapter"
ALLOWED_SIZE_KEYS = ("max_message_size_mib", "max_output_size_mib")
MAX_READ_BYTES = 1024 * 1024
REQUIRED_ADAPTER_FILES = {
    "rspamd/opensigweave.lua": "plugins.d/opensigweave.lua",
    "rspamd/opensigweave_mime.lua": "lua/opensigweave_mime.lua",
    "rspamd/opensigweave_cid.lua": "lua/opensigweave_cid.lua",
    "rspamd/opensigweave_domain_policy.lua": "lua/opensigweave_domain_policy.lua",
}
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
RSPAMD_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9][A-Za-z0-9.-]*)?\Z")
REVIEWED_RSPAMD_VERSION = re.compile(r"4\.2\.3(?:[-+][A-Za-z0-9.-]+)?\Z")


def checked_digest(path: Path) -> str:
    """SHA-256 of a pinned regular module file; reject symlinks and oversized files."""
    if path.is_symlink():
        raise ValueError("adapter file symlink")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_READ_BYTES:
            raise ValueError("adapter file type or size invalid")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                block = handle.read(64 * 1024)
                if not block:
                    break
                digest.update(block)
        return digest.hexdigest()
    finally:
        os.close(fd)


def verify_managed_modules(root: Path, expected: dict) -> bool:
    if not isinstance(expected, dict) or set(expected) != set(REQUIRED_ADAPTER_FILES):
        return False
    for source, target in REQUIRED_ADAPTER_FILES.items():
        wanted = expected.get(source)
        if not isinstance(wanted, str) or not SHA256.fullmatch(wanted):
            return False
        actual = checked_digest(root / "data/conf/rspamd" / target)
        if actual != wanted:
            return False
    return True


def checked_text(path: Path, *, private: bool = False) -> str:
    """Refuse symlinks, non-files, excessive file size and weak secret-state mode."""
    if path.is_symlink():
        raise ValueError("unsafe symlink")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_READ_BYTES:
            raise ValueError("unsafe file type or size")
        if private and meta.st_mode & 0o077:
            raise ValueError("weak state file permissions")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(MAX_READ_BYTES + 1).decode("utf-8", "strict")
    finally:
        os.close(fd)


def managed_limits(text: str) -> tuple[int, int]:
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise ValueError("missing or duplicate managed markers")
    body = text.split(BEGIN, 1)[1].split(END, 1)[0]
    if len(re.findall(r"(?m)^\s*opensigweave\s*\{\s*$", body)) != 1:
        raise ValueError("managed module not unique")
    if len(re.findall(r"(?m)^\s*\}\s*;?\s*$", body)) != 1:
        raise ValueError("managed module not closed")
    sizes = {}
    for key in ALLOWED_SIZE_KEYS:
        matches = re.findall(r"(?m)^\s*" + key + r"\s*=\s*([0-9]+)\s*;\s*$", body)
        if len(matches) > 1:
            raise ValueError("duplicate size setting")
        if re.search(r"(?m)^\s*" + key + r"\s*=", body) and len(matches) != 1:
            raise ValueError("unparseable size setting")
        sizes[key] = int(matches[0]) if matches else 50
    incoming, outgoing = (sizes[key] for key in ALLOWED_SIZE_KEYS)
    if not (1 <= incoming <= 100 and incoming <= outgoing <= 125):
        raise ValueError("invalid configured capacity bounds")
    return incoming, outgoing


def checked_revision(text: str, expected_commit: str, root: Path) -> dict:
    obj = json.loads(text)
    if (not isinstance(obj, dict) or obj.get("revision") != expected_commit
            or obj.get("root") != str(root.resolve())):
        raise ValueError("managed revision mismatch")
    settings = obj.get("adapter_settings") or {}
    if not isinstance(settings, dict):
        raise ValueError("state adapter settings not an object")
    if ("max_message_size_mib" in settings) != ("max_output_size_mib" in settings):
        raise ValueError("incomplete managed size state")
    sizes = (settings.get("max_message_size_mib", 50),
             settings.get("max_output_size_mib", 50))
    if (any(type(x) is not int for x in sizes)
            or not (1 <= sizes[0] <= 100 and sizes[0] <= sizes[1] <= 125)):
        raise ValueError("invalid managed size state")
    return {"size_policy": sizes, "files": obj.get("files")}


def command(args: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                          timeout=25, check=False)


def inspect(root: Path, state_path: Path, expected_commit: str,
            expected_input_mib: int, expected_output_mib: int,
            runner=command) -> tuple[int, dict]:
    """Strictly read-only preflight, with replaceable docker runner for tests."""
    checks = {
        "managed_revision": False,
        "managed_file_hashes": False,
        "size_configuration_matches_state": False,
        "rspamd_configtest": False,
        "rspamd_plugin_enabled": False,
        "rspamd_runtime_capabilities": False,
        "postfix_submission_milter": False,
        "postfix_output_size": False,
        "rspamd_version_observed": False,
    }
    version = None
    def report() -> tuple[int, dict]:
        passed = all(checks.values())
        return (0 if passed else 1), {
            "schema": 1,
            "result": "READY_FOR_MANUAL_STAGING_TEST_ONLY" if passed else "BLOCKED",
            "checks": checks,
            "rspamd_version": version,
            "rspamd_compatibility_warning": (
                f"Rspamd {version} is outside the source-reviewed baseline; runtime capability checks passed"
                if passed and not REVIEWED_RSPAMD_VERSION.fullmatch(version) else None),
            "input_mib": expected_input_mib,
            "output_mib": expected_output_mib,
            "native_smtp_tested": False,
            "recipient_dkim_verified": False,
            "production_approved": False,
        }

    if (not COMMIT.fullmatch(expected_commit)
            or type(expected_input_mib) is not int
            or type(expected_output_mib) is not int
            or not (1 <= expected_input_mib <= 100
                    and expected_input_mib <= expected_output_mib <= 125)):
        return report()
    if not root.is_dir() or not (
            (root / "docker-compose.yml").is_file() or
            (root / "compose.yaml").is_file()):
        return report()
    try:
        state = checked_revision(checked_text(state_path, private=True),
                                 expected_commit, root)
        checks["managed_revision"] = True
        checks["managed_file_hashes"] = verify_managed_modules(root, state["files"])
        if not checks["managed_file_hashes"]:
            return report()
        config = checked_text(root / "data/conf/rspamd/rspamd.conf.local")
        sizes = managed_limits(config)
        checks["size_configuration_matches_state"] = (
            tuple(state["size_policy"]) == sizes
            and sizes == (expected_input_mib, expected_output_mib))
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError):
        return report()
    if not checks["size_configuration_matches_state"]:
        return report()

    prefix = ["docker", "compose", "exec", "-T"]
    operations = {
        "configtest": prefix + ["rspamd-mailcow", "rspamadm", "configtest"],
        "modules": prefix + ["rspamd-mailcow", "rspamadm", "configdump", "-m"],
        "version": prefix + ["rspamd-mailcow", "rspamd", "-v"],
        "milters": prefix + ["postfix-mailcow", "postconf", "-h", "smtpd_milters"],
        "message_size": prefix + ["postfix-mailcow", "postconf", "-h", "message_size_limit"],
    }
    outputs = {}
    try:
        for name, argv in operations.items():
            result = runner(argv, str(root))
            outputs[name] = result if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return report()
    checks["rspamd_configtest"] = outputs["configtest"] is not None
    if outputs["modules"] is not None:
        parsed = parse_modules(
            outputs["modules"].stdout + "\n" + outputs["modules"].stderr)
        if parsed is not None:
            enabled, failed = parsed
            checks["rspamd_plugin_enabled"] = (
                "opensigweave" in enabled and "opensigweave" not in failed)
    checks["rspamd_runtime_capabilities"] = (
        checks["rspamd_configtest"] and checks["rspamd_plugin_enabled"])
    if outputs["milters"] is not None:
        # Only a coarse guard; service-specific authenticated listener auditing
        # and independent submission Milter fallback remain separate gates.
        checks["postfix_submission_milter"] = (
            "rspamd" in outputs["milters"].stdout.casefold())
    if outputs["message_size"] is not None:
        value = outputs["message_size"].stdout.strip()
        if re.fullmatch(r"[1-9][0-9]{0,15}", value):
            # The output must fit after the signature/CID rewrite. Bytes, not
            # decimal MB; Postfix's overhead must be validated in native tests.
            checks["postfix_output_size"] = (
                int(value) >= expected_output_mib * MIB)
    if outputs["version"] is not None:
        version_output = (outputs["version"].stdout + "\n"
                          + outputs["version"].stderr)
        match = re.search(r"(?im)^\s*rspamd(?:\s+daemon)?(?:\s+version)?\s+([^\s]+)\s*$",
                          version_output)
        if match and RSPAMD_VERSION.fullmatch(match.group(1)):
            version = match.group(1)
            checks["rspamd_version_observed"] = True
    return report()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mailcow-root", type=Path, required=True)
    p.add_argument("--state-file", type=Path,
                   default=Path("/etc/opensigweave-mailcow/install-state.json"))
    p.add_argument("--expected-commit", required=True)
    p.add_argument("--input-mib", type=int, default=100)
    p.add_argument("--output-mib", type=int, default=120)
    p.add_argument("--confirm-isolated-stage", action="store_true", required=True,
                   help="Acknowledges this host is a disposable staging Mailcow")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    status, result = inspect(args.mailcow_root, args.state_file,
                             args.expected_commit, args.input_mib, args.output_mib)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(result["result"])
        for name, value in result["checks"].items():
            print(f"  {name}: {'PASS' if value else 'BLOCKED'}")
        print("No SMTP sent, DKIM checked or production authorization issued.")
    return status


if __name__ == "__main__":
    sys.exit(main())
