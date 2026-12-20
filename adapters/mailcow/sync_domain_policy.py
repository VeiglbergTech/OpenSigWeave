#!/usr/bin/env python3
"""Authenticated, atomic mailserver-local domain policy synchronization.

Install on the Mailcow HOST under a root-managed timer/cron (no daemon or
Docker socket). The policy digest is an identifier, not source authentication:
TLS, the Engine key and root-owned local files are the trust boundary.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

FORMAT = "opensigweave-domain-policy-v2"
LEGACY_FORMAT = "opensigweave-domain-policy-v1"
MAX_BYTES = 65536
LEGACY_VALID_SECONDS = 86400
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
VERSION = re.compile(r"[a-f0-9]{64}\Z")


class PendingPolicyError(ValueError):
    """Expected policy version has not yet been confirmed by the mailserver."""


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON policy field")
        result[key] = value
    return result


def policy_version(domains: dict) -> str:
    data = json.dumps(domains, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def validate_snapshot(data: object, *, now: int | None = None, fresh: bool = False,
                      allow_legacy: bool = False) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Malformed policy envelope")
    current = int(time.time()) if now is None else int(now)
    fmt = data.get("format")
    if fmt == FORMAT:
        if set(data) != {"format", "generated_at", "policy_version", "domains"}:
            raise ValueError("Malformed v2 policy envelope")
    elif fmt == LEGACY_FORMAT and allow_legacy:
        if set(data) != {"format", "generated_at", "expires_at", "domains"}:
            raise ValueError("Malformed legacy policy envelope")
    else:
        raise ValueError("Unsupported policy format")
    generated = data["generated_at"]
    if type(generated) is not int or generated <= 0 or generated > current + 300:
        raise ValueError("Invalid policy generation timestamp")
    if fresh and current - generated > 300:
        raise ValueError("Network policy response is stale")
    domains = data["domains"]
    if not isinstance(domains, dict) or len(domains) > 10000:
        raise ValueError("Invalid domain policy set")
    for name, required in domains.items():
        if not isinstance(name, str) or not DOMAIN.fullmatch(name) or type(required) is not bool:
            raise ValueError("Invalid domain policy entry")
    if fmt == FORMAT:
        if not isinstance(data["policy_version"], str) or not VERSION.fullmatch(data["policy_version"]):
            raise ValueError("Invalid policy version")
        if data["policy_version"] != policy_version(domains):
            raise ValueError("Policy version/content mismatch")
    else:
        expires = data["expires_at"]
        if (type(expires) is not int or not
                (generated < expires <= generated + LEGACY_VALID_SECONDS and current < expires)):
            raise ValueError("Expired or invalid legacy snapshot")
    return data


def fetch_snapshot(url: str, api_key: str) -> dict:
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path != "/api/v1/mail/domain-policy"):
        raise ValueError("Use the configured OpenSigWeave HTTPS /api/v1/mail/domain-policy endpoint")
    if len(api_key) < 32 or "\r" in api_key or "\n" in api_key:
        raise ValueError("Invalid ENGINE_API_KEY")
    opener = build_opener(ProxyHandler({}), NoRedirects)
    request = Request(url, headers={"X-Engine-Key": api_key, "Accept": "application/json",
                                    "Cache-Control": "no-cache",
                                    "User-Agent": "OpenSigWeave-domain-policy-sync/2"})
    with opener.open(request, timeout=15) as response:
        if response.status != 200:
            raise ValueError("Unexpected response status")
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Domain policy is too large")
    snapshot = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)
    return validate_snapshot(snapshot, fresh=True)


def _safe_destination(destination: Path) -> None:
    if not destination.is_absolute() or ".." in destination.parts:
        raise ValueError("Policy destination must be an absolute, normalized path")
    directory = destination.parent
    # Even a regular leaf is unsafe through a symlinked ancestor.
    for parent in (directory, *directory.parents):
        if parent.is_symlink():
            raise ValueError("Policy destination has a symlinked ancestor")
    if directory == STATUS_DESTINATION.parent or directory.parts[-4:] == ("data", "conf", "osw-adapter", "policy"):
        for parent in (directory, *directory.parents):
            meta = parent.lstat()
            if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
                raise ValueError("External policy store requires protected root-owned ancestors")
    try:
        info = directory.lstat()
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError("Policy destination directory must already exist") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
        raise ValueError("Policy directory must exist and deny group/other writes")
    if os.geteuid() == 0 and info.st_uid != 0:
        raise ValueError("Policy directory must be root-owned")
    try:
        existing = destination.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(existing.st_mode) or existing.st_mode & 0o022 or existing.st_nlink != 1:
        raise ValueError("Policy destination must be a non-symlink, protected regular file")
    if os.geteuid() == 0 and existing.st_uid != 0:
        raise ValueError("Policy destination must be root-owned")


def _encode(snapshot: dict) -> bytes:
    return (json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def installed_snapshot(destination: Path, *, now: int | None = None) -> dict | None:
    _safe_destination(destination)
    if not destination.exists():
        return None
    with destination.open("rb") as file:
        raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Installed policy exceeds maximum size")
    return validate_snapshot(json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object),
                             now=now, allow_legacy=True)


def atomic_install(snapshot: dict, destination: Path, *, now: int | None = None) -> bool:
    """Install verified v2 policy; return False for an already installed version."""
    validate_snapshot(snapshot, now=now)
    _safe_destination(destination)
    try:
        previous = installed_snapshot(destination, now=now)
    except (ValueError, UnicodeError, json.JSONDecodeError):
        previous = None  # Valid authenticated data can repair a corrupt local snapshot.
    if previous and previous["format"] == FORMAT and (
            previous["policy_version"] == snapshot["policy_version"]):
        return False
    data = _encode(snapshot)
    if len(data) > MAX_BYTES:
        raise ValueError("Serialized snapshot exceeds maximum size")
    directory = destination.parent
    fd, temporary = tempfile.mkstemp(prefix=".opensigweave-policy-", dir=directory)
    try:
        os.fchmod(fd, 0o644)  # Rspamd worker must be able to read, never write.
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, destination)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def _read_key(path: Path) -> str:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ValueError("ENGINE_API_KEY must be in a protected non-symlink regular file (0600)")
    if os.geteuid() == 0 and info.st_uid != 0:
        raise ValueError("ENGINE_API_KEY file must be root-owned")
    return path.read_text(encoding="utf-8").strip()


def offline_status_report(snapshot: dict, *, expected_version: str | None = None,
                          now: int | None = None) -> dict:
    """Host-local policy evidence, without asserting a timer last-success time."""
    checked = int(time.time()) if now is None else int(now)
    installed = snapshot.get("policy_version") if snapshot["format"] == FORMAT else None
    age = max(0, checked - snapshot["generated_at"])
    match = None if expected_version is None else installed == expected_version
    return {
        "status": "version_mismatch" if match is False else
                  "installed_v2" if installed else "legacy_installed",
        "installed_version": installed,
        "expected_version": expected_version,
        "version_match": match,
        "snapshot_generated_at": snapshot["generated_at"],
        "snapshot_age_seconds": age,
        "domain_count": len(snapshot["domains"]),
        "last_successful_sync_at": None,
        "last_successful_sync_age_seconds": None,
        "evidence": "verified_mailserver_local_snapshot_only",
        "smtp_verified": False,
    }


STATUS_DESTINATION = Path("/var/lib/opensigweave-adapter/policy/policy.json")
STATUS_ID = Path("/var/lib/opensigweave-adapter/private/status-installation-id")
STATUS_RUNTIME = Path("/usr/local/lib/opensigweave-mailcow")
STATUS_STATE = Path("/etc/opensigweave-mailcow/install-state.json")


def configure_status_storage(base: Path) -> None:
    global STATUS_DESTINATION, STATUS_ID, STATUS_RUNTIME, STATUS_STATE
    STATUS_DESTINATION = base / "policy/policy.json"
    STATUS_ID = base / "private/status-installation-id"
    STATUS_RUNTIME = base / "runtime"
    STATUS_STATE = base / "private/install-state.json"


def _installed_status_storage() -> Path | None:
    runtime = Path(__file__).absolute().parent
    if runtime.parts[-4:] == ("data", "conf", "osw-adapter", "runtime"):
        return runtime.parent
    return None


def _status_read(path: Path, limit: int) -> bytes:
    """Root-owned, bounded, single-link file with protected ancestors."""
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe status file parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > limit):
            raise ValueError("unsafe status file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized status file")
    return data


def _status_runtime_preflight() -> None:
    """Do not load additional privileged modules from a modified runtime."""
    raw = _status_read(STATUS_STATE, 1024 * 1024)
    state = json.loads(raw, object_pairs_hook=strict_object)
    for name, field in (
        ("osw_adapter.py", "manager_hash"), ("mailcow_setup.py", "installer_hash"),
        ("mailcow_lifecycle.py", "lifecycle_hash"), ("mailcow_policy_mount.py", "mount_hash"),
        ("adapter_lock.py", "lock_hash"), ("adapter_package.py", "package_hash"),
        ("adapter_distribution.py", "distribution_hash"), ("adapter_trust.py", "trust_hash"),
        ("sync_domain_policy.py", "sync_hash"),
    ):
        data = _status_read(STATUS_RUNTIME / name, 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != state.get(field):
            raise ValueError("status runtime integrity mismatch")


def _collect_host_status(policy_url: str, destination: Path, *, sync_success: bool | None,
                         candidate: dict | None = None) -> dict | None:
    observed_at = int(time.time())
    _status_runtime_preflight()
    if __package__:
        from scripts import osw_adapter as manager
        from . import mailcow_setup as setup, mailcow_lifecycle
        from scripts import adapter_distribution as distribution, adapter_trust as trust
    else:
        import osw_adapter as manager
        import mailcow_setup as setup
        import mailcow_lifecycle
        import adapter_distribution as distribution
        import adapter_trust as trust
    if STATUS_RUNTIME.parts[-4:] == ("data", "conf", "osw-adapter", "runtime"):
        setup.configure_storage(STATUS_RUNTIME.parents[3])
    config = manager.read_config()
    state = setup.load_state()
    if not config or not state or config["adapter"] != "mailcow_rspamd":
        return None
    if config["root"] != state["root"] or setup._policy_path(Path(config["root"]), state) != destination:
        return None
    if state["engine_url"].removesuffix(setup.ENGINE_SUFFIX) + "/api/v1/mail/domain-policy" != policy_url:
        return None
    ctx = manager.Context("mailcow_rspamd", Path(config["root"]), config["release_channel"])
    discovery = mailcow_lifecycle.MailcowLifecycle().discover(ctx)
    if discovery.state not in {"managed", "damaged", "migration_required", "interrupted", "conflict"}:
        return None
    receipt = None
    publisher = None
    try:
        publisher = trust.read()
        if publisher is not None:
            receipt = distribution.installed_receipt(ctx, discovery)
    except (OSError, ValueError, manager.LifecycleError):
        pass
    try:
        policy = installed_snapshot(destination)
        policy_version = policy.get("policy_version") if policy else None
    except (OSError, ValueError, UnicodeError):
        policy_version = None
    identity = manager._read_private(STATUS_ID, limit=33)
    if identity is None:
        identity = (uuid.uuid4().hex + "\n").encode("ascii")
        manager._write_private(STATUS_ID, identity, exclusive=True)
    installation_id = identity.decode("ascii").removesuffix("\n")
    if not re.fullmatch(r"[a-f0-9]{32}", installation_id):
        raise ValueError("invalid installation identity")
    return {
        "schema_version": 1, "adapter": "mailcow_rspamd",
        "installation_id": installation_id,
        "root_sha256": hashlib.sha256(str(ctx.root).encode("utf-8")).hexdigest(),
        "observed_at": observed_at, "manager_version": manager.VERSION,
        "channel": ctx.channel, "state": discovery.state, "integrity": discovery.integrity,
        "activation": discovery.activation if discovery.activation in
            ("prepared", "configured-unverified", "uncertain") else None,
        "revision": discovery.revision,
        "version": receipt["version"] if receipt else None,
        "manifest_sha256": receipt["manifest_sha256"] if receipt else None,
        "policy_version": policy_version,
        "sync_result": ("not_checked" if sync_success is None else
                        "success" if sync_success and policy_version else "failed"),
        "candidate": candidate,
        "publisher_key_id": publisher.key_id if publisher else None,
    }


def report_host_status(policy_url: str, api_key: str, destination: Path, *,
                       sync_success: bool | None, candidate: dict | None = None) -> bool:
    """Best-effort timer heartbeat or explicit read-only candidate check report."""
    base = _installed_status_storage()
    if base is not None:
        configure_status_storage(base)
    if destination != STATUS_DESTINATION:
        return False
    try:
        parsed = urlsplit(policy_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path != "/api/v1/mail/domain-policy"):
            raise ValueError("invalid status origin")
        report = _collect_host_status(policy_url, destination, sync_success=sync_success,
                                      candidate=candidate)
        if report is None:
            return False
        url = policy_url.removesuffix("/api/v1/mail/domain-policy") + "/api/v1/engine/adapter-status"
        data = _encode(report)
        if len(data) > 4096:
            raise ValueError("report too large")
        req = Request(url, data=data, method="POST",
                      headers={"Content-Type": "application/json", "Accept": "application/json",
                               "X-Engine-Key": api_key, "User-Agent": "OpenSigWeave-adapter-status/1"})
        # Direct HTTPS only, no redirect or environment proxy credential exposure.
        with build_opener(ProxyHandler({}), NoRedirects()).open(req, timeout=5) as response:
            if response.status != 200:
                raise ValueError("status endpoint refused")
            raw = response.read(1025)
            if len(raw) > 1024:
                raise ValueError("invalid status response")
            result = json.loads(raw, object_pairs_hook=strict_object)
            if result.get("status") != "accepted":
                raise ValueError("status report not accepted")
        return True
    except Exception:
        # A diagnostics outage must never make authenticated policy sync fail.
        print("Adapter status report unavailable; policy synchronization result unchanged", file=sys.stderr)
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sync and acknowledge a protected offline domain policy")
    parser.add_argument("--url", help="HTTPS domain-policy endpoint")
    parser.add_argument("--key-file", type=Path, help="Root-owned, 0600 ENGINE_API_KEY file")
    parser.add_argument("--output", required=True, type=Path, help="Mailcow host Rspamd local.d JSON file")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and validate without installing")
    parser.add_argument("--report-status", action="store_true", help="Report host status after normal managed timer sync")
    parser.add_argument("--status", action="store_true", help="Show last installed trusted policy version offline")
    parser.add_argument("--json", action="store_true", help="Emit sanitized JSON with --status only")
    parser.add_argument("--expect-version", help="Require a specific 64-character desired policy version")
    args = parser.parse_args(argv)
    base = _installed_status_storage()
    if base is not None:
        configure_status_storage(base)
    # The timer and manual writes to a managed store share the lifecycle lock.
    # Generic policy validation and isolated fixtures remain read-only/standalone.
    managed_destination = (args.output == STATUS_DESTINATION
                           or args.output.as_posix().endswith("/data/conf/rspamd/local.d/opensigweave-policy/policy.json"))
    lock = nullcontext()
    lock_error = ()
    if managed_destination and not args.dry_run and not args.status:
        if __package__:
            from scripts import adapter_lock
        else:
            import adapter_lock
        lock = adapter_lock.hold(allow_inherited=True)
        lock_error = (adapter_lock.LockError,)
    try:
        if args.expect_version and not VERSION.fullmatch(args.expect_version):
            raise ValueError("Invalid --expect-version fingerprint")
        if args.json and not args.status:
            raise ValueError("--json is supported only with --status")
        if args.report_status and (args.status or args.dry_run or not managed_destination
                or args.output != STATUS_DESTINATION):
            raise ValueError("Status reporting is limited to the managed external policy timer")
        if args.status:
            if args.url or args.key_file or args.dry_run:
                raise ValueError("--status only accepts --output and optional --expect-version")
            saved = installed_snapshot(args.output)
            if not saved:
                raise ValueError("No verified mailserver-local policy installed")
            version = saved.get("policy_version", "legacy-v1")
            report = offline_status_report(saved, expected_version=args.expect_version)
            if args.json:
                print(json.dumps(report, sort_keys=True))
            else:
                print("INSTALLED policy_version=%s generated_at=%s domains=%d format=%s snapshot_age_seconds=%s" %
                      (version, saved["generated_at"], len(saved["domains"]),
                       saved["format"], report["snapshot_age_seconds"]))
            if report["version_match"] is False:
                if args.json:
                    return 3
                raise PendingPolicyError("WARNING: desired policy version is NOT installed on this mailserver")
            return 0
        if not args.url or not args.key_file:
            raise ValueError("--url and --key-file are required for synchronization")
        if not args.dry_run and os.geteuid() != 0:
            raise ValueError("Installation requires root privileges; use --dry-run to validate")
        with lock:
            if managed_destination and not args.dry_run:
                journal = STATUS_STATE.with_name("transaction-pending.json")
                # In-process transaction sync is authorized by the verified
                # inherited lock; an ordinary timer must defer after a crash.
                if os.path.lexists(journal) and not os.environ.get(adapter_lock.FD_ENV):
                    print("Domain policy sync deferred; interrupted lifecycle transaction", file=sys.stderr)
                    return 8
            key = _read_key(args.key_file)
            # Never report intermediate activation/rollback or a dry run.
            reporting = args.report_status and not os.environ.get(adapter_lock.FD_ENV)
            try:
                snapshot = fetch_snapshot(args.url, key)
                version = snapshot["policy_version"]
                if args.expect_version and version != args.expect_version:
                    raise PendingPolicyError("WARNING: desired policy version is NOT served by OpenSigWeave")
                if args.dry_run:
                    state = "dry-run"
                else:
                    state = "installed" if atomic_install(snapshot, args.output) else "unchanged"
            except (OSError, ValueError, UnicodeError):
                if reporting:
                    report_host_status(args.url, key, args.output, sync_success=False)
                raise
            if reporting:
                report_host_status(args.url, key, args.output, sync_success=True)
            print("ACK policy_version=%s domains=%d state=%s checked_at=%s" % (
                version, len(snapshot["domains"]), state,
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
            return 0
    except lock_error:
        print("Domain policy sync deferred; lifecycle lock unavailable", file=sys.stderr)
        return 6
    except PendingPolicyError as exc:
        print(str(exc) + "; existing local policy retained", file=sys.stderr)
        return 3
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        # Remote HTTP/TLS exceptions can contain a hostname, URL or untrusted
        # body: emit only the bounded local exception class, never str(exc).
        print("Domain policy sync failed; existing last-known-good policy retained "
              "(error_type=%s)" % type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
