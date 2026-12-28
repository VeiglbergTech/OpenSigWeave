#!/usr/bin/env python3
"""Local adapter lifecycle CLI with pinned, signed release acquisition."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import Protocol
import uuid

if __package__:
    from . import adapter_lock
else:
    import adapter_lock

# A direct script or -m invocation must share the same exception/enum classes
# with its lazily imported backend.
if __name__ == "__main__":
    sys.modules[(__package__ + "." if __package__ else "") + "osw_adapter"] = sys.modules[__name__]

VERSION = "0.1.0"
CONFIG = Path("/etc/opensigweave-adapter/config.json")
BACKUP_DIR = Path("/var/lib/opensigweave-adapter/private/backups")
READ_ACTIONS = frozenset({"check", "status", "verify", "doctor", "version", "migration-check"})
ACTIONS = ("install", "update", "check", "status", "verify", "migration-check", "migrate-key", "repair", "rollback",
           "backup", "uninstall", "sync", "doctor", "version", "recover",
           "trust-init", "trust-rotate")
REVISION = re.compile(r"[a-f0-9]{40}\Z")
CHANNELS = ("stable", "beta")
MAX_CONFIG = 16384
MAX_BACKUP = 16 * 1024 * 1024
PUBLISHER_TRUST = Path("/etc/opensigweave-adapter/trust/publisher.json")
RELEASE_HISTORY = Path("/etc/opensigweave-adapter/trust/accepted-releases.json")


class Exit(IntEnum):
    OK = 0
    INPUT = 2
    PENDING = 3
    CONFLICT = 4
    INTEGRITY = 5
    BUSY = 6
    UNAVAILABLE = 7
    RECOVERY = 8
    FAILED = 9


class LifecycleError(Exception):
    def __init__(self, code: Exit, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class Context:
    adapter: str
    root: Path
    channel: str | None


@dataclass(frozen=True)
class Candidate:
    source: Path
    revision: str


@dataclass(frozen=True)
class Discovery:
    state: str
    revision: str | None = None
    activation: str | None = None
    integrity: str = "unknown"
    policy_layout: str | None = None
    findings: tuple[str, ...] = ()


class Adapter(Protocol):
    def resolve_root(self, value: str) -> Path: ...
    def discover(self, ctx: Context) -> Discovery: ...
    def verify_source(self, candidate: Candidate) -> None: ...
    def plan(self, ctx: Context, candidate: Candidate, *, engine_url: str | None,
             adopt: bool, failure_policy: str | None) -> None: ...
    def apply(self, ctx: Context, candidate: Candidate, *, engine_url: str | None,
              adopt: bool, failure_policy: str | None) -> None: ...
    def repair(self, ctx: Context, candidate: Candidate) -> None: ...
    def rollback(self, ctx: Context) -> None: ...
    def uninstall(self, ctx: Context) -> None: ...
    def uninstall_all(self, ctx: Context) -> None: ...
    def sync(self, ctx: Context) -> None: ...
    def recover(self, ctx: Context) -> None: ...
    def backup(self, ctx: Context) -> bytes: ...


def registry() -> dict[str, Adapter]:
    # Explicit registration only. No plugin loading or arbitrary import paths
    # supplied by configuration, network data or the command line.
    if __package__:
        from adapters.mailcow.mailcow_lifecycle import MailcowLifecycle
    else:
        from mailcow_lifecycle import MailcowLifecycle
    return {"mailcow_rspamd": MailcowLifecycle()}


def _require_root() -> None:
    if os.geteuid() != 0:
        raise LifecycleError(Exit.INPUT, "ROOT_REQUIRED")


def _secure_dir(path: Path, *, create: bool = False, private: bool = False) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise LifecycleError(Exit.INPUT, "INVALID_LOCAL_PATH")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            meta = current.lstat()
        except FileNotFoundError:
            if not create:
                raise
            current.mkdir(mode=0o700 if current == path and private else 0o755)
            meta = current.lstat()
        # /run/lock may be a root-owned sticky world-writable directory.
        # Root-owned private descendants cannot be replaced by other users.
        sticky_lock = (current == Path("/run/lock") and bool(meta.st_mode & stat.S_ISVTX))
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0
                or (meta.st_mode & 0o022 and not sticky_lock)
                or (private and current == path and meta.st_mode & 0o077)):
            raise LifecycleError(Exit.INTEGRITY, "UNSAFE_LOCAL_DIRECTORY")


def _read_private(path: Path, *, limit: int = MAX_CONFIG) -> bytes | None:
    try:
        _secure_dir(path.parent, private=True)
    except FileNotFoundError:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > limit):
            raise LifecycleError(Exit.INTEGRITY, "UNSAFE_PRIVATE_FILE")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise LifecycleError(Exit.INTEGRITY, "OVERSIZED_PRIVATE_FILE")
    return data


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_private(path: Path, payload: bytes, *, exclusive: bool = False) -> None:
    _secure_dir(path.parent, create=True, private=True)
    previous = _read_private(path, limit=MAX_BACKUP)
    if exclusive and previous is not None:
        raise LifecycleError(Exit.CONFLICT, "BACKUP_ALREADY_EXISTS")
    fd, temp = tempfile.mkstemp(prefix=".osw-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(temp, path, follow_symlinks=False)
        else:
            os.replace(temp, path)
        _fsync_dir(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


@contextmanager
def lifecycle_lock():
    """The same lock is used by the legacy CLI and managed policy timer."""
    try:
        with adapter_lock.hold():
            yield
    except adapter_lock.LockError as exc:
        raise LifecycleError(Exit.BUSY if exc.busy else Exit.INTEGRITY, exc.reason) from None


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def read_config() -> dict | None:
    raw = _read_private(CONFIG)
    if raw is None:
        return None
    try:
        result = json.loads(raw, object_pairs_hook=_strict_object)
        if (not isinstance(result, dict) or set(result) !=
                {"schema_version", "adapter", "root", "release_channel"}
                or type(result["schema_version"]) is not int or result["schema_version"] != 1
                or not isinstance(result["adapter"], str)
                or not isinstance(result["root"], str) or not Path(result["root"]).is_absolute()
                or result["release_channel"] not in CHANNELS):
            raise ValueError("invalid config")
        return result
    except (ValueError, TypeError, UnicodeError):
        raise LifecycleError(Exit.INTEGRITY, "INVALID_MANAGER_CONFIG") from None


def save_config(ctx: Context) -> None:
    if ctx.channel not in CHANNELS:
        raise LifecycleError(Exit.INPUT, "RELEASE_CHANNEL_REQUIRED")
    payload = {"schema_version": 1, "adapter": ctx.adapter, "root": str(ctx.root),
               "release_channel": ctx.channel}
    _write_private(CONFIG, (json.dumps(payload, sort_keys=True) + "\n").encode())


def publisher_trust_exists() -> bool:
    # Existence of trust or acceptance history (even malformed/symlinked)
    # disables the old hash-only install path. Never silently fall back.
    return os.path.lexists(PUBLISHER_TRUST) or os.path.lexists(RELEASE_HISTORY)


def _signed_modules():
    # The existing launcher remains byte-compatible with prior snapshots.
    # Validate the new siblings before executing any of their imports.
    parent = Path(__file__).absolute().parent
    _secure_dir(parent)
    for name in ("adapter_package.py", "adapter_distribution.py", "adapter_trust.py"):
        path = parent / name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise LifecycleError(Exit.INTEGRITY, "UNSAFE_SIGNED_DISTRIBUTION_MODULE")
    if __package__:
        from . import adapter_package, adapter_distribution, adapter_trust
    else:
        import adapter_package, adapter_distribution, adapter_trust
    return adapter_package, adapter_distribution, adapter_trust


def _signed_candidate(args, ctx, backend):
    pkg, dist, trust = _signed_modules()
    if not ctx.channel:
        raise LifecycleError(Exit.INPUT, "RELEASE_CHANNEL_REQUIRED")
    try:
        publisher = trust.require()
        backend.prepare_credentials(ctx, action=args.action, engine_url=args.engine_url,
                                    key_file=args.key_file, adopt=args.adopt_unmanaged)
        facts = backend.compatibility(ctx, args.engine_url)
        options = {"public_key": publisher.public_key,
                   "pinned_key_id": publisher.key_id, "detected": facts}
        if args.release_version:
            package = dist.fetch_release(args.release_version, ctx.channel, **options)
        else:
            package = dist.fetch_latest(ctx.channel, **options)
        dist.check_order(package, dist.read_history())
        return pkg, dist, package
    except pkg.PackageError as exc:
        # Only bounded internal PackageError reason codes are constructed.
        raise LifecycleError(Exit.INTEGRITY, str(exc)) from None


def _trust_command(args) -> dict:
    pkg, dist, trust = _signed_modules()
    if (args.publisher_key is None or args.source or args.revision or args.release_version
            or args.root or args.channel or args.adapter or args.engine_url
            or args.adopt_unmanaged or args.switch_channel or args.failure_policy
            or args.confirm_unordered_revision or args.json or args.key_file):
        raise LifecycleError(Exit.INPUT, "INVALID_TRUST_COMMAND_OPTIONS")
    try:
        public_key = trust.read_input(args.publisher_key, trust.MAX_KEY)
        key_id = trust.fingerprint(public_key)
        print("Publisher key SHA-256: " + key_id)
        if args.action == "trust-init":
            if not args.publisher_key_id or args.rotation_manifest or args.rotation_signature:
                raise LifecycleError(Exit.INPUT, "INDEPENDENT_PUBLISHER_PIN_REQUIRED")
            _approve(args, action=args.action)
            publisher = trust.initialize(public_key, args.publisher_key_id)
        else:
            if args.publisher_key_id or not args.rotation_manifest or not args.rotation_signature:
                raise LifecycleError(Exit.INPUT, "SIGNED_ROTATION_REQUIRED")
            statement = trust.read_input(args.rotation_manifest, pkg.MAX_MANIFEST)
            signature = trust.read_input(args.rotation_signature, 64)
            _approve(args, action=args.action)
            publisher = trust.rotate(statement, signature, public_key)
        return _report(args.action, publisher_key_id=publisher.key_id,
                       publisher_generation=publisher.generation)
    except pkg.PackageError as exc:
        raise LifecycleError(Exit.INTEGRITY, str(exc)) from None


def _candidate(args, *, required: bool = False) -> Candidate | None:
    if args.source is None and args.revision is None and not required:
        return None
    if args.source is None or not REVISION.fullmatch(args.revision or ""):
        raise LifecycleError(Exit.INPUT, "PINNED_SOURCE_AND_REVISION_REQUIRED")
    if args.source.is_symlink() or not args.source.is_dir():
        raise LifecycleError(Exit.INTEGRITY, "INVALID_SOURCE_DIRECTORY")
    source = args.source.resolve(strict=True)
    # This phase accepts only an administrator-provided, independently
    # verified source directory. Hash equality is not a publisher signature.
    _secure_dir(source)
    return Candidate(source, args.revision)


def _report(action: str, ctx: Context | None = None, state: Discovery | None = None,
            *, code: Exit = Exit.OK, **extra) -> dict:
    result = {"schema_version": 1, "action": action, "code": int(code),
              "checked_at": int(time.time()), "manager_version": VERSION,
              "smtp_verified": False}
    if ctx:
        result.update(adapter=ctx.adapter, release_channel=ctx.channel)
    if state:
        result.update(state=state.state, installed_revision=state.revision,
                      activation_status=state.activation, integrity=state.integrity,
                      policy_layout=state.policy_layout, findings=list(state.findings))
    result.update(extra)
    return result


def _emit(report: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, sort_keys=True))
    else:
        for key, value in report.items():
            if value is not None:
                print(f"{key}: {value}")


def _approve(args, *, action: str) -> None:
    if args.yes:
        return
    if not sys.stdin.isatty():
        raise LifecycleError(Exit.PENDING, "EXPLICIT_APPROVAL_REQUIRED")
    print(f"Review the plan; type {action.upper()} to continue: ", end="", flush=True)
    if input().strip() != action.upper():
        raise LifecycleError(Exit.PENDING, "CANCELLED")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osw-adapter",
        description="Local adapter lifecycle manager (pinned local sources; no remote shell)")
    p.add_argument("action", choices=ACTIONS)
    p.add_argument("--adapter", choices=("mailcow_rspamd",))
    p.add_argument("--mailserver-root", "--mailcow-root", dest="root")
    p.add_argument("--channel", choices=CHANNELS)
    p.add_argument("--source", type=Path)
    p.add_argument("--revision")
    p.add_argument("--release-version", help="Exact signed adapter SemVer (default: newest in the configured channel)")
    p.add_argument("--publisher-key", type=Path)
    p.add_argument("--publisher-key-id")
    p.add_argument("--rotation-manifest", type=Path)
    p.add_argument("--rotation-signature", type=Path)
    p.add_argument("--engine-url")
    p.add_argument("--key-file", type=Path, help="Protected root-owned 0600 Engine key file; first signed installation")
    p.add_argument("--failure-policy", choices=("enabled", "disabled"))
    p.add_argument("--adopt-unmanaged", action="store_true")
    p.add_argument("--switch-channel", action="store_true")
    p.add_argument("--protected-engine-key", action="store_true",
                   help="Fresh managed Mailcow install only: stage Engine key in a private read-only mount")
    p.add_argument("--confirm-unordered-revision", action="store_true",
                   help="Legacy only: explicitly accept an unordered local revision before publisher trust is configured")
    p.add_argument("--yes", action="store_true", help="Explicit noninteractive approval")
    p.add_argument("--all", action="store_true", help="Uninstall only: also delete local keys, trust, backups and manager")
    p.add_argument("--json", action="store_true", help="JSON for read-only commands")
    p.add_argument("--report-status", action="store_true",
                   help="Explicitly report a signed check result to the configured Engine; no installation")
    return p


def _execute(args, backends: dict[str, Adapter]) -> dict:
    config = read_config()
    action = args.action
    if args.all and action != "uninstall":
        raise LifecycleError(Exit.INPUT, "ALL_REQUIRES_UNINSTALL")
    if args.protected_engine_key and action != "install":
        raise LifecycleError(Exit.INPUT, "PROTECTED_KEY_FRESH_INSTALL_ONLY")
    if args.report_status and action != "check":
        raise LifecycleError(Exit.INPUT, "STATUS_REPORT_REQUIRES_SIGNED_CHECK")
    if action in ("trust-init", "trust-rotate"):
        return _trust_command(args)
    if any((args.publisher_key, args.publisher_key_id, args.rotation_manifest, args.rotation_signature)):
        raise LifecycleError(Exit.INPUT, "TRUST_OPTIONS_REQUIRE_TRUST_COMMAND")
    if args.release_version and (action not in ("install", "update", "check", "repair")
                                 or args.source or args.revision or args.confirm_unordered_revision):
        raise LifecycleError(Exit.INPUT, "SIGNED_RELEASE_OPTIONS_CONFLICT")
    trusted = publisher_trust_exists()
    if args.report_status and not trusted:
        raise LifecycleError(Exit.INPUT, "STATUS_REPORT_REQUIRES_PINNED_PUBLISHER")
    if args.key_file and (action != "install" or not (trusted or args.release_version)):
        raise LifecycleError(Exit.INPUT, "KEY_FILE_REQUIRES_SIGNED_INSTALL")
    if trusted and action in ("install", "update", "repair", "check") and (
            args.source is not None or args.revision is not None or args.confirm_unordered_revision):
        raise LifecycleError(Exit.INTEGRITY, "SIGNED_RELEASE_REQUIRED")
    if trusted and action == "repair" and not args.release_version:
        raise LifecycleError(Exit.INPUT, "EXACT_SIGNED_RELEASE_REQUIRED_FOR_REPAIR")
    if args.json and action not in READ_ACTIONS:
        raise LifecycleError(Exit.INPUT, "JSON_READ_COMMANDS_ONLY")
    if action not in ("install", "update") and (
            args.engine_url or args.failure_policy or args.adopt_unmanaged or args.switch_channel
            or args.confirm_unordered_revision):
        raise LifecycleError(Exit.INPUT, "INSTALL_UPDATE_OPTIONS_ONLY")
    if action not in ("install", "update", "repair", "check") and (
            args.source is not None or args.revision is not None):
        raise LifecycleError(Exit.INPUT, "SOURCE_NOT_ACCEPTED_FOR_ACTION")
    adapter_id = args.adapter or (config["adapter"] if config else "mailcow_rspamd")
    if adapter_id not in backends or (config and config["adapter"] != adapter_id):
        raise LifecycleError(Exit.CONFLICT, "UNSUPPORTED_OR_DIFFERENT_ADAPTER")
    backend = backends[adapter_id]
    root_value = args.root or (config["root"] if config else None)
    if not root_value:
        root_value = getattr(backend, "default_root", lambda: None)()
    if not root_value:
        raise LifecycleError(Exit.INPUT, "MAILSERVER_ROOT_REQUIRED")
    root = backend.resolve_root(root_value)
    if config and Path(config["root"]) != root:
        raise LifecycleError(Exit.CONFLICT, "DIFFERENT_MAILSERVER_ROOT")
    channel = args.channel or (config["release_channel"] if config else None)
    changing_channel = bool(config and channel != config["release_channel"])
    if changing_channel and (not args.switch_channel or action not in ("install", "update")):
        raise LifecycleError(Exit.CONFLICT, "CHANNEL_SWITCH_REQUIRES_APPROVAL")
    if args.switch_channel and not changing_channel:
        raise LifecycleError(Exit.INPUT, "NO_CHANNEL_CHANGE_REQUESTED")
    ctx = Context(adapter_id, root, channel)
    state = backend.discover(ctx)
    if action == "uninstall" and args.all:
        if not config or state.state not in ("managed", "absent"):
            raise LifecycleError(Exit.CONFLICT, "BOUND_VERIFIED_OR_REMOVED_INSTALLATION_REQUIRED")
        print("Full uninstall permanently removes local Engine key, trust, release history, backups and manager.")
        _approve(args, action="uninstall --all")
        backend.uninstall_all(ctx)
        return _report(action, ctx, Discovery("absent"), removed_all=True)
    if action in READ_ACTIONS:
        if action == "migration-check":
            if state.state != "managed":
                raise LifecycleError(Exit.CONFLICT, "PROTECTED_KEY_MIGRATION_MANAGED_INSTALL_REQUIRED")
            if not hasattr(backend, "plan_protected_key_migration"):
                raise LifecycleError(Exit.UNAVAILABLE, "PROTECTED_KEY_MIGRATION_UNSUPPORTED")
            result = backend.plan_protected_key_migration(ctx)
            return _report(action, ctx, state, **result)
        if action == "check":
            if args.release_version or trusted:
                try:
                    pkg, dist, package = _signed_candidate(args, ctx, backend)
                except LifecycleError:
                    if args.report_status:
                        backend.report_candidate(ctx, None, exact=bool(args.release_version))
                    raise
                m = package.manifest
                try:
                    status = dist.update_status(package, ctx, state)
                except pkg.PackageError as exc:
                    raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
                if args.report_status:
                    status["host_report_sent"] = backend.report_candidate(ctx, package, exact=bool(args.release_version))
                return _report(action, ctx, state, candidate_revision=m["source_commit"],
                               candidate_version=m["adapter_version"],
                               candidate_differs=m["source_commit"] != state.revision,
                               version_order_verified=True,
                               distribution="signed_github_release", publisher_signature_verified=True,
                               **status)
            candidate = _candidate(args)
            if candidate:
                backend.verify_source(candidate)
            return _report(action, ctx, state, candidate_revision=candidate.revision if candidate else None,
                           candidate_differs=(candidate.revision != state.revision) if candidate and state.revision else None,
                           update_available=None, version_order_verified=False,
                           distribution="local_pinned_source_only", publisher_signature_verified=False)
        code = Exit.OK
        if action == "verify":
            if state.state == "interrupted":
                code = Exit.RECOVERY
            elif state.integrity != "verified":
                code = Exit.INTEGRITY if state.state == "damaged" else Exit.PENDING
        return _report(action, ctx, state, code=code)
    if state.state == "interrupted" and action != "recover":
        raise LifecycleError(Exit.RECOVERY, "INTERRUPTED_TRANSACTION")
    if state.state == "conflict":
        raise LifecycleError(Exit.CONFLICT, "LOCAL_RESOURCE_CONFLICT")
    if action in ("install", "update"):
        if not channel:
            raise LifecycleError(Exit.INPUT, "RELEASE_CHANNEL_REQUIRED")
        signed = _signed_candidate(args, ctx, backend) if args.release_version or trusted else None
        if signed:
            pkg, dist, package = signed
            try:
                candidate = Candidate(dist.stage(package), package.manifest["source_commit"])
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
        else:
            candidate = _candidate(args, required=True)
        if action == "install" and state.state not in ("absent", "legacy", "managed", "migration_required"):
            raise LifecycleError(Exit.CONFLICT, "INSTALL_STATE_NOT_SUPPORTED")
        if action == "update" and state.state not in ("managed", "migration_required"):
            raise LifecycleError(Exit.CONFLICT, "MANAGED_INSTALLATION_REQUIRED")
        if state.state == "legacy" and not args.adopt_unmanaged:
            raise LifecycleError(Exit.PENDING, "EXPLICIT_LEGACY_ADOPTION_REQUIRED")
        if args.adopt_unmanaged and state.state != "legacy":
            raise LifecycleError(Exit.CONFLICT, "NO_ADOPTABLE_LEGACY_INSTALLATION")
        if state.revision and candidate.revision != state.revision:
            if action != "update":
                raise LifecycleError(Exit.CONFLICT, "USE_UPDATE_FOR_DIFFERENT_REVISION")
            if not signed and not args.confirm_unordered_revision:
                raise LifecycleError(Exit.PENDING, "UNVERIFIED_REVISION_ORDER_REQUIRES_APPROVAL")
        backend.verify_source(candidate)
        backend.plan(ctx, candidate, engine_url=args.engine_url, adopt=args.adopt_unmanaged,
                     failure_policy=args.failure_policy)
        if signed:
            print("Signed release verified: " + package.manifest["release_id"])
        else:
            print("Local pinned candidate; publisher signature and release ordering not verified.")
        _approve(args, action=action)
        # Bind the host/channel before mutation so interrupted installations
        # can be recovered using the same context. This records desired state,
        # not a claim that the release was successfully installed.
        if signed:
            try:
                # Revalidate expiry and host compatibility after approval;
                # acceptance is durable before installation can mutate files.
                pkg.validate_manifest(package.manifest, expected_channel=ctx.channel)
                pkg.require_compatible(package.manifest, backend.compatibility(ctx, args.engine_url))
                dist.accept(package)
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
        if not changing_channel:
            save_config(ctx)
        backend.apply(ctx, candidate, engine_url=args.engine_url, adopt=args.adopt_unmanaged,
                      failure_policy=args.failure_policy,
                      **({"protected_engine_key": True} if args.protected_engine_key else {}))
        final = backend.discover(ctx)
        if final.integrity != "verified":
            raise LifecycleError(Exit.RECOVERY if final.state == "interrupted" else Exit.FAILED,
                                 "POST_ACTIVATION_VERIFICATION_FAILED")
        if changing_channel:
            save_config(ctx)
        if signed:
            try:
                dist.record_installed(package, ctx, final)
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
            # Report only after the installed receipt is durable. A diagnostics
            # outage must not undo an otherwise successful installation.
            if hasattr(backend, "report_candidate") and not backend.report_candidate(ctx, package, exact=True):
                print("Initial status unavailable. The policy timer will retry.", file=sys.stderr)
    elif action == "migrate-key":
        if state.state != "managed" or state.integrity != "verified":
            raise LifecycleError(Exit.INTEGRITY, "VERIFIED_ACTIVE_INSTALLATION_REQUIRED")
        if not hasattr(backend, "migrate_protected_key"):
            raise LifecycleError(Exit.UNAVAILABLE, "PROTECTED_KEY_MIGRATION_UNSUPPORTED")
        # No unattended cutover; requires an explicit operator approval.
        _approve(args, action=action)
        backend.migrate_protected_key(ctx)
    elif action == "repair":
        if state.state != "damaged" or not state.revision:
            raise LifecycleError(Exit.CONFLICT, "DAMAGED_MANAGED_INSTALLATION_REQUIRED")
        signed = _signed_candidate(args, ctx, backend) if args.release_version else None
        if signed:
            pkg, dist, package = signed
            try:
                candidate = Candidate(dist.stage(package), package.manifest["source_commit"])
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
        else:
            candidate = _candidate(args, required=True)
        if candidate.revision != state.revision:
            raise LifecycleError(Exit.CONFLICT, "REPAIR_REQUIRES_INSTALLED_REVISION")
        backend.verify_source(candidate)
        _approve(args, action=action)
        if signed:
            try:
                pkg.validate_manifest(package.manifest, expected_channel=ctx.channel)
                pkg.require_compatible(package.manifest, backend.compatibility(ctx, None))
                dist.accept(package)
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
        backend.repair(ctx, candidate)
        if signed:
            try:
                dist.record_installed(package, ctx, backend.discover(ctx))
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
    elif action == "recover":
        if state.state != "interrupted":
            raise LifecycleError(Exit.CONFLICT, "NO_INTERRUPTED_TRANSACTION")
        _approve(args, action=action)
        backend.recover(ctx)
    elif action == "backup":
        if state.integrity != "verified":
            raise LifecycleError(Exit.INTEGRITY, "VERIFIED_INSTALLATION_REQUIRED")
        _approve(args, action=action)
        payload = backend.backup(ctx)
        if not isinstance(payload, bytes) or len(payload) > MAX_BACKUP:
            raise LifecycleError(Exit.INTEGRITY, "INVALID_BACKUP_PAYLOAD")
        import hashlib
        backup_id = f"{int(time.time())}-{uuid.uuid4().hex}"
        # Self-contained checksum envelope; secrets remain in a 0600 local file.
        import base64
        envelope = json.dumps({"schema_version": 1, "adapter": ctx.adapter,
                               "sha256": hashlib.sha256(payload).hexdigest(),
                               "snapshot": base64.b64encode(payload).decode("ascii")},
                              sort_keys=True).encode()
        _write_private(BACKUP_DIR / (backup_id + ".json"), envelope, exclusive=True)
        return _report(action, ctx, state, backup_id=backup_id, backup_scope="local_adapter")
    elif action in ("rollback", "uninstall", "sync"):
        if state.state not in ("managed", "migration_required", "damaged"):
            raise LifecycleError(Exit.CONFLICT, "MANAGED_INSTALLATION_REQUIRED")
        _approve(args, action=action)
        if trusted and action in ("rollback", "uninstall"):
            pkg, dist, _ = _signed_modules()
            try:
                dist.forget_installed_receipt()
            except pkg.PackageError as exc:
                raise LifecycleError(Exit.INTEGRITY, str(exc)) from None
        getattr(backend, action)(ctx)
    else:
        raise LifecycleError(Exit.INPUT, "UNSUPPORTED_ACTION")
    final = backend.discover(ctx)
    if final.state == "interrupted":
        raise LifecycleError(Exit.RECOVERY, "INTERRUPTED_TRANSACTION")
    if final.state in ("damaged", "conflict"):
        raise LifecycleError(Exit.INTEGRITY, "POST_OPERATION_VERIFICATION_FAILED")
    return _report(action, ctx, final)


def main(argv=None, *, backends=None) -> int:
    args = parser().parse_args(argv)
    action = args.action
    try:
        if args.all and action != "uninstall":
            raise LifecycleError(Exit.INPUT, "ALL_REQUIRES_UNINSTALL")
        if action == "version":
            _emit(_report(action, supported_adapters=["mailcow_rspamd"],
                          distribution="signed_github_release_supported"), args.json)
            return int(Exit.OK)
        _require_root()
        with lifecycle_lock():
            if backends is None:
                if __package__:
                    from adapters.mailcow import mailcow_setup as setup
                else:
                    import mailcow_setup as setup
                installed_root = setup.installed_storage_root(__file__)
                if installed_root is not None:
                    if args.root and Path(args.root).resolve(strict=True) != installed_root:
                        raise LifecycleError(Exit.CONFLICT, "DIFFERENT_MAILSERVER_ROOT")
                    setup.configure_storage(installed_root)
                elif args.root:
                    root = Path(args.root).resolve(strict=True)
                    if (root / "data/conf/osw-adapter").exists() or args.action == "install":
                        setup.configure_storage(setup.mailcow_root(str(root)), fresh=args.action == "install")
            report = _execute(args, registry() if backends is None else backends)
        _emit(report, args.json)
        return report["code"]
    except LifecycleError as exc:
        _emit(_report(action, code=exc.code, reason=exc.reason), args.json)
        return int(exc.code)
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        # Never render foreign exception text or raw subprocess output in JSON.
        _emit(_report(action, code=Exit.FAILED, reason="LOCAL_OPERATION_FAILED",
                      error_type=type(exc).__name__), args.json)
        return int(Exit.FAILED)
    except KeyboardInterrupt:
        _emit(_report(action, code=Exit.PENDING, reason="INTERRUPTED_CHECK_LOCAL_JOURNAL"), args.json)
        return int(Exit.PENDING)


if __name__ == "__main__":
    raise SystemExit(main())
