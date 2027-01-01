"""Mailcow implementation of the generic adapter lifecycle contract."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout, redirect_stderr
import io
import getpass
import hmac
import sys
import os
import platform
from http.client import HTTPSConnection
import json
from urllib.parse import urlsplit
from pathlib import Path
import re
import stat
import subprocess

if __package__:
    from . import mailcow_setup as setup
    from scripts.osw_adapter import Candidate, Context, Discovery, Exit, LifecycleError
else:
    import mailcow_setup as setup
    from osw_adapter import Candidate, Context, Discovery, Exit, LifecycleError


@contextmanager
def _quiet():
    previous = setup.QUIET_COMMANDS
    setup.QUIET_COMMANDS = True
    try:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            yield
    finally:
        setup.QUIET_COMMANDS = previous


def _safe_key() -> str:
    setup._safe_parents(setup.SECRET)
    setup.mount._trusted_directory(setup.SECRET.parent)
    try:
        info = setup.SECRET.lstat()
    except FileNotFoundError:
        raise ValueError("missing Engine key") from None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("unsafe Engine key")
    key = setup.checked_regular(setup.SECRET).decode("utf-8").strip()
    if len(key) < 32 or any(ch.isspace() or ord(ch) < 33 for ch in key):
        raise ValueError("invalid Engine key")
    return key


def _uninstall_inventory(ctx: Context) -> tuple[list[Path], list[Path]]:
    """Only enumerate known, dedicated OSW storage. Never follow links/mounts."""
    if __package__:
        from scripts import osw_adapter as manager
    else:
        import osw_adapter as manager
    pkg, distribution, trust = manager._signed_modules()
    config = manager.read_config()
    if not config or config["root"] != str(ctx.root) or config["adapter"] != ctx.adapter:
        raise ValueError("Unbound adapter storage")
    setup.mount._trusted_directory(setup.LAUNCHER.parent)
    if (setup.protected_managed_file(setup.LAUNCHER) != setup.launcher_bytes()
            or stat.S_IMODE(setup.LAUNCHER.stat().st_mode) != 0o755):
        raise ValueError("Global adapter launcher ownership not verified")
    if os.path.lexists(setup.JOURNAL) or os.path.lexists(setup.LEGACY_BACKUP):
        raise ValueError("Pending transaction or adopted legacy integration requires explicit review")

    fixed = {
        setup.SECRET, setup.STATE, setup.UPDATE_BACKUP, manager.CONFIG,
        manager.PUBLISHER_TRUST, manager.RELEASE_HISTORY,
        distribution.INSTALLED_RELEASE,
        distribution.INSTALLED_RELEASE.with_name("status-installation-id"),
        setup.mount.POLICY_DIRECTORY / setup.mount.POLICY_FILENAME,
        *(setup.RUNTIME / Path(name).name for name in pkg.RUNTIME_MODULES),
    }
    if setup.STORAGE_ROOT is not None:
        ignore = setup.STORAGE_ROOT / ".gitignore"
        if setup.checked_regular(ignore) != setup.STORAGE_IGNORE:
            raise ValueError("Local adapter storage ownership marker is missing or changed")
        fixed.add(ignore)
        fixed.update(setup.adapter_file(ctx.root, rel) for rel in setup.FILES.values())
        fixed.update(setup._control_reference(path) for path in
                     (setup.LAUNCHER, setup.SERVICE, setup.TIMER, ctx.root / setup.mount.OVERRIDE_NAME))
        if setup.STORAGE_ROOT != ctx.root / "data/conf/osw-adapter":
            raise ValueError("Different Mailcow storage root")
        roots = (setup.STORAGE_ROOT,)
    else:
        roots = (setup.RUNTIME, setup.SECRET.parent, manager.CONFIG.parent,
                 distribution.RELEASES.parent, manager.BACKUP_DIR.parent.parent)
    allowed_dirs = {setup.RUNTIME / "__pycache__", manager.BACKUP_DIR, distribution.RELEASES,
                    setup.mount.POLICY_DIRECTORY}
    if setup.STORAGE_ROOT is None:
        allowed_dirs.add(manager.BACKUP_DIR.parent.parent / "bootstrap")
    for item in fixed | allowed_dirs:
        for directory in item.parents:
            if any(directory == root or directory.is_relative_to(root) for root in roots):
                allowed_dirs.add(directory)
    runtime_modules = {Path(name).stem for name in pkg.RUNTIME_MODULES}
    release_directories = {""}
    for name in (*pkg.ASSETS, *pkg.LEGACY_ASSETS):
        parent = Path(name).parent
        while parent != Path("."):
            release_directories.add(parent.as_posix())
            parent = parent.parent
    # Refuse mountpoints, including bind mounts on the same filesystem.
    # A missing/unreadable kernel inventory is a failure, not permission to delete.
    mounted = set()
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if len(fields) < 10:
            raise ValueError("Invalid kernel mount inventory")
        mountpoint = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
        mounted.add(Path(mountpoint))
    if not mounted:
        raise ValueError("Missing kernel mount inventory")

    def release_path(path: Path, *, directory: bool) -> bool:
        if not path.is_relative_to(distribution.RELEASES):
            return False
        parts = path.relative_to(distribution.RELEASES).parts
        if not parts or not re.fullmatch(r"adapter-mailcow-rspamd-\d+\.\d+\.\d+-(?:stable|beta)-[a-f0-9]{64}", parts[0]):
            return False
        rel = "/".join(parts[1:])
        if directory:
            return rel in release_directories
        return rel in (*pkg.ASSETS, *pkg.LEGACY_ASSETS,
                       ".opensigweave-mailcow-source.json")

    files, directories = [], []
    def visit(path: Path) -> None:
        info = path.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or path in mounted:
            raise ValueError("Unsafe adapter storage entry")
        if stat.S_ISDIR(info.st_mode):
            if path not in allowed_dirs and path not in roots and not release_path(path, directory=True):
                raise ValueError("Unrecognized adapter storage directory")
            directories.append(path)
            for child in sorted(path.iterdir()):
                visit(child)
        else:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Unsafe adapter storage file")
            backup = (path.parent == manager.BACKUP_DIR and
                      re.fullmatch(r"\d+-[a-f0-9]{32}\.json", path.name))
            bytecode = (path.parent == setup.RUNTIME / "__pycache__" and
                        any(re.fullmatch(re.escape(name) + r"\.cpython-\d+(?:\.opt-[12])?\.pyc", path.name)
                            for name in runtime_modules))
            if path not in fixed and not backup and not bytecode and not release_path(path, directory=False):
                raise ValueError("Unrecognized adapter storage file")
            files.append(path)

    for root in roots:
        if os.path.lexists(root):
            setup.mount._trusted_directory(root, mailcow_root=root)
            if any(p == root or p.is_relative_to(root) for p in mounted):
                raise ValueError("Adapter storage contains a mounted filesystem")
            visit(root)
    return files, directories


def _remove_uninstall_inventory(ctx: Context) -> None:
    if __package__:
        from scripts import osw_adapter as manager
    else:
        import osw_adapter as manager
    files, directories = _uninstall_inventory(ctx)
    # Delete only the validated entries, not a recursive rm of an arbitrary path.
    # Retain the launcher/config/runtime until the data deletion succeeds.
    def order(path):
        return (3 if path.name == ".gitignore" else 2 if path == manager.CONFIG else
                1 if path.is_relative_to(setup.RUNTIME) else 0, str(path))
    launcher_target = setup._control_reference(setup.LAUNCHER)
    for path in sorted(files, key=order):
        if path == launcher_target:
            continue
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
            raise ValueError("Adapter storage changed during uninstall")
        path.unlink()
        setup.mount._fsync_directory(path.parent)
    if setup.protected_managed_file(setup.LAUNCHER) != setup.launcher_bytes():
        raise ValueError("Global adapter launcher changed during uninstall")
    setup.remove_managed_file(setup.LAUNCHER)
    setup.mount._fsync_directory(setup.LAUNCHER.parent)
    for path in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        path.rmdir()
        setup.mount._fsync_directory(path.parent)


class MailcowLifecycle:
    def __init__(self):
        self._provisioning_key: str | None = None
        self._compatibility_facts: dict | None = None

    @staticmethod
    def _validate_key(value: str) -> str:
        if (not isinstance(value, str) or not 32 <= len(value) <= 4096
                or any(ch.isspace() or not 33 <= ord(ch) <= 126 for ch in value)):
            raise LifecycleError(Exit.INPUT, "INVALID_ENGINE_KEY")
        return value

    def prepare_credentials(self, ctx: Context, *, action: str, engine_url: str | None,
                            key_file: Path | None, adopt: bool) -> None:
        """Resolve credentials without writing any new secret or logging it."""
        self._provisioning_key = None
        state = self.discover(ctx)
        if state.state in ("interrupted", "conflict"):
            raise LifecycleError(Exit.RECOVERY if state.state == "interrupted" else Exit.CONFLICT,
                                 "CREDENTIAL_PREFLIGHT_BLOCKED")
        if state.state == "damaged" and action != "repair":
            raise LifecycleError(Exit.INTEGRITY, "DAMAGED_INSTALLATION_REQUIRES_REPAIR")
        try:
            if __package__:
                from scripts import osw_adapter as manager
            else:
                import osw_adapter as manager
            provided = None
            if key_file is not None:
                if not key_file.is_absolute():
                    raise LifecycleError(Exit.INPUT, "ABSOLUTE_KEY_FILE_REQUIRED")
                raw = manager._read_private(key_file, limit=4097)
                if raw is None:
                    raise LifecycleError(Exit.INPUT, "ENGINE_KEY_FILE_MISSING")
                provided = self._validate_key(raw.decode("ascii").removesuffix("\n"))
            if os.path.lexists(setup.SECRET):
                existing = self._validate_key(_safe_key())
                if provided is not None and not hmac.compare_digest(existing, provided):
                    raise LifecycleError(Exit.CONFLICT, "EXISTING_ENGINE_KEY_REPLACEMENT_REFUSED")
                self._provisioning_key = existing
                return
            if state.revision:
                raise LifecycleError(Exit.INTEGRITY, "MANAGED_ENGINE_KEY_MISSING")
            if state.state == "legacy":
                if action != "install" or not adopt:
                    raise LifecycleError(Exit.PENDING, "EXPLICIT_LEGACY_ADOPTION_REQUIRED")
                raw = setup.checked_regular(ctx.root / "data/conf/rspamd/rspamd.conf.local")
                _, legacy = setup.extract_unmanaged_config(raw.decode("utf-8"), self._url(ctx, engine_url))
                existing = self._validate_key(legacy["engine_api_key"])
                if provided is not None and not hmac.compare_digest(existing, provided):
                    raise LifecycleError(Exit.CONFLICT, "LEGACY_ENGINE_KEY_REPLACEMENT_REFUSED")
                self._provisioning_key = existing
                return
            if state.state != "absent" or action != "install":
                raise LifecycleError(Exit.INPUT, "ENGINE_KEY_PROVISIONING_REQUIRES_INSTALL")
            self._url(ctx, engine_url)
            if provided is None:
                if not sys.stdin.isatty():
                    raise LifecycleError(Exit.INPUT, "MASKED_TTY_OR_PROTECTED_KEY_FILE_REQUIRED")
                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    provided = getpass.getpass("Paste ENGINE_API_KEY (input hidden): ")
            self._provisioning_key = self._validate_key(provided)
        except LifecycleError:
            raise
        except (OSError, ValueError, UnicodeError, TypeError, KeyError, getpass.GetPassWarning, EOFError):
            raise LifecycleError(Exit.INPUT, "ENGINE_CREDENTIAL_PREFLIGHT_FAILED") from None

    def resolve_root(self, value: str) -> Path:
        try:
            return setup.mailcow_root(value)
        except ValueError as exc:
            reason = str(exc)
            # Mailcow's ACL preflight has already sanitized the diagnostic.
            # Preserve the exact rejecting path, not arbitrary exception text.
            if reason.startswith("OSW-BST-002 path=") and len(reason) <= 1200 and all(
                    32 <= ord(ch) < 127 for ch in reason):
                raise LifecycleError(Exit.INTEGRITY, reason) from None
            raise LifecycleError(Exit.UNAVAILABLE, "MAILCOW_PROJECT_UNAVAILABLE") from None
        except (OSError, subprocess.SubprocessError):
            raise LifecycleError(Exit.UNAVAILABLE, "MAILCOW_PROJECT_UNAVAILABLE") from None

    def default_root(self) -> str | None:
        state = setup.load_state()
        return state["root"] if state else None

    def _state(self, ctx: Context) -> dict:
        state = setup.load_state()
        if not state or state["root"] != str(ctx.root):
            raise LifecycleError(Exit.CONFLICT, "MATCHING_MANAGED_STATE_REQUIRED")
        return state

    def discover(self, ctx: Context) -> Discovery:
        try:
            if setup.checked_regular(setup.JOURNAL) is not None:
                # The actual recovery operation validates the bound root.
                return Discovery("interrupted", findings=("TRANSACTION_JOURNAL_PRESENT",))
            state = setup.load_state()
            if state is None:
                base = ctx.root / "data/conf/rspamd"
                config = setup.checked_regular(base / "rspamd.conf.local")
                raw = config.decode("utf-8") if config else ""
                if setup.BEGIN in raw or setup.END in raw:
                    return Discovery("conflict", findings=("MANAGED_BLOCK_WITHOUT_STATE",))
                if re.search(r"(?m)^\s*opensigweave\s*\{", raw):
                    return Discovery("legacy", findings=("MANUAL_CONFIG_REQUIRES_REVIEW",))
                if any(os.path.lexists(base / rel) for rel in (*setup.FILES.values(), setup.POLICY_REL)):
                    return Discovery("conflict", findings=("UNTRACKED_ADAPTER_RESOURCES",))
                if any(os.path.lexists(path) for path in (setup.SERVICE, setup.TIMER, setup.LEGACY_BACKUP)):
                    return Discovery("conflict", findings=("UNTRACKED_MANAGEMENT_RESOURCES",))
                setup._check_mount_plan(ctx.root, None)
                return Discovery("absent")
            if state["root"] != str(ctx.root):
                return Discovery("conflict", findings=("DIFFERENT_MAILSERVER_ROOT",))
            revision = state["revision"]
            activation = state.get("activation_status")
            layout = "external" if state.get("override_hash") else "legacy"
            if activation == "uncertain":
                return Discovery("damaged", revision, activation, "failed", layout,
                                 ("UNCERTAIN_RUNTIME",))
            try:
                _safe_key()
                with _quiet():
                    setup.status(ctx.root, allow_legacy_migration=True)
                if layout == "legacy" and setup._legacy_policy_untrusted(ctx.root):
                    return Discovery("migration_required", revision, activation, "pending", layout,
                                     ("LEGACY_POLICY_OWNERSHIP_CHANGED",))
                if not state.get("manager_hash"):
                    return Discovery("migration_required", revision, activation, "pending", layout,
                                     ("LEGACY_MANAGEMENT_RUNTIME",))
                return Discovery("managed", revision, activation,
                                 "verified" if activation == "configured-unverified" else "pending",
                                 layout, ("SMTP_NOT_VERIFIED",))
            except (OSError, ValueError, subprocess.SubprocessError, UnicodeError):
                return Discovery("damaged", revision, activation, "failed", layout,
                                 ("MANAGED_RESOURCE_VALIDATION_FAILED",))
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, UnicodeError):
            return Discovery("conflict", findings=("LOCAL_STATE_OR_RESOURCE_CONFLICT",))

    def verify_source(self, candidate: Candidate) -> None:
        try:
            # The source directory alone being protected is insufficient:
            # every nested parent and artifact must be protected as well.
            names = (*setup.FILES, "scripts/sync_domain_policy.py",
                     "scripts/mailcow_setup.py", setup.MOUNT_HELPER, setup.LOCK_HELPER,
                     setup.MANAGER_HELPER, setup.LIFECYCLE_HELPER, setup.PACKAGE_HELPER,
                     setup.DISTRIBUTION_HELPER, setup.TRUST_HELPER,
                     ".opensigweave-mailcow-source.json")
            for name in names:
                path = candidate.source / setup.SOURCE_PATHS.get(name, name)
                setup.mount._trusted_directory(path.parent)
                if setup.mount._protected_regular(path) is None:
                    raise ValueError("Missing protected release artifact")
            setup._assert_source(candidate.source, candidate.revision)
        except (OSError, ValueError, UnicodeError):
            raise LifecycleError(Exit.INTEGRITY, "PINNED_SOURCE_VALIDATION_FAILED") from None

    def _url(self, ctx: Context, provided: str | None) -> str:
        state = setup.load_state()
        value = provided or (state.get("engine_url") if state else None)
        if not value:
            raise LifecycleError(Exit.INPUT, "ENGINE_URL_REQUIRED")
        try:
            url = setup.engine_url(value)
        except (ValueError, TypeError):
            raise LifecycleError(Exit.INPUT, "INVALID_ENGINE_URL") from None
        if state and state["root"] != str(ctx.root):
            raise LifecycleError(Exit.CONFLICT, "DIFFERENT_MAILSERVER_ROOT")
        if state and url != state["engine_url"]:
            raise LifecycleError(Exit.CONFLICT, "ENGINE_CHANGE_REQUIRES_SEPARATE_MIGRATION")
        return url

    @staticmethod
    def _probe(args: list[str], cwd: Path) -> str:
        # Fixed commands, no shell and no secret in arguments. Do not expose
        # command output or environment to status consumers.
        if args[:2] == ["docker", "compose"] and len(args) > 2 and args[2] != "version":
            if __package__:
                from . import mailcow_compose_snapshot as snapshot
            else:
                import mailcow_compose_snapshot as snapshot
            if snapshot.approved(cwd):
                args = snapshot.command(cwd, args[2:])
                environment = snapshot.environment()
            else:
                environment = None
        else:
            environment = None
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                                check=True, timeout=20,
                                **({"env": environment} if environment is not None else {}))
        if len(result.stdout) > 16384:
            raise ValueError("oversized compatibility probe")
        return result.stdout.strip()

    def compatibility(self, ctx: Context, engine_url: str | None) -> dict:
        self._compatibility_facts = None
        if __package__:
            from scripts import adapter_package as pkg
        else:
            import adapter_package as pkg
        try:
            url = self._url(ctx, engine_url)
            # Do not request or persist a new key during an online check.
            # Initial provisioning will be handled by the bootstrap.
            key = self._provisioning_key if self._provisioning_key is not None else _safe_key()
            os_release = platform.freedesktop_os_release()
            systemd = self._probe(["systemctl", "--version"], ctx.root).splitlines()[0]
            systemd_version = re.fullmatch(r"systemd ([0-9]+)(?: \(([^()]+)\))?(?: .*)?", systemd)
            if not systemd_version:
                raise ValueError("unknown systemd version")
            compose = self._probe(["docker", "compose", "version", "--short"], ctx.root)
            compose = compose.removeprefix("v")
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", compose):
                raise ValueError("unknown Compose version")
            mailcow = self._probe(["git", "rev-parse", "--verify", "HEAD"], ctx.root)
            if not pkg.COMMIT.fullmatch(mailcow):
                raise ValueError("unknown Mailcow revision")
            rspamd_output = self._probe(["docker", "compose", "exec", "-T",
                                         "rspamd-mailcow", "rspamd", "--version"], ctx.root)
            match = re.search(r"(?m)^Rspamd daemon version ([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9][A-Za-z0-9.-]*)?)\s*$",
                              rspamd_output)
            if not match:
                raise ValueError("unknown Rspamd version")
            # Version metadata is informational. Let the actual daemon load
            # its effective configuration before package compatibility can
            # proceed; the install transaction then tests the staged adapter.
            self._probe(["docker", "compose", "exec", "-T",
                         "rspamd-mailcow", "rspamadm", "configtest"], ctx.root)
            endpoint = urlsplit(url)
            conn = HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=15)
            try:
                # Direct authenticated HTTPS, no redirect, no proxy,
                # and no access token in URL or subprocess arguments.
                conn.request("GET", "/api/v1/engine/compatibility",
                             headers={"X-Engine-Key": key, "Accept": "application/json",
                                      "Accept-Encoding": "identity"})
                response = conn.getresponse()
                if response.status != 200 or response.getheader("Content-Encoding") not in (None, "identity"):
                    raise ValueError("engine compatibility unavailable")
                body = response.read(4097)
                if len(body) > 4096:
                    raise ValueError("engine compatibility response too large")
                engine = json.loads(body, object_pairs_hook=pkg._unique)
            finally:
                conn.close()
            if (not isinstance(engine, dict) or set(engine) !=
                    {"schema_version", "engine_version", "source_commit", "engine_api", "policy_write"}
                    or type(engine["schema_version"]) is not int or engine["schema_version"] != 1
                    or engine["engine_api"] != "v1" or engine["policy_write"] != "v2"
                    or not pkg._match(pkg.COMMIT, engine["source_commit"])):
                raise ValueError("unsupported Engine contract")
            profile = {"os_id": os_release["ID"], "os_version": os_release["VERSION_ID"],
                      "architecture": platform.machine(), "python": platform.python_version(),
                      "systemd": systemd_version.group(2) or systemd_version.group(1),
                      "compose": compose, "mailcow": mailcow, "rspamd": match.group(1),
                      "engine_version": engine["engine_version"]}
            pkg._profile(profile, evidence=False)
            reviewed_rspamd = re.fullmatch(r"4\.2\.3(?:[-+][A-Za-z0-9.-]+)?", match.group(1))
            result = dict(profile, rspamd_capabilities=["rspamadm_configtest"],
                          rspamd_compatibility_warning=(
                              None if reviewed_rspamd else
                              "Version is outside the source-reviewed baseline; runtime configtest passed"))
            self._compatibility_facts = profile.copy()
            return result
        except (OSError, ValueError, UnicodeError, KeyError, TypeError, IndexError,
                subprocess.SubprocessError):
            raise LifecycleError(Exit.UNAVAILABLE, "COMPATIBILITY_FACTS_UNAVAILABLE") from None

    def plan(self, ctx: Context, candidate: Candidate, *, engine_url: str | None,
             adopt: bool, failure_policy: str | None) -> None:
        self._url(ctx, engine_url)
        if not setup._systemd_available():
            raise LifecycleError(Exit.UNAVAILABLE, "SYSTEMD_REQUIRED")
        try:
            setup.diff(ctx.root, candidate.source, candidate.revision)
        except (OSError, ValueError, subprocess.SubprocessError, UnicodeError):
            raise LifecycleError(Exit.INTEGRITY, "MAILCOW_PREFLIGHT_FAILED") from None

    def apply(self, ctx: Context, candidate: Candidate, *, engine_url: str | None,
              adopt: bool, failure_policy: str | None,
              protected_engine_key: bool = False) -> None:
        self.verify_source(candidate)
        url = self._url(ctx, engine_url)
        if setup.load_state():
            _safe_key()
        try:
            setup.prepare(ctx.root, candidate.source, candidate.revision, url,
                          failure_policy, adopt_unmanaged=adopt,
                          engine_key=self._provisioning_key,
                          protected_engine_key=protected_engine_key)
            setup.activate(ctx.root)
        except (OSError, ValueError, subprocess.SubprocessError, UnicodeError) as exc:
            # Preserve the ACL verifier's bounded path-specific diagnosis
            # without exposing arbitrary subprocess output or secrets.
            reason = str(exc)
            if (reason.startswith("OSW-BST-002 path=") and len(reason) <= 1200
                    and all(32 <= ord(ch) < 127 for ch in reason)):
                raise LifecycleError(Exit.INTEGRITY, reason) from None
            code = Exit.RECOVERY if os.path.lexists(setup.JOURNAL) else Exit.FAILED
            raise LifecycleError(code, "MAILCOW_APPLY_FAILED_CHECK_LOCAL_STATE") from None
        finally:
            self._provisioning_key = None

    def plan_protected_key_migration(self, ctx: Context) -> dict:
        try:
            with _quiet():
                return setup.plan_protected_key_migration(ctx.root)
        except (OSError, ValueError, subprocess.SubprocessError, UnicodeError) as exc:
            reason = str(exc)
            # Do not expose arbitrary host paths or secret-bearing failures.
            allowed = {
                "PROTECTED_KEY_MIGRATION_MANAGED_INSTALL_REQUIRED",
                "PROTECTED_KEY_ALREADY_CONFIGURED",
                "PROTECTED_KEY_MIGRATION_ACTIVE_EXTERNAL_MOUNT_REQUIRED",
                "PROTECTED_KEY_MIGRATION_OVERRIDE_CHANGED",
                "PROTECTED_KEY_MIGRATION_CONFIG_CHANGED",
                "PROTECTED_KEY_MIGRATION_FOREIGN_KEY_PATH",
                "PROTECTED_KEY_MIGRATION_PARENT_NOT_PRIVATE",
            }
            if reason in allowed:
                raise LifecycleError(Exit.INTEGRITY, reason) from None
            if reason.startswith("OSW-BST-002 path=") and len(reason) <= 1200 and all(
                    32 <= ord(ch) < 127 for ch in reason):
                raise LifecycleError(Exit.INTEGRITY, reason) from None
            raise LifecycleError(Exit.INTEGRITY, "PROTECTED_KEY_MIGRATION_PREFLIGHT_FAILED") from None

    def migrate_protected_key(self, ctx: Context) -> None:
        self._call(setup.migrate_protected_engine_key, ctx)

    def repair(self, ctx: Context, candidate: Candidate) -> None:
        """Restore only absent, hash-proven immutable files; never overwrite drift."""
        self.verify_source(candidate)
        state = self._state(ctx)
        if state["revision"] != candidate.revision:
            raise LifecycleError(Exit.CONFLICT, "REPAIR_REQUIRES_INSTALLED_REVISION")
        setup._require_no_pending_transaction()
        _safe_key()
        setup._verify_managed_units(state)
        setup._require_legacy_backup(state)
        setup._check_mount_plan(ctx.root, state)
        config = setup.checked_regular(ctx.root / "data/conf/rspamd/rspamd.conf.local")
        if config is None or setup.split_config(config.decode(), state, key=_safe_key())[1] is None:
            raise LifecycleError(Exit.INTEGRITY, "REPAIR_CONFIG_NOT_TRUSTED")
        values = setup._assert_source(candidate.source, candidate.revision)
        entries = [(setup.adapter_file(ctx.root, rel), name, state["files"][name], 0o644)
                   for name, rel in setup.FILES.items()]
        for path, name, label, mode in (
            (setup.RUNTIME / "sync_domain_policy.py", "scripts/sync_domain_policy.py", "sync_hash", 0o644),
            (setup.RUNTIME / "mailcow_setup.py", "scripts/mailcow_setup.py", "installer_hash", 0o755),
            (setup.RUNTIME / "mailcow_policy_mount.py", setup.MOUNT_HELPER, "mount_hash", 0o644),
            (setup.RUNTIME / "adapter_lock.py", setup.LOCK_HELPER, "lock_hash", 0o644),
            *setup._manager_assets(),
        ):
            if state.get(label):
                entries.append((path, name, state[label], mode))
        missing = []
        for path, name, expected, mode in entries:
            setup._safe_parents(path)
            if setup.digest(values[name]) != expected:
                raise LifecycleError(Exit.INTEGRITY, "REPAIR_SOURCE_DIFFERS_FROM_INSTALLED_HASH")
            current = setup.checked_regular(path)
            if current is None:
                missing.append((path, values[name], mode))
            elif setup.digest(current) != expected:
                raise LifecycleError(Exit.INTEGRITY, "LOCAL_FILE_MODIFIED_REPAIR_REFUSED")
        launcher = setup.checked_regular(setup.LAUNCHER)
        if state.get("launcher_hash"):
            expected = setup.launcher_bytes()
            if setup.digest(expected) != state["launcher_hash"] or (launcher is not None and launcher != expected):
                raise LifecycleError(Exit.INTEGRITY, "LOCAL_LAUNCHER_MODIFIED_REPAIR_REFUSED")
            if launcher is None:
                missing.append((setup.LAUNCHER, expected, 0o755))
        missing_refs = (setup.STORAGE_ROOT is not None and state.get("override_hash") and
                        setup.rspamd_references(ctx.root) != sorted(setup.FILES.values()))
        if not missing and not missing_refs:
            raise LifecycleError(Exit.CONFLICT, "NO_REPAIRABLE_MISSING_IMMUTABLE_FILES")
        before = setup._snapshot(ctx.root)
        setup.atomic(setup.JOURNAL, before, 0o600)
        try:
            for path, data, mode in missing:
                if setup.checked_regular(path) is not None:
                    raise LifecycleError(Exit.CONFLICT, "REPAIR_TARGET_APPEARED")
                if path == setup.LAUNCHER and setup.STORAGE_ROOT is None:
                    setup.mount._create_exclusive(path, data, mode=mode)
                else:
                    setup.atomic(path, data, mode)
            if missing_refs:
                setup.set_rspamd_references(ctx.root, sorted(setup.FILES.values()))
            setup.run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
                       "rspamadm", "configtest"], ctx.root)
            import json
            state["activation_status"] = "prepared"
            setup.atomic(setup.STATE, (json.dumps(state, sort_keys=True) + "\n").encode(), 0o600)
        except Exception:
            setup._restore_snapshot(ctx.root, before)
            setup.JOURNAL.unlink()
            raise
        setup.JOURNAL.unlink()
        setup.activate(ctx.root)

    def rollback(self, ctx: Context) -> None:
        self._state(ctx)
        _safe_key()
        self._call(setup.rollback_update, ctx)

    def uninstall(self, ctx: Context) -> None:
        self._state(ctx)
        _safe_key()
        self._call(setup.rollback, ctx)

    def uninstall_all(self, ctx: Context) -> None:
        """Remove verified mail integration first, then dedicated local data."""
        try:
            state = setup.load_state()
            if state is not None and (not state.get("override_hash")
                    or self.discover(ctx).integrity != "verified"):
                raise ValueError("Verified active external layout required")
            _uninstall_inventory(ctx)
            if state is not None:
                self.uninstall(ctx)
            if setup.STORAGE_ROOT is not None and setup.rspamd_references(ctx.root):
                raise ValueError("Rspamd adapter references remain present")
            if self.discover(ctx).state != "absent":
                raise ValueError("Mailcow integration remains present")
            if os.path.lexists(setup.TIMER.parent / "timers.target.wants" / setup.TIMER.name):
                raise ValueError("Policy timer activation link remains present")
            setup._verify_no_active_mount(ctx.root)
            setup.run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
                       "rspamadm", "configtest"], ctx.root)
            _remove_uninstall_inventory(ctx)
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
            code = Exit.RECOVERY if os.path.lexists(setup.JOURNAL) else Exit.FAILED
            raise LifecycleError(code, "FULL_UNINSTALL_BLOCKED_REVIEW_LOCAL_STATE") from None

    def report_candidate(self, ctx: Context, package, *, exact: bool) -> bool:
        """Explicit outbound diagnostics only; never installs a release."""
        try:
            if __package__:
                from . import sync_domain_policy as sync
            else:
                import sync_domain_policy as sync
            if setup.STORAGE_ROOT is not None:
                # The verified bootstrap runs from a private staging directory.
                sync.configure_status_storage(setup.STORAGE_ROOT)
            state = self._state(ctx)
            candidate = {"result": "failed", "scope": "exact" if exact else "latest"}
            if self._compatibility_facts is not None:
                candidate["profile"] = self._compatibility_facts.copy()
            if package is not None:
                m = package.manifest
                candidate.update(result="verified", version=m["adapter_version"],
                                 revision=m["source_commit"], manifest_sha256=package.manifest_sha256,
                                 expires_at=m["expires_at"])
            url = state["engine_url"].removesuffix(setup.ENGINE_SUFFIX) + "/api/v1/mail/domain-policy"
            return sync.report_host_status(url, _safe_key(), setup._policy_path(ctx.root, state),
                                           sync_success=None, candidate=candidate)
        except (OSError, ValueError, UnicodeError, KeyError, TypeError, LifecycleError):
            return False

    def sync(self, ctx: Context) -> None:
        state = self._state(ctx)
        if self.discover(ctx).integrity != "verified":
            raise LifecycleError(Exit.INTEGRITY, "VERIFIED_ACTIVE_INSTALLATION_REQUIRED")
        try:
            setup.sync_policy(ctx.root, state["engine_url"])
        except (OSError, ValueError, subprocess.SubprocessError):
            raise LifecycleError(Exit.UNAVAILABLE, "POLICY_SYNC_FAILED_LAST_GOOD_RETAINED") from None

    def recover(self, ctx: Context) -> None:
        # Validate root before recovery can stop any systemd units.
        import json
        try:
            data = json.loads(setup.checked_regular(setup.JOURNAL))
            if data["root"] != str(ctx.root):
                raise ValueError("foreign root")
        except (OSError, ValueError, TypeError, KeyError):
            raise LifecycleError(Exit.INTEGRITY, "INVALID_OR_FOREIGN_RECOVERY_JOURNAL") from None
        self._call(setup.recover, ctx)

    def backup(self, ctx: Context) -> bytes:
        self._state(ctx)
        if self.discover(ctx).integrity != "verified":
            raise LifecycleError(Exit.INTEGRITY, "VERIFIED_INSTALLATION_REQUIRED")
        return setup._snapshot(ctx.root)

    @staticmethod
    def _call(function, ctx):
        try:
            function(ctx.root)
        except (OSError, ValueError, subprocess.SubprocessError, UnicodeError):
            code = Exit.RECOVERY if os.path.lexists(setup.JOURNAL) else Exit.FAILED
            raise LifecycleError(code, "MAILCOW_OPERATION_FAILED_CHECK_LOCAL_STATE") from None
