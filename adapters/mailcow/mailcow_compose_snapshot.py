"""Explicitly approved, root-owned Compose input for Mailcow lifecycle commands.

Approval only accepts a separately reviewed protected JSON document, NEVER a
root-run rendering from an untrusted Mailcow directory. The pinned Compose
file has no implicit .env, override or project-directory discovery.

Transactional lifecycle guarantees:
- Exclusive non-blocking host lock serializes concurrent mutations.
- Pre- and post-update integrity verification on every state transition.
- Durable append-only JSONL transaction log (no secrets or Compose payloads).
- Journaled atomic replacement with automatic rollback on activation failure.
- Explicit crash recovery and previous-generation rollback.
- Read-only stale snapshot detection against tracked Mailcow config files
  without modifying Mailcow permissions, owners, or ACLs.
"""
import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

if __package__:
    from . import mailcow_policy_mount as mount
else:
    import mailcow_policy_mount as mount

STORE = Path("/var/lib/opensigweave-adapter/private/compose-snapshot")
SOURCE = STORE / "compose.json"
RECEIPT = STORE / "approval.json"
EMPTY_ENV = STORE / "empty.env"
PENDING = STORE / "replace-pending.json"
TRACKED_MAILCOW_CONFIGS = (
    "docker-compose.yml",
    "docker-compose.override.yml",
    "mailcow.conf",
)
MAX_DOCUMENT = 2 * 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
INDIRECT = frozenset({"include", "extends", "env_file", "build", "develop",
                      "configs", "secrets", "credential_spec"})
RSPAMD_PRIVILEGE = frozenset({"privileged", "pid", "ipc", "network_mode",
                              "volumes_from", "devices", "device_cgroup_rules",
                              "security_opt", "cap_add"})


def _previous_source() -> Path:
    return STORE / "previous-compose.json"


def _previous_receipt() -> Path:
    return STORE / "previous-approval.json"


def _tx_log() -> Path:
    return STORE / "transactions.jsonl"


def _lock_file() -> Path:
    return STORE / ".transaction.lock"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _error(code: str, reason: str) -> ValueError:
    return ValueError(f"OSW-BST-002 code={code} reason={reason}")


def _ensure_no_symlink(path: Path) -> None:
    if os.path.islink(path):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_SYMLINK_REJECTED")


def _private_directory() -> None:
    _ensure_no_symlink(STORE)
    mount._trusted_directory(STORE)
    st = STORE.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_STORE_NOT_PRIVATE")


@contextmanager
def _transaction_lock():
    """Serialize all mutating snapshot lifecycle operations without blocking."""
    _private_directory()
    lock_path = _lock_file()
    _ensure_no_symlink(lock_path)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_SYMLINK_REJECTED") from None
        raise
    try:
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                raise _error("OSW-SNP-006", "COMPOSE_SNAPSHOT_LOCKED") from None
            raise
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _log_transaction(
    event: str,
    *,
    tx_id: str,
    root: Path,
    old_sha256: str | None = None,
    new_sha256: str | None = None,
    outcome: str = "ok",
    error_code: str | None = None,
    reason: str | None = None,
) -> None:
    """Append a durable, secret-free transaction audit record."""
    _private_directory()
    log_path = _tx_log()
    _ensure_no_symlink(log_path)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tx_id": tx_id,
        "event": event,
        "root": str(root),
        "old_sha256": old_sha256,
        "new_sha256": new_sha256,
        "outcome": outcome,
        "error_code": error_code,
        "reason": reason,
    }
    line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(log_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_SYMLINK_REJECTED") from None
        raise
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    mount._fsync_directory(STORE)


def read_transaction_log(limit: int = 100) -> list[dict]:
    """Return the most recent durable transaction log entries."""
    log_path = _tx_log()
    if not os.path.lexists(log_path):
        return []
    _private_directory()
    _ensure_no_symlink(log_path)
    raw = mount._protected_regular(log_path, limit=MAX_DOCUMENT)
    if raw is None:
        return []
    entries = []
    for line in raw.decode("utf-8", errors="strict").splitlines():
        if not line.strip():
            continue
        entries.append(json.loads(line))
    return entries[-limit:] if limit > 0 else entries


def mailcow_config_fingerprints(root: Path) -> dict[str, str]:
    """Read-only SHA-256 fingerprints of tracked Mailcow config files.

    Never executes Compose, never follows symlinks, and never modifies
    Mailcow permissions, owners, or ACLs.
    """
    fingerprints: dict[str, str] = {}
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(root, dir_flags)
    except OSError:
        return fingerprints
    try:
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        for rel in TRACKED_MAILCOW_CONFIGS:
            try:
                fd = os.open(rel, file_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    fingerprints[rel] = "<symlink>"
                else:
                    fingerprints[rel] = "<unreadable>"
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    fingerprints[rel] = "<nonregular>"
                    continue
                if st.st_size > MAX_DOCUMENT:
                    fingerprints[rel] = "<oversized>"
                    continue
                chunks = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOCUMENT:
                        fingerprints[rel] = "<oversized>"
                        chunks = None
                        break
                    chunks.append(chunk)
                if chunks is not None:
                    fingerprints[rel] = _sha(b"".join(chunks))
            finally:
                os.close(fd)
    finally:
        os.close(dir_fd)
    return fingerprints


def validate(data: bytes) -> dict:
    if not data or len(data) > MAX_DOCUMENT:
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_INVALID_SIZE")
    try:
        config = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_INVALID_JSON") from None
    if not isinstance(config, dict):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_INVALID_PROJECT")
    name = config.get("name")
    services = config.get("services")
    if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", name)
            or not isinstance(services, dict) or "rspamd-mailcow" not in services):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_INVALID_PROJECT")
    for service_name, service in services.items():
        if not isinstance(service, dict):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_SERVICE_INVALID")
        if service_name == "rspamd-mailcow" and any(
                service.get(key) not in (None, False, [], "") for key in RSPAMD_PRIVILEGE):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_RSPAMD_PRIVILEGE")
        volumes = service.get("volumes", [])
        if not isinstance(volumes, list):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_MOUNTS_INVALID")
        for volume in volumes:
            if not isinstance(volume, dict):
                raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_MOUNTS_INVALID")
            if volume.get("type") == "bind":
                source = volume.get("source")
                if (not isinstance(source, str) or not source.startswith("/")
                        or ".." in Path(source).parts):
                    raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_RELATIVE_BIND")
                source_path = Path(source)
                resolved = Path(os.path.realpath(source))
                private = STORE.parent
                docker_socket_paths = (Path("/run/docker.sock"), Path("/var/run/docker.sock"))
                try:
                    source_is_socket = stat.S_ISSOCK(os.stat(source).st_mode)
                except OSError:
                    source_is_socket = False
                docker_socket_source = (
                    source_path in docker_socket_paths
                    or resolved in docker_socket_paths
                    or source_path.name == "docker.sock"
                    or resolved.name == "docker.sock"
                    or source_is_socket
                )
                if (docker_socket_source
                        or resolved == private or private in resolved.parents
                        or resolved in private.parents):
                    permitted_key = (
                        service_name == "rspamd-mailcow"
                        and resolved == mount.KEY_DIRECTORY
                        and volume.get("target") == mount.KEY_TARGET
                        and volume.get("read_only") is True
                    )
                    if not permitted_key:
                        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_PROTECTED_SOURCE")

    def walk(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in INDIRECT:
                    raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_INDIRECT_INPUT")
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
        elif isinstance(value, str) and ("$" + "{" in value or "$(" in value):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_INTERPOLATION")

    walk(config)
    return config


def has_pending() -> bool:
    return os.path.lexists(PENDING)


def approved(root: Path) -> bool:
    if not any(os.path.lexists(p) for p in (SOURCE, RECEIPT, EMPTY_ENV, PENDING)):
        return False
    read(root)
    return True


def _parse_receipt(receipt_data: bytes, root: Path, doc: bytes) -> dict:
    try:
        receipt = json.loads(receipt_data)
    except (TypeError, ValueError):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_APPROVAL_INVALID") from None
    allowed_keys = {"root", "sha256", "project", "mailcow_inputs"}
    required_keys = {"root", "sha256", "project"}
    if (not isinstance(receipt, dict)
            or not required_keys <= set(receipt) <= allowed_keys
            or receipt["root"] != str(root)
            or not isinstance(receipt["sha256"], str)
            or not DIGEST.fullmatch(receipt["sha256"])
            or _sha(doc) != receipt["sha256"]):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_APPROVAL_INVALID")
    if "mailcow_inputs" in receipt:
        inputs = receipt["mailcow_inputs"]
        if (not isinstance(inputs, dict)
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in inputs.items())):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_APPROVAL_INVALID")
    return receipt


def read(root: Path, *, allow_pending: bool = False) -> dict:
    _private_directory()
    for p in (SOURCE, RECEIPT, EMPTY_ENV, PENDING):
        _ensure_no_symlink(p)
    if os.path.lexists(PENDING) and not allow_pending:
        raise _error("OSW-SNP-002", "COMPOSE_SNAPSHOT_REPLACEMENT_PENDING")
    doc = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
    receipt_data = mount._protected_regular(RECEIPT, limit=16384)
    env_data = mount._protected_regular(EMPTY_ENV, limit=1)
    if doc is None or receipt_data is None or env_data != b"":
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_MISSING")
    receipt = _parse_receipt(receipt_data, root, doc)
    config = validate(doc)
    if receipt["project"] != config["name"]:
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_PROJECT_CHANGED")
    return config


def check_staleness(root: Path) -> dict:
    """Detect whether tracked Mailcow configuration files changed since approval."""
    read(root)
    receipt_data = mount._protected_regular(RECEIPT, limit=16384)
    receipt = json.loads(receipt_data)
    recorded = receipt.get("mailcow_inputs")
    if recorded is None:
        return {
            "tracked": False,
            "stale": False,
            "changed": [],
            "added": [],
            "removed": [],
        }
    current = mailcow_config_fingerprints(root)
    changed = sorted(k for k in recorded.keys() & current.keys() if recorded[k] != current[k])
    added = sorted(current.keys() - recorded.keys())
    removed = sorted(recorded.keys() - current.keys())
    return {
        "tracked": True,
        "stale": bool(changed or added or removed),
        "changed": changed,
        "added": added,
        "removed": removed,
    }


def require_fresh(root: Path) -> dict:
    """Fail closed if tracked Mailcow config files changed after snapshot approval."""
    info = check_staleness(root)
    if info["stale"]:
        raise _error("OSW-SNP-005", "COMPOSE_SNAPSHOT_STALE")
    return info


def snapshot_status(root: Path) -> dict:
    """Return a secret-free status summary of the protected Compose snapshot."""
    pending = has_pending()
    if not any(os.path.lexists(p) for p in (SOURCE, RECEIPT, EMPTY_ENV, PENDING)):
        return {
            "approved": False,
            "pending": False,
            "has_previous": False,
        }
    if pending:
        return {
            "approved": False,
            "pending": True,
            "has_previous": os.path.lexists(_previous_source()) and os.path.lexists(_previous_receipt()),
        }
    config = read(root)
    receipt = json.loads(mount._protected_regular(RECEIPT, limit=16384))
    staleness = check_staleness(root)
    return {
        "approved": True,
        "pending": False,
        "sha256": receipt["sha256"],
        "project": config["name"],
        "stale": staleness["stale"],
        "tracked_mailcow_configs": staleness["tracked"],
        "changed_files": staleness["changed"],
        "added_files": staleness["added"],
        "removed_files": staleness["removed"],
        "has_previous": os.path.lexists(_previous_source()) and os.path.lexists(_previous_receipt()),
    }


def environment() -> dict[str, str]:
    """Never inherit caller-selected Docker daemon, Compose or plugin inputs."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("COMPOSE_", "DOCKER_", "BUILDKIT_", "LD_"))
           and key not in ("PYTHONPATH", "PYTHONHOME", "BASH_ENV", "ENV")}
    env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    env["HOME"] = "/root"
    env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    return env


def command(root: Path, subcommand: list[str]) -> list[str]:
    read(root)
    if not subcommand or subcommand[0] not in ("config", "ps", "exec", "up", "restart"):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_COMMAND_DENIED")
    forbidden = ("-f", "--file", "-p", "--project-name", "--project-directory",
                 "--env-file", "--profile")
    if any(arg in forbidden or any(arg.startswith(prefix + "=") for prefix in forbidden)
           for arg in subcommand[1:]):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_COMMAND_DENIED")
    return ["docker", "compose", "--project-directory", str(STORE),
            "--env-file", str(EMPTY_ENV), "-f", str(SOURCE), *subcommand]


def _build_receipt(root: Path, sha256: str, project: str, mailcow_inputs: dict[str, str] | None) -> bytes:
    payload: dict = {"root": str(root), "sha256": sha256, "project": project}
    if mailcow_inputs is not None:
        payload["mailcow_inputs"] = mailcow_inputs
    return (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")


def approve(root: Path, candidate: Path, sha256: str) -> str:
    if not DIGEST.fullmatch(sha256):
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_DIGEST_REQUIRED")
    _ensure_no_symlink(candidate)
    mount._trusted_directory(candidate.parent)
    data = mount._protected_regular(candidate, limit=MAX_DOCUMENT)
    if data is None or _sha(data) != sha256:
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_CANDIDATE_CHANGED")
    config = validate(data)
    parent = STORE.parent
    mount._trusted_directory(parent.parent, create=True)
    if not os.path.lexists(parent):
        parent.mkdir(mode=0o700)
    _ensure_no_symlink(parent)
    mount._trusted_directory(parent)
    if stat.S_IMODE(parent.lstat().st_mode) & 0o077:
        raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_PARENT_NOT_PRIVATE")
    if not os.path.lexists(STORE):
        STORE.mkdir(mode=0o700)
    with _transaction_lock():
        if any(os.path.lexists(p) for p in (SOURCE, RECEIPT, EMPTY_ENV, PENDING)):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_ALREADY_APPROVED")
        tx_id = uuid.uuid4().hex
        fingerprints = mailcow_config_fingerprints(root)
        receipt = _build_receipt(root, sha256, config["name"], fingerprints)
        mount._create_exclusive(SOURCE, data, mode=0o600)
        mount._create_exclusive(EMPTY_ENV, b"", mode=0o600)
        mount._create_exclusive(RECEIPT, receipt, mode=0o600)
        read(root)
        _log_transaction(
            "approve_committed",
            tx_id=tx_id,
            root=root,
            new_sha256=sha256,
        )
    return sha256


def _atomic(path: Path, data: bytes) -> None:
    _private_directory()
    _ensure_no_symlink(path)
    fd, temporary = tempfile.mkstemp(prefix=".osw-compose-", dir=STORE)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        mount._fsync_directory(STORE)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def _load_pending_journal(root: Path) -> tuple[dict, bytes, bytes, bytes]:
    _ensure_no_symlink(PENDING)
    raw = mount._protected_regular(PENDING, limit=MAX_DOCUMENT * 2 + 32768)
    if raw is None:
        raise _error("OSW-SNP-004", "COMPOSE_SNAPSHOT_NO_PENDING_REPLACEMENT")
    try:
        journal = json.loads(raw)
        required = {"root", "old_sha256", "new_sha256", "old_doc", "old_receipt", "new_receipt"}
        allowed = required | {"tx_id", "state"}
        if not isinstance(journal, dict) or not required <= set(journal) <= allowed:
            raise ValueError()
        if journal["root"] != str(root):
            raise ValueError()
        old_doc = base64.b64decode(journal["old_doc"], validate=True)
        old_receipt = base64.b64decode(journal["old_receipt"], validate=True)
        new_receipt = base64.b64decode(journal["new_receipt"], validate=True)
        if (_sha(old_doc) != journal["old_sha256"]
                or not DIGEST.fullmatch(journal["old_sha256"])
                or not DIGEST.fullmatch(journal["new_sha256"])
                or json.loads(old_receipt)["sha256"] != journal["old_sha256"]):
            raise ValueError()
    except (TypeError, KeyError, ValueError):
        raise _error("OSW-SNP-004", "COMPOSE_SNAPSHOT_PENDING_INVALID") from None
    return journal, old_doc, old_receipt, new_receipt


def _recover_locked(
    root: Path,
    *,
    tx_id: str | None = None,
    event: str = "recover_completed",
) -> str:
    """Restore only the exact old generation from a protected journal (caller holds lock)."""
    journal, old_doc, old_receipt, new_receipt = _load_pending_journal(root)
    effective_tx = tx_id or journal.get("tx_id") or uuid.uuid4().hex
    current_doc = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
    current_receipt = mount._protected_regular(RECEIPT, limit=16384)
    if (current_doc is None
            or _sha(current_doc) not in (journal["old_sha256"], journal["new_sha256"])
            or current_receipt not in (old_receipt, new_receipt)):
        _log_transaction(
            "recover_failed",
            tx_id=effective_tx,
            root=root,
            old_sha256=journal["old_sha256"],
            new_sha256=journal["new_sha256"],
            outcome="error",
            error_code="OSW-SNP-004",
            reason="COMPOSE_SNAPSHOT_RECOVERY_CONFLICT",
        )
        raise _error("OSW-SNP-004", "COMPOSE_SNAPSHOT_RECOVERY_CONFLICT")
    _atomic(SOURCE, old_doc)
    _atomic(RECEIPT, old_receipt)
    read(root, allow_pending=True)
    PENDING.unlink()
    mount._fsync_directory(STORE)
    _log_transaction(
        event,
        tx_id=effective_tx,
        root=root,
        old_sha256=journal["old_sha256"],
        new_sha256=journal["new_sha256"],
    )
    return journal["old_sha256"]


def recover_replacement(root: Path) -> str:
    """Restore only the exact old generation from a protected journal."""
    with _transaction_lock():
        return _recover_locked(root)


def activate_rspamd_container(root: Path, _config: dict | None = None, *, runner=None) -> None:
    """Reconcile the running rspamd-mailcow container with the pinned snapshot."""
    import subprocess
    exec_fn = runner or subprocess.run
    env = environment()
    exec_fn(command(root, ["config"]), cwd=STORE, env=env, check=True,
            capture_output=True, text=True, timeout=30)
    exec_fn(command(root, ["up", "-d", "--no-deps", "rspamd-mailcow"]),
            cwd=STORE, env=env, check=True, capture_output=True, text=True, timeout=60)
    ps = exec_fn(command(root, ["ps", "--status", "running", "rspamd-mailcow"]),
                 cwd=STORE, env=env, check=True, capture_output=True, text=True, timeout=30)
    stdout = getattr(ps, "stdout", "")
    if isinstance(stdout, str) and "rspamd-mailcow" not in stdout:
        raise RuntimeError("rspamd-mailcow container not running after snapshot activation")


def replace(
    root: Path,
    candidate: Path,
    sha256: str,
    previous_sha256: str,
    *,
    activate=None,
    rollback_activate=None,
) -> str:
    """Explicit, journaled operator-approved switch; fail closed on crash.

    If `activate` is provided, it is invoked after the new snapshot is written
    and verified. Any exception raised by `activate` triggers an automatic
    atomic rollback to the previous verified snapshot (and invokes
    `rollback_activate(root, current)` if provided to reconcile container state).
    """
    with _transaction_lock():
        current = read(root)
        previous = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
        previous_receipt = mount._protected_regular(RECEIPT, limit=16384)
        if not DIGEST.fullmatch(previous_sha256) or _sha(previous) != previous_sha256:
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_PREVIOUS_CHANGED")
        if not DIGEST.fullmatch(sha256):
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_DIGEST_REQUIRED")
        _ensure_no_symlink(candidate)
        mount._trusted_directory(candidate.parent)
        data = mount._protected_regular(candidate, limit=MAX_DOCUMENT)
        if data is None or _sha(data) != sha256:
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_CANDIDATE_CHANGED")
        proposed = validate(data)
        if proposed["name"] != current["name"]:
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_PROJECT_CHANGED")
        if sha256 == previous_sha256:
            raise _error("OSW-SNP-001", "COMPOSE_SNAPSHOT_UNCHANGED")
        tx_id = uuid.uuid4().hex
        fingerprints = mailcow_config_fingerprints(root)
        new_receipt = _build_receipt(root, sha256, proposed["name"], fingerprints)
        journal = {
            "tx_id": tx_id,
            "state": "replacing",
            "root": str(root),
            "old_sha256": previous_sha256,
            "new_sha256": sha256,
            "old_doc": base64.b64encode(previous).decode("ascii"),
            "old_receipt": base64.b64encode(previous_receipt).decode("ascii"),
            "new_receipt": base64.b64encode(new_receipt).decode("ascii"),
        }
        mount._create_exclusive(
            PENDING,
            (json.dumps(journal, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )
        _log_transaction(
            "replace_started",
            tx_id=tx_id,
            root=root,
            old_sha256=previous_sha256,
            new_sha256=sha256,
        )
        try:
            _atomic(SOURCE, data)
            _atomic(RECEIPT, new_receipt)
            read(root, allow_pending=True)
            if activate is not None:
                try:
                    activate(root, proposed)
                except Exception as exc:
                    _log_transaction(
                        "replace_activation_failed",
                        tx_id=tx_id,
                        root=root,
                        old_sha256=previous_sha256,
                        new_sha256=sha256,
                        outcome="error",
                        error_code="OSW-SNP-003",
                        reason="COMPOSE_SNAPSHOT_ACTIVATION_FAILED",
                    )
                    _recover_locked(root, tx_id=tx_id, event="replace_rolled_back")
                    if rollback_activate is not None:
                        rollback_activate(root, current)
                    raise _error("OSW-SNP-003", "COMPOSE_SNAPSHOT_ACTIVATION_FAILED") from exc
        except ValueError as exc:
            if "COMPOSE_SNAPSHOT_ACTIVATION_FAILED" in str(exc):
                raise
            _recover_locked(root, tx_id=tx_id, event="replace_rolled_back")
            raise
        except Exception:
            _recover_locked(root, tx_id=tx_id, event="replace_rolled_back")
            raise
        else:
            _atomic(_previous_source(), previous)
            _atomic(_previous_receipt(), previous_receipt)
            PENDING.unlink()
            mount._fsync_directory(STORE)
            _log_transaction(
                "replace_committed",
                tx_id=tx_id,
                root=root,
                old_sha256=previous_sha256,
                new_sha256=sha256,
            )
    return sha256


def rollback(root: Path, *, activate=None) -> str:
    """Explicitly roll back to the previous verified snapshot generation."""
    with _transaction_lock():
        if os.path.lexists(PENDING):
            return _recover_locked(root, event="rollback_recovered_pending")
        current_config = read(root)
        current_doc = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
        current_receipt = mount._protected_regular(RECEIPT, limit=16384)
        _ensure_no_symlink(_previous_source())
        _ensure_no_symlink(_previous_receipt())
        prev_doc = mount._protected_regular(_previous_source(), limit=MAX_DOCUMENT)
        prev_receipt = mount._protected_regular(_previous_receipt(), limit=16384)
        if prev_doc is None or prev_receipt is None:
            raise _error("OSW-SNP-004", "COMPOSE_SNAPSHOT_NO_PREVIOUS")
        parsed_prev = _parse_receipt(prev_receipt, root, prev_doc)
        prev_config = validate(prev_doc)
        if parsed_prev["project"] != prev_config["name"] or prev_config["name"] != current_config["name"]:
            raise _error("OSW-SNP-004", "COMPOSE_SNAPSHOT_PROJECT_CHANGED")
        current_sha = _sha(current_doc)
        prev_sha = parsed_prev["sha256"]
        tx_id = uuid.uuid4().hex
        journal = {
            "tx_id": tx_id,
            "state": "rolling_back",
            "root": str(root),
            "old_sha256": current_sha,
            "new_sha256": prev_sha,
            "old_doc": base64.b64encode(current_doc).decode("ascii"),
            "old_receipt": base64.b64encode(current_receipt).decode("ascii"),
            "new_receipt": base64.b64encode(prev_receipt).decode("ascii"),
        }
        mount._create_exclusive(
            PENDING,
            (json.dumps(journal, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )
        _log_transaction(
            "rollback_started",
            tx_id=tx_id,
            root=root,
            old_sha256=current_sha,
            new_sha256=prev_sha,
        )
        try:
            _atomic(SOURCE, prev_doc)
            _atomic(RECEIPT, prev_receipt)
            read(root, allow_pending=True)
            if activate is not None:
                try:
                    activate(root, prev_config)
                except Exception as exc:
                    _log_transaction(
                        "rollback_activation_failed",
                        tx_id=tx_id,
                        root=root,
                        old_sha256=current_sha,
                        new_sha256=prev_sha,
                        outcome="error",
                        error_code="OSW-SNP-003",
                        reason="COMPOSE_SNAPSHOT_ACTIVATION_FAILED",
                    )
                    _recover_locked(root, tx_id=tx_id, event="rollback_reverted")
                    raise _error("OSW-SNP-003", "COMPOSE_SNAPSHOT_ACTIVATION_FAILED") from exc
        except ValueError as exc:
            if "COMPOSE_SNAPSHOT_ACTIVATION_FAILED" in str(exc):
                raise
            _recover_locked(root, tx_id=tx_id, event="rollback_reverted")
            raise
        except Exception:
            _recover_locked(root, tx_id=tx_id, event="rollback_reverted")
            raise
        else:
            _atomic(_previous_source(), current_doc)
            _atomic(_previous_receipt(), current_receipt)
            PENDING.unlink()
            mount._fsync_directory(STORE)
            _log_transaction(
                "rollback_completed",
                tx_id=tx_id,
                root=root,
                old_sha256=current_sha,
                new_sha256=prev_sha,
            )
    return prev_sha


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Explicit approval and transactional lifecycle of an independently reviewed Mailcow Compose snapshot"
    )
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--replace-previous-sha256")
    parser.add_argument("--recover-replacement", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("OSW-BST-002 reason=ROOT_REQUIRED")
    if args.status:
        print(json.dumps(snapshot_status(args.root), sort_keys=True))
        return
    if args.verify:
        read(args.root)
        require_fresh(args.root)
        print("Verified protected Compose snapshot")
        return
    if args.recover_replacement:
        if args.candidate or args.sha256 or args.replace_previous_sha256 or args.rollback:
            parser.error("Recovery does not accept a replacement candidate")
        recover_replacement(args.root)
        print("Recovered previous protected Compose snapshot")
    elif args.rollback:
        if args.candidate or args.sha256 or args.replace_previous_sha256:
            parser.error("Rollback does not accept a replacement candidate")
        rollback(args.root)
        print("Rolled back to previous protected Compose snapshot")
    else:
        if args.candidate is None or args.sha256 is None:
            parser.error("Candidate and approved SHA-256 are required")
        if args.replace_previous_sha256:
            replace(args.root, args.candidate, args.sha256, args.replace_previous_sha256)
        else:
            approve(args.root, args.candidate, args.sha256)
        print("Approved protected Compose snapshot")


if __name__ == "__main__":
    main()
