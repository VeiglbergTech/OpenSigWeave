"""Explicitly approved, root-owned Compose input for Mailcow lifecycle commands.

Approval only accepts a separately reviewed protected JSON document, NEVER a
root-run rendering from an untrusted Mailcow directory. The pinned Compose
file has no implicit .env, override or project-directory discovery.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

if __package__:
    from . import mailcow_policy_mount as mount
else:
    import mailcow_policy_mount as mount

STORE = Path("/var/lib/opensigweave-adapter/private/compose-snapshot")
SOURCE = STORE / "compose.json"
RECEIPT = STORE / "approval.json"
EMPTY_ENV = STORE / "empty.env"
PENDING = STORE / "replace-pending.json"
MAX_DOCUMENT = 2 * 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
INDIRECT = frozenset({"include", "extends", "env_file", "build", "develop",
                      "configs", "secrets", "credential_spec"})
RSPAMD_PRIVILEGE = frozenset({"privileged", "pid", "ipc", "network_mode",
                              "volumes_from", "devices", "device_cgroup_rules",
                              "security_opt", "cap_add"})


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate(data: bytes) -> dict:
    if not data or len(data) > MAX_DOCUMENT:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_INVALID_SIZE")
    try:
        config = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_INVALID_JSON") from None
    if not isinstance(config, dict):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_INVALID_PROJECT")
    name = config.get("name")
    services = config.get("services")
    if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", name)
            or not isinstance(services, dict) or "rspamd-mailcow" not in services):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_INVALID_PROJECT")
    for service_name, service in services.items():
        if not isinstance(service, dict):
            raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_SERVICE_INVALID")
        if service_name == "rspamd-mailcow" and any(
                service.get(key) not in (None, False, [], "") for key in RSPAMD_PRIVILEGE):
            raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_RSPAMD_PRIVILEGE")
        volumes = service.get("volumes", [])
        if not isinstance(volumes, list):
            raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_MOUNTS_INVALID")
        for volume in volumes:
            if not isinstance(volume, dict):
                raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_MOUNTS_INVALID")
            if volume.get("type") == "bind":
                source = volume.get("source")
                if (not isinstance(source, str) or not source.startswith("/")
                        or ".." in Path(source).parts):
                    raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_RELATIVE_BIND")
                resolved = Path(os.path.realpath(source))
                private = STORE.parent
                if (resolved in (Path("/run/docker.sock"), Path("/var/run/docker.sock"))
                        or resolved == private or private in resolved.parents
                        or resolved in private.parents):
                    permitted_key = (
                        service_name == "rspamd-mailcow"
                        and resolved == mount.KEY_DIRECTORY
                        and volume.get("target") == mount.KEY_TARGET
                        and volume.get("read_only") is True
                    )
                    if not permitted_key:
                        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_PROTECTED_SOURCE")
    def walk(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in INDIRECT:
                    raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_INDIRECT_INPUT")
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
        elif isinstance(value, str) and ("$" + "{" in value or "$(" in value):
            raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_INTERPOLATION")
    walk(config)
    return config


def _private_directory() -> None:
    mount._trusted_directory(STORE)
    if stat.S_IMODE(STORE.stat().st_mode) & 0o077:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_STORE_NOT_PRIVATE")


def approved(root: Path) -> bool:
    if not any(os.path.lexists(p) for p in (SOURCE, RECEIPT, EMPTY_ENV, PENDING)):
        return False
    read(root)
    return True


def read(root: Path, *, allow_pending: bool = False) -> dict:
    _private_directory()
    if os.path.lexists(PENDING) and not allow_pending:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_REPLACEMENT_PENDING")
    doc = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
    receipt_data = mount._protected_regular(RECEIPT, limit=8192)
    env_data = mount._protected_regular(EMPTY_ENV, limit=1)
    if doc is None or receipt_data is None or env_data != b"":
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_MISSING")
    try:
        receipt = json.loads(receipt_data)
    except (TypeError, ValueError):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_APPROVAL_INVALID") from None
    if (not isinstance(receipt, dict) or set(receipt) != {"root", "sha256", "project"}
            or receipt["root"] != str(root) or not isinstance(receipt["sha256"], str)
            or not DIGEST.fullmatch(receipt["sha256"])
            or _sha(doc) != receipt["sha256"]):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_APPROVAL_INVALID")
    config = validate(doc)
    if receipt["project"] != config["name"]:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_PROJECT_CHANGED")
    return config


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
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_COMMAND_DENIED")
    forbidden = ("-f", "--file", "-p", "--project-name", "--project-directory",
                 "--env-file", "--profile")
    if any(arg in forbidden or any(arg.startswith(prefix + "=") for prefix in forbidden)
           for arg in subcommand[1:]):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_COMMAND_DENIED")
    return ["docker", "compose", "--project-directory", str(STORE),
            "--env-file", str(EMPTY_ENV), "-f", str(SOURCE), *subcommand]


def approve(root: Path, candidate: Path, sha256: str) -> str:
    if not DIGEST.fullmatch(sha256):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_DIGEST_REQUIRED")
    mount._trusted_directory(candidate.parent)
    data = mount._protected_regular(candidate, limit=MAX_DOCUMENT)
    if data is None or _sha(data) != sha256:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_CANDIDATE_CHANGED")
    config = validate(data)
    parent = STORE.parent
    mount._trusted_directory(parent.parent, create=True)
    if not os.path.lexists(parent):
        parent.mkdir(mode=0o700)
    mount._trusted_directory(parent)
    if stat.S_IMODE(parent.stat().st_mode) & 0o077:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_PARENT_NOT_PRIVATE")
    if not os.path.lexists(STORE):
        STORE.mkdir(mode=0o700)
    _private_directory()
    if any(os.path.lexists(p) for p in (SOURCE, RECEIPT, EMPTY_ENV, PENDING)):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_ALREADY_APPROVED")
    receipt = (json.dumps({"root": str(root), "sha256": sha256,
                           "project": config["name"]}, sort_keys=True) + "\n").encode()
    mount._create_exclusive(SOURCE, data, mode=0o600)
    mount._create_exclusive(EMPTY_ENV, b"", mode=0o600)
    mount._create_exclusive(RECEIPT, receipt, mode=0o600)
    read(root)
    return sha256


def _atomic(path: Path, data: bytes) -> None:
    _private_directory()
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


def recover_replacement(root: Path) -> str:
    """Restore only the exact old generation from a protected journal."""
    _private_directory()
    raw = mount._protected_regular(PENDING, limit=MAX_DOCUMENT * 2 + 16384)
    if raw is None:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_NO_PENDING_REPLACEMENT")
    try:
        journal = json.loads(raw)
        if set(journal) != {"root", "old_sha256", "new_sha256", "old_doc", "old_receipt", "new_receipt"}:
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
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_PENDING_INVALID") from None
    current_doc = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
    current_receipt = mount._protected_regular(RECEIPT, limit=8192)
    if (current_doc is None or _sha(current_doc) not in
            (journal["old_sha256"], journal["new_sha256"])
            or current_receipt not in (old_receipt, new_receipt)):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_RECOVERY_CONFLICT")
    _atomic(SOURCE, old_doc)
    _atomic(RECEIPT, old_receipt)
    read(root, allow_pending=True)
    PENDING.unlink()
    mount._fsync_directory(STORE)
    return journal["old_sha256"]


def replace(root: Path, candidate: Path, sha256: str, previous_sha256: str) -> str:
    """Explicit, journaled operator-approved switch; fail closed on crash."""
    current = read(root)
    previous = mount._protected_regular(SOURCE, limit=MAX_DOCUMENT)
    previous_receipt = mount._protected_regular(RECEIPT, limit=8192)
    if not DIGEST.fullmatch(previous_sha256) or _sha(previous) != previous_sha256:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_PREVIOUS_CHANGED")
    if not DIGEST.fullmatch(sha256):
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_DIGEST_REQUIRED")
    mount._trusted_directory(candidate.parent)
    data = mount._protected_regular(candidate, limit=MAX_DOCUMENT)
    if data is None or _sha(data) != sha256:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_CANDIDATE_CHANGED")
    proposed = validate(data)
    if proposed["name"] != current["name"]:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_PROJECT_CHANGED")
    if sha256 == previous_sha256:
        raise ValueError("OSW-BST-002 reason=COMPOSE_SNAPSHOT_UNCHANGED")
    new_receipt = (json.dumps({"root": str(root), "sha256": sha256,
                               "project": proposed["name"]}, sort_keys=True) + "\n").encode()
    journal = {
        "root": str(root), "old_sha256": previous_sha256, "new_sha256": sha256,
        "old_doc": base64.b64encode(previous).decode("ascii"),
        "old_receipt": base64.b64encode(previous_receipt).decode("ascii"),
        "new_receipt": base64.b64encode(new_receipt).decode("ascii"),
    }
    mount._create_exclusive(PENDING, (json.dumps(journal, sort_keys=True) + "\n").encode(),
                            mode=0o600)
    try:
        _atomic(SOURCE, data)
        _atomic(RECEIPT, new_receipt)
        read(root, allow_pending=True)
    except Exception:
        recover_replacement(root)
        raise
    else:
        PENDING.unlink()
        mount._fsync_directory(STORE)
    return sha256


def main() -> None:
    parser = argparse.ArgumentParser(description="Explicit approval of an independently reviewed Mailcow Compose snapshot")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--replace-previous-sha256")
    parser.add_argument("--recover-replacement", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("OSW-BST-002 reason=ROOT_REQUIRED")
    if args.recover_replacement:
        if args.candidate or args.sha256 or args.replace_previous_sha256:
            parser.error("Recovery does not accept a replacement candidate")
        recover_replacement(args.root)
        print("Recovered previous protected Compose snapshot")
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
