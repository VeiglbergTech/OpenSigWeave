"""Protected, root-controlled Rspamd runtime isolation and verification.

Isolates static OpenSigWeave Lua modules under `/var/lib/opensigweave-adapter/rspamd-runtime`
(mounted read-only at `/etc/opensigweave-runtime`), verifies SHA-256 integrity against a
root-only manifest, rejects mount aliasing/overlaps, untrusted Rspamd includes/module paths,
and unauthorized policy modifications.

Architectural trust boundary note:
Read-only bind mounts protect OSW's static Lua modules, policy store, and Engine key from
direct file modification, but they CANNOT by themselves prevent a malicious writer to
Mailcow's ACL-writable `data/conf/rspamd` from executing arbitrary Lua inside the same
`_rspamd` process (which has read access to `/etc/opensigweave-key/engine.key`).
Therefore `OSW-BST-002` MUST remain enforced whenever `data/conf/rspamd` is writable by
untrusted non-root-equivalent principals.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile

if __package__:
    from . import mailcow_policy_mount as mount
else:
    import mailcow_policy_mount as mount

RUNTIME_DIR = Path("/var/lib/opensigweave-adapter/rspamd-runtime")
RUNTIME_TARGET = "/etc/opensigweave-runtime"
PRIVATE_DIR = Path("/var/lib/opensigweave-adapter/private")
MANIFEST_FILE = PRIVATE_DIR / "rspamd-runtime-manifest.json"
MAX_MODULE_BYTES = 512 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")

EXPECTED_MODULES = (
    "opensigweave.lua",
    "opensigweave_mime.lua",
    "opensigweave_cid.lua",
    "opensigweave_domain_policy.lua",
    "opensigweave_guard.lua",
    "opensigweave_runtime.lua",
)

_UNTRUSTED_INCLUDE_RE = re.compile(
    r"(?im)^\s*\.include(?:\([^)]*\))?\s+[\"']?([^\"'\s;]+)[\"']?"
)
_UNTRUSTED_LUA_LOADER_RE = re.compile(
    r"(?i)\b(package\.path|package\.cpath|dofile|loadfile|lua_path)\b"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _error(code: str, reason: str) -> ValueError:
    return ValueError(f"OSW-BST-002 code={code} reason={reason}")


def _manifest_path() -> Path:
    return PRIVATE_DIR / "rspamd-runtime-manifest.json"


def _ensure_no_symlink(path: Path) -> None:
    if os.path.islink(path):
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_SYMLINK_REJECTED")


def _atomic_write(directory: Path, target: Path, data: bytes, *, mode: int) -> None:
    _ensure_no_symlink(directory)
    _ensure_no_symlink(target)
    fd, tmp_name = tempfile.mkstemp(prefix=".osw-rspamd-", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, target)
        mount._fsync_directory(directory)
    finally:
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)


def _check_runtime_dir(*, create: bool = False) -> None:
    if create:
        mount._trusted_directory(RUNTIME_DIR.parent, create=True)
        if not os.path.lexists(RUNTIME_DIR):
            RUNTIME_DIR.mkdir(mode=0o755)
    _ensure_no_symlink(RUNTIME_DIR)
    mount._trusted_directory(RUNTIME_DIR)
    st = RUNTIME_DIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o022:
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_DIR_WRITABLE")


def _check_private_dir(*, create: bool = False) -> None:
    if create:
        mount._trusted_directory(PRIVATE_DIR.parent, create=True)
        if not os.path.lexists(PRIVATE_DIR):
            PRIVATE_DIR.mkdir(mode=0o700)
    _ensure_no_symlink(PRIVATE_DIR)
    mount._trusted_directory(PRIVATE_DIR)
    st = PRIVATE_DIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_PRIVATE_NOT_PRIVATE")


def stage_runtime(modules: dict[str, bytes], *, root: Path) -> dict:
    """Atomically stage verified OSW Lua modules and write a root-only integrity manifest."""
    if not modules:
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_EMPTY")
    _check_runtime_dir(create=True)
    _check_private_dir(create=True)
    hashes: dict[str, str] = {}
    for name, content in sorted(modules.items()):
        if "/" in name or "\\" in name or name in (".", "..") or not name.endswith(".lua"):
            raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_INVALID_MODULE_NAME")
        if not content or len(content) > MAX_MODULE_BYTES:
            raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_INVALID_MODULE_SIZE")
        target = RUNTIME_DIR / name
        _atomic_write(RUNTIME_DIR, target, content, mode=0o644)
        hashes[name] = _sha(content)

    # Remove stale unmanaged files from RUNTIME_DIR so no rogue Lua module persists
    for existing in list(RUNTIME_DIR.iterdir()):
        if existing.name not in hashes and not existing.name.startswith(".osw-rspamd-"):
            _ensure_no_symlink(existing)
            if existing.is_file():
                existing.unlink()
    mount._fsync_directory(RUNTIME_DIR)

    manifest = {
        "root": str(root),
        "runtime_dir": str(RUNTIME_DIR),
        "runtime_target": RUNTIME_TARGET,
        "modules": hashes,
    }
    raw_manifest = (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write(PRIVATE_DIR, _manifest_path(), raw_manifest, mode=0o600)
    verify_runtime(root=root)
    return manifest


def verify_runtime(*, root: Path | None = None) -> dict:
    """Verify staged OSW Lua modules against the root-only integrity manifest."""
    _check_private_dir()
    _check_runtime_dir()
    manifest_path = _manifest_path()
    _ensure_no_symlink(manifest_path)
    raw = mount._protected_regular(manifest_path, limit=65536)
    if raw is None:
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_MANIFEST_MISSING")
    try:
        manifest = json.loads(raw)
    except (TypeError, ValueError):
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_MANIFEST_INVALID") from None
    if (not isinstance(manifest, dict)
            or set(manifest) != {"root", "runtime_dir", "runtime_target", "modules"}
            or not isinstance(manifest["modules"], dict)
            or not manifest["modules"]):
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_MANIFEST_INVALID")
    if root is not None and manifest["root"] != str(root):
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_ROOT_MISMATCH")

    expected_modules: dict[str, str] = manifest["modules"]
    actual_names = set()
    for entry in RUNTIME_DIR.iterdir():
        _ensure_no_symlink(entry)
        actual_names.add(entry.name)
    if actual_names != set(expected_modules):
        raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_UNEXPECTED_FILES")

    for name, expected_sha in expected_modules.items():
        if not isinstance(expected_sha, str) or not DIGEST.fullmatch(expected_sha):
            raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_MANIFEST_INVALID")
        path = RUNTIME_DIR / name
        _ensure_no_symlink(path)
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o022:
            raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_MODULE_WRITABLE")
        data = mount._protected_regular(path, limit=MAX_MODULE_BYTES)
        if data is None or _sha(data) != expected_sha:
            raise _error("OSW-RSP-001", "RSPAMD_RUNTIME_MODULE_TAMPERED")
    return manifest


def _paths_overlap(a: str, b: str) -> bool:
    pa = PurePosixPath(a)
    pb = PurePosixPath(b)
    return pa == pb or pa in pb.parents or pb in pa.parents


def verify_mounts(
    config: dict,
    *,
    require_runtime_mount: bool = True,
    require_key_mount: bool = False,
) -> None:
    """Verify Compose mounts prevent aliasing, overlap, and writable exposure."""
    services = config.get("services")
    if not isinstance(services, dict) or "rspamd-mailcow" not in services:
        raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_SERVICE_MISSING")

    protected_host_paths = (
        Path(os.path.realpath(RUNTIME_DIR)),
        Path(os.path.realpath(mount.POLICY_DIRECTORY)),
        Path(os.path.realpath(PRIVATE_DIR)),
        Path(os.path.realpath(mount.KEY_DIRECTORY)),
    )
    protected_targets = (
        RUNTIME_TARGET,
        mount.POLICY_TARGET,
        mount.KEY_TARGET,
    )

    found_runtime = False
    found_key = False

    for service_name, service in services.items():
        if not isinstance(service, dict):
            continue
        volumes = service.get("volumes", [])
        if not isinstance(volumes, list):
            raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_MOUNTS_INVALID")
        for vol in volumes:
            if not isinstance(vol, dict):
                raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_MOUNTS_INVALID")
            vtype = vol.get("type")
            target = vol.get("target")
            if not isinstance(target, str) or not target.startswith("/"):
                continue

            if service_name == "rspamd-mailcow":
                # Check for exact expected protected mounts vs overlapping/shadowing mounts
                if vtype == "bind" and isinstance(vol.get("source"), str):
                    resolved = Path(os.path.realpath(vol["source"]))
                    if target == RUNTIME_TARGET:
                        if resolved != Path(os.path.realpath(RUNTIME_DIR)) or vol.get("read_only") is not True:
                            raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_MOUNT_INVALID")
                        found_runtime = True
                        continue
                    if target == mount.KEY_TARGET:
                        if resolved != Path(os.path.realpath(mount.KEY_DIRECTORY)) or vol.get("read_only") is not True:
                            raise _error("OSW-RSP-002", "RSPAMD_KEY_MOUNT_INVALID")
                        found_key = True
                        continue
                    if target == mount.POLICY_TARGET:
                        if resolved != Path(os.path.realpath(mount.POLICY_DIRECTORY)) or vol.get("read_only") is not True:
                            raise _error("OSW-RSP-002", "RSPAMD_POLICY_MOUNT_INVALID")
                        continue
                    # Reject any other bind mounting a protected host path into rspamd-mailcow
                    for host_p in protected_host_paths:
                        if resolved == host_p or host_p in resolved.parents or resolved in host_p.parents:
                            raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_MOUNT_ALIAS")
                # Reject any mount (bind or named volume) overlapping a protected container target
                for ptarget in protected_targets:
                    if _paths_overlap(target, ptarget):
                        raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_MOUNT_OVERLAP")
            else:
                # No other service may mount any protected OSW host directory
                if vtype == "bind" and isinstance(vol.get("source"), str):
                    resolved = Path(os.path.realpath(vol["source"]))
                    for host_p in protected_host_paths:
                        if resolved == host_p or host_p in resolved.parents or resolved in host_p.parents:
                            raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_CROSS_SERVICE_ALIAS")

    if require_runtime_mount and not found_runtime:
        raise _error("OSW-RSP-002", "RSPAMD_RUNTIME_MOUNT_MISSING")
    if require_key_mount and not found_key:
        raise _error("OSW-RSP-002", "RSPAMD_KEY_MOUNT_MISSING")


def verify_rspamd_config(
    config_text: str,
    *,
    expected_engine_url: str | None = None,
    require_protected_key: bool = False,
) -> None:
    """Audit Rspamd configuration for untrusted includes, module-path overrides, and policy tampering."""
    # 1. Reject untrusted .include directives (relative traversal, wildcards, or outside /etc/opensigweave-runtime)
    for match in _UNTRUSTED_INCLUDE_RE.finditer(config_text):
        inc_path = match.group(1)
        if ".." in inc_path or "*" in inc_path or "?" in inc_path or not inc_path.startswith("/"):
            raise _error("OSW-RSP-003", "RSPAMD_UNTRUSTED_INCLUDE")
        if not inc_path.startswith((RUNTIME_TARGET + "/", "/etc/rspamd/")):
            raise _error("OSW-RSP-003", "RSPAMD_UNTRUSTED_INCLUDE")

    # 2. Reject dynamic Lua loader / module search path overrides in config
    if _UNTRUSTED_LUA_LOADER_RE.search(config_text):
        raise _error("OSW-RSP-003", "RSPAMD_UNTRUSTED_LUA_PATH")

    # 3. Reject unauthorized OSW security policy overrides
    if re.search(r"(?i)\bfail_closed\s*=\s*false\b", config_text):
        raise _error("OSW-RSP-004", "RSPAMD_POLICY_FAIL_OPEN_DENIED")

    if require_protected_key:
        if re.search(r"(?i)\bengine_api_key\s*=", config_text):
            raise _error("OSW-RSP-004", "RSPAMD_INLINE_KEY_FORBIDDEN")
        expected_key_ref = f"{mount.KEY_TARGET}/{mount.PROTECTED_KEY_NAME}"
        if expected_key_ref not in config_text:
            raise _error("OSW-RSP-004", "RSPAMD_PROTECTED_KEY_REF_MISSING")

    if expected_engine_url is not None:
        url_matches = re.findall(r'(?i)\bengine_url\s*=\s*"([^"]+)"', config_text)
        if not url_matches or any(u != expected_engine_url for u in url_matches):
            raise _error("OSW-RSP-004", "RSPAMD_ENGINE_URL_MODIFIED")


def remove_runtime(*, purge_all: bool = False) -> None:
    """Remove staged protected Rspamd runtime artifacts cleanly without touching Mailcow."""
    manifest_path = _manifest_path()
    if os.path.lexists(manifest_path):
        _ensure_no_symlink(manifest_path)
        manifest_path.unlink()
    if os.path.lexists(RUNTIME_DIR):
        _ensure_no_symlink(RUNTIME_DIR)
        for entry in list(RUNTIME_DIR.iterdir()):
            _ensure_no_symlink(entry)
            if entry.is_file():
                entry.unlink()
        if purge_all:
            try:
                RUNTIME_DIR.rmdir()
            except OSError as exc:
                if exc.errno != errno.ENOTEMPTY:
                    raise


def runtime_status(*, root: Path | None = None) -> dict:
    """Return a secret-free status summary of the protected Rspamd runtime."""
    manifest_path = _manifest_path()
    if not os.path.lexists(manifest_path) and not os.path.lexists(RUNTIME_DIR):
        return {
            "staged": False,
            "verified": False,
            "runtime_dir": str(RUNTIME_DIR),
            "runtime_target": RUNTIME_TARGET,
            "same_process_acl_boundary_open": True,
        }
    try:
        manifest = verify_runtime(root=root)
        return {
            "staged": True,
            "verified": True,
            "runtime_dir": str(RUNTIME_DIR),
            "runtime_target": RUNTIME_TARGET,
            "module_count": len(manifest["modules"]),
            "same_process_acl_boundary_open": True,
        }
    except ValueError as exc:
        return {
            "staged": True,
            "verified": False,
            "runtime_dir": str(RUNTIME_DIR),
            "runtime_target": RUNTIME_TARGET,
            "error": str(exc),
            "same_process_acl_boundary_open": True,
        }
