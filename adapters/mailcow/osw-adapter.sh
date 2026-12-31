#!/bin/bash
# OpenSigWeave Mailcow administration. No resident process or global launcher.
set +x
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# Preserve the invoking stdin for noninteractive credentials, not argv/env.
exec /usr/bin/python3 -IB - "$0" "$@" 3<&0 <<'PY'
import argparse
import contextlib
import errno
import functools
import grp
import pwd
import fcntl
import hashlib
import hmac
import json
from datetime import datetime
import os
from pathlib import Path
import re
import stat
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, HTTPSHandler, Request

REPOSITORY = "VeiglbergTech/OpenSigWeave"
SCRIPT = "scripts/osw-adapter.sh"
FILES = ("rspamd/opensigweave.lua", "rspamd/opensigweave_cid.lua",
         "rspamd/opensigweave_domain_policy.lua", "rspamd/opensigweave_mime.lua",
         "rspamd/opensigweave_runtime.lua", SCRIPT)
ASSETS = tuple("adapters/mailcow/" + name for name in FILES[:5]) + ("adapters/mailcow/osw-adapter.sh",)
ASSET_TO_FILE = {**dict(zip(ASSETS, FILES)), **{name: name for name in FILES}}
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
VERSION = re.compile(r"20[0-9]{2}\.(0[1-9]|1[0-2])(?:\.[1-9][0-9]*)?(?:-beta(?:[1-9][0-9]*)?|-sec[1-9][0-9]*)?\Z")
SUFFIX = "/api/v1/engine/signatures/"
MAX_FILE = 1024 * 1024
MAX_JSON = 64 * 1024
MAX_HEARTBEAT = 4096
OWNER = 0
MAILCOW_ROOT = None
COMPOSE_OPERATION = "preflight"
COMPOSE_STAGE = "compose_command"
COMPOSE_DEBUG = False
COMPOSE_DEBUG_REVISION = "unverified"
COMPOSE_DEBUG_MOUNTS = []
COMPOSE_DEBUG_FAILURES = []
COMPOSE_DEBUG_MAX_FAILURES = 4
COMPOSE_DEBUG_MAX_STDERR = 4096


class Refused(Exception):
    pass


class BackupApprovalRequired(Refused):
    pass


def _compose_debug_redact(value):
    """Bound and redact a local-only Compose/Rspamd diagnostic string."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    elif not isinstance(value, str):
        value = ""
    value = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))", "", value)
    value = re.sub(r"(?is)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
                   "<private-key-redacted>", value)
    value = re.sub(r"(?i)(https?://)[^/@\s]+@", r"\1<redacted>@", value)
    value = re.sub(
        r"(?i)([\"']?[A-Za-z0-9_.-]*(?:api[_-]?key|engine[_-]?key|access[_-]?key|client[_-]?secret|"
        r"private[_-]?key|authorization|password|passwd|pass|pwd|credential|token|secret|sasl|auth|key)[A-Za-z0-9_.-]*[\"']?\s*[:=]\s*)"
        r"(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+)",
        r"\1<redacted>", value)
    value = re.sub(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]+=*", "<authorization-redacted>", value)
    value = re.sub(r"(?i)\b(?:oswadp|oswreg)_[A-Za-z0-9_-]{12,}\b", "<credential-redacted>", value)
    value = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
                   "<jwt-redacted>", value)
    value = re.sub(r"(?<![A-Za-z0-9/+=._-])[A-Za-z0-9_+/-]{40,}={0,2}(?![A-Za-z0-9/+=._-])",
                   "<long-token-redacted>", value)
    value = "".join(character for character in value if character in "\r\n\t" or ord(character) >= 0x20 and ord(character) != 0x7f)
    if len(value) > COMPOSE_DEBUG_MAX_STDERR:
        value = value[:COMPOSE_DEBUG_MAX_STDERR] + "\n<stderr truncated>"
    return value.rstrip()


def _compose_debug_argv(command):
    summary = []
    for argument in command[:32]:
        if argument == TEMP_RSPAMD_CONFIGTEST_SCRIPT:
            data = argument.encode("utf-8")
            summary.append(f"<inline-script bytes={len(data)} sha256={sha(data)}>")
        else:
            summary.append(_compose_debug_redact(str(argument))[:256])
    rendered = json.dumps(summary, ensure_ascii=True)
    return rendered if len(rendered) <= 2048 else rendered[:2048] + "<truncated>"


def _compose_debug_mount_snapshot():
    if not isinstance(COMPOSE_DEBUG_MOUNTS, list):
        return "[]"
    rows = []
    for mount in COMPOSE_DEBUG_MOUNTS[:64]:
        if not isinstance(mount, dict):
            continue
        row = {}
        for key in ("type", "source", "target"):
            value = mount.get(key)
            if isinstance(value, str):
                row[key] = _compose_debug_redact(value)[:512]
        if type(mount.get("read_only")) is bool:
            row["read_only"] = mount["read_only"]
        rows.append(row)
    rendered = json.dumps(rows, ensure_ascii=True, separators=(",", ":"))
    return rendered if len(rendered) <= 2048 else rendered[:2048] + "<truncated>"


def _record_compose_debug_failure(command, root, status, stderr):
    if not COMPOSE_DEBUG:
        return
    operation = COMPOSE_OPERATION if re.fullmatch(r"[a-z][a-z0-9_]{0,31}", COMPOSE_OPERATION) else "adapter"
    stage = COMPOSE_STAGE if re.fullmatch(r"[a-z][a-z0-9_]{0,47}", COMPOSE_STAGE) else "compose_command"
    revision = COMPOSE_DEBUG_REVISION if isinstance(COMPOSE_DEBUG_REVISION, str) and COMMIT.fullmatch(COMPOSE_DEBUG_REVISION) else "unverified"
    report = {"operation": operation, "stage": stage, "revision": revision,
              "status": str(status)[:32], "cwd": _compose_debug_redact(str(root))[:512],
              "argv": _compose_debug_argv(command), "mounts": _compose_debug_mount_snapshot(),
              "stderr": _compose_debug_redact(stderr) or "<no stderr captured>"}
    if len(COMPOSE_DEBUG_FAILURES) < COMPOSE_DEBUG_MAX_FAILURES:
        COMPOSE_DEBUG_FAILURES.append(report)


def _compose_debug_output():
    if not COMPOSE_DEBUG or not COMPOSE_DEBUG_FAILURES:
        return ""
    sections = ["OpenSigWeave local Compose debug (credentials redacted; stderr capped per command):"]
    for report in COMPOSE_DEBUG_FAILURES:
        sections.extend((f"adapter_revision={report['revision']} operation={report['operation']} "
                         f"stage={report['stage']} exit_status={report['status']}",
                         f"cwd={json.dumps(report['cwd'], ensure_ascii=True)}",
                         "process_environment_keys=[HOME,LANG,PATH] stdin=DEVNULL capture_output=true timeout_seconds=45",
                         f"argv={report['argv']}", f"rspamd_mounts={report['mounts']}",
                         "compose_and_attached_rspamd_stderr:", report["stderr"]))
    if len(COMPOSE_DEBUG_FAILURES) == COMPOSE_DEBUG_MAX_FAILURES:
        sections.append("Compose failure capture reached the local four-command limit.")
    return "\n".join(sections) + "\n"


def require(condition, message):
    if not condition:
        raise Refused(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "Invalid JSON constant"))


def root_group_only():
    # Root group is privileged; reject unknown NSS sources or non-root members.
    try:
        # Remote/non-enumerable NSS providers cannot establish membership here.
        rules = {}
        with open("/etc/nsswitch.conf", encoding="utf-8") as stream:
            for line in stream:
                name, sep, sources = line.split("#", 1)[0].partition(":")
                if sep and name.strip() in ("passwd", "group", "initgroups"):
                    rules[name.strip()] = sources.split()
        if not all(rules.get(name) and all(source in ("files", "systemd")
                   for source in rules[name]) for name in ("passwd", "group")):
            return False
        if "initgroups" in rules and not all(source in ("files", "systemd")
                                            for source in rules["initgroups"]):
            return False
        group = grp.getgrgid(0)
        if group.gr_name != "root" or any(member != "root" for member in group.gr_mem):
            return False
        if any(entry.gr_gid == 0 and any(member != "root" for member in entry.gr_mem)
               for entry in grp.getgrall()):
            return False
        for user in pwd.getpwall():
            if user.pw_uid != 0 and (user.pw_gid == 0 or 0 in os.getgrouplist(user.pw_name, user.pw_gid)):
                return False
        return pwd.getpwnam("root").pw_uid == 0
    except (OSError, KeyError, ValueError, UnicodeError):
        return False


def safe_root_group_directory(directory, info):
    if info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o002:
        return False
    # Reject extended/default POSIX ACLs, including unreadable ACL metadata.
    # Linux mode bits alone cannot identify named ACL principals.
    for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.getxattr(directory, attribute, follow_symlinks=False)
        except OSError as error:
            if error.errno != errno.ENODATA:
                return False
        else:
            return False
    return root_group_only()


WORKER_UID = None
WORKER_GID = None


def _is_mailcow_rspamd_dir(directory):
    if MAILCOW_ROOT is None:
        return False
    rspamd = MAILCOW_ROOT / "data/conf/rspamd"
    return directory in (
        rspamd,
        rspamd / "plugins.d",
        rspamd / "lua",
        rspamd / "local.d",
        rspamd / "override.d",
        rspamd / "custom",
        rspamd / "local.d/opensigweave-policy",
    )


def _dir_owner_allowed(directory, uid, gid):
    if uid == OWNER:
        return True
    if _is_mailcow_rspamd_dir(directory):
        return WORKER_UID is not None and (uid, gid) == (WORKER_UID, WORKER_GID)
    return False


def trusted_directory(path):
    require(path.is_absolute() and ".." not in path.parts, "Expected absolute normalized path")
    # Existing Mailcow layout directories and their ancestors (such as /opt,
    # /opt/mailcow-dockerized, and container-owned data/conf/rspamd/plugins.d
    # on OSW-TEST-01) may carry administrator POSIX ACLs or group-write bits
    # without being modified by OpenSigWeave. OSW-managed directories
    # (data/conf/osw-adapter, .osw-stage-*, /var/lib/opensigweave-adapter/private)
    # stay strictly root-only without ACLs.
    allowed = () if MAILCOW_ROOT is None else (
        MAILCOW_ROOT, *MAILCOW_ROOT.parents, MAILCOW_ROOT / "data",
        MAILCOW_ROOT / "data/conf", MAILCOW_ROOT / "data/conf/rspamd",
        MAILCOW_ROOT / "data/conf/rspamd/plugins.d",
        MAILCOW_ROOT / "data/conf/rspamd/lua",
        MAILCOW_ROOT / "data/conf/rspamd/local.d",
        MAILCOW_ROOT / "data/conf/rspamd/override.d",
        MAILCOW_ROOT / "data/conf/rspamd/custom",
    )
    for directory in reversed((path, *path.parents)):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and _dir_owner_allowed(directory, info.st_uid, info.st_gid) and not info.st_mode & 0o002,
                f"OSW-BST-002 path={directory}: Unsafe directory ownership, permissions or symlink")
        if directory in allowed:
            continue
        has_acl = False
        for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.getxattr(directory, attribute, follow_symlinks=False)
                has_acl = True
            except OSError as error:
                if error.errno != errno.ENODATA:
                    has_acl = True
        if info.st_mode & 0o020 or has_acl:
            require(safe_root_group_directory(directory, info),
                    f"OSW-BST-002 path={directory}: Unsafe group write access or ACL on managed directory")


def _is_mailcow_host_file(path):
    if MAILCOW_ROOT is None:
        return False
    return path in (
        MAILCOW_ROOT / "docker-compose.yml",
        MAILCOW_ROOT / "mailcow.conf",
        MAILCOW_ROOT / "docker-compose.override.yml",
        MAILCOW_ROOT / "data/conf/rspamd/rspamd.conf.local",
    ) or _is_mailcow_rspamd_dir(path.parent)


def _is_mailcow_override(path):
    return MAILCOW_ROOT is not None and path == MAILCOW_ROOT / "docker-compose.override.yml"


def _is_rspamd_local_conf(path):
    return MAILCOW_ROOT is not None and path == MAILCOW_ROOT / "data/conf/rspamd/rspamd.conf.local"


def _owner_allowed(path, uid, gid=None, *, allow_rspamd_worker=True):
    if uid == OWNER:
        return True
    if allow_rspamd_worker and (_is_rspamd_local_conf(path) or _is_mailcow_rspamd_dir(path.parent)):
        return WORKER_UID is not None and (uid, gid) == (WORKER_UID, WORKER_GID)
    return False


def _legacy_owner_mismatch(path, info, *, allow_rspamd_worker=True):
    is_rspamd = _is_mailcow_rspamd_dir(path) or _is_mailcow_rspamd_dir(path.parent)
    expected_uid = (f"{OWNER}_or_{WORKER_UID}" if is_rspamd and allow_rspamd_worker and WORKER_UID is not None
                    else str(OWNER))
    expected_gid = (f"{WORKER_GID}_for_rspamd" if is_rspamd and allow_rspamd_worker and WORKER_GID is not None
                    else "root_for_protected_storage")
    safe_path = json.dumps(str(path), ensure_ascii=True)
    return Refused(f"OSW-ADP-029 path={safe_path} reason=owner_mismatch actual_uid={info.st_uid} "
                   f"expected_uid={expected_uid} actual_gid={info.st_gid} expected_gid={expected_gid}; no changes made")


def regular(path, limit=MAX_FILE, private=False, allow_empty=False, check_parent=True,
            recorded_rspamd_owner=False):
    if check_parent:
        trusted_directory(path.parent)
    entry = path.lstat()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require((entry.st_dev, entry.st_ino) == (info.st_dev, info.st_ino),
                f"OSW-BST-002 path={path}: File changed during open")
        require(stat.S_ISREG(info.st_mode), f"OSW-BST-002 path={path}: Expected regular file")
        owner_allowed = _owner_allowed(path, info.st_uid, info.st_gid)
        owner_allowed = owner_allowed or (recorded_rspamd_owner and WORKER_UID is not None
                                            and (info.st_uid, info.st_gid) == (WORKER_UID, WORKER_GID))
        if not owner_allowed:
            if _is_rspamd_local_conf(path) or _is_mailcow_rspamd_dir(path.parent):
                raise _legacy_owner_mismatch(path, info)
            raise Refused(f"OSW-BST-002 path={path}: Unexpected file owner")
        require(info.st_nlink == 1, f"OSW-BST-002 path={path}: Unexpected hardlink count")
        require(not (info.st_mode & 0o002), f"OSW-BST-002 path={path}: World-writable file")
        if private:
            require(not (info.st_mode & 0o077), f"OSW-BST-002 path={path}: Private file has group or world permissions")
        elif info.st_mode & 0o020:
            require(_is_mailcow_host_file(path),
                    f"OSW-BST-002 path={path}: Unsafe group write permission or ACL on managed file")
        require((0 if allow_empty else 1) <= info.st_size <= limit,
                f"OSW-BST-002 path={path}: File size outside allowed bounds")
        data = stream.read(limit + 1)
    require(len(data) == info.st_size, f"OSW-BST-002 path={path}: Managed file changed during read")
    final = path.lstat()
    require((final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns, final.st_ctime_ns) ==
            (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns),
            f"OSW-BST-002 path={path}: File changed during read")
    return data


def endpoint(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment and parsed.path == SUFFIX
            and re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parsed.netloc)
            and not parsed.netloc.endswith(":") and (parsed.port is None or 1 <= parsed.port <= 65535),
            "Expected full HTTPS Engine signatures endpoint")
    return value.removesuffix(SUFFIX)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, limit, key=None):
    parts = urlsplit(url)
    require(parts.scheme == "https" and parts.hostname and not parts.username and not parts.password
            and not parts.fragment and not parts.query and (parts.port is None or 1 <= parts.port <= 65535),
            "Unapproved HTTPS request")
    headers = {"Accept-Encoding": "identity", "User-Agent": "OpenSigWeave-Adapter"}
    if key is not None:
        headers["X-Engine-Key"] = key
    request = Request(url, headers=headers)
    with build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(
            cafile="/etc/ssl/certs/ca-certificates.crt"))).open(request, timeout=20) as response:
        require(response.status == 200 and response.headers.get("Content-Encoding", "identity") == "identity",
                "Unexpected HTTPS response")
        raw = response.read(limit + 1)
    require(0 < len(raw) <= limit, "Download exceeds permitted size")
    return raw


def validate_manifest(value, *, allow_legacy_paths=False):
    require(isinstance(value, dict) and set(value) == {"schema_version", "repository", "adapter_type", "engine_version",
            "channel", "source_commit", "content_sha256", "engine_api", "policy_write", "installable", "files"}
            and type(value.get("schema_version")) is int and value.get("schema_version") == 1
            and value.get("repository") == REPOSITORY and value.get("adapter_type") == "mailcow_rspamd"
            and value.get("engine_api") == "v1" and value.get("policy_write") == "v2",
            "Unsupported Engine manifest")
    revision = value.get("source_commit")
    version = value.get("engine_version")
    require(isinstance(revision, str) and COMMIT.fullmatch(revision)
            and isinstance(version, str) and VERSION.fullmatch(version), "Invalid Engine identity")
    require(value.get("channel") == ("beta" if "-beta" in version else "stable"), "Invalid release channel")
    rows = value.get("files")
    expected_paths = (ASSETS, tuple(FILES)) if allow_legacy_paths else (ASSETS,)
    require(isinstance(rows, list) and len(rows) == len(FILES)
            and tuple(row.get("path") if isinstance(row, dict) else None for row in rows) in expected_paths,
            "Unexpected adapter file inventory")
    for row in rows:
        name = row.get("path") if isinstance(row, dict) else None
        require(isinstance(row, dict) and set(row) == {"path", "size", "sha256", "url"}
                and row["path"] == name and type(row["size"]) is int and 0 < row["size"] <= MAX_FILE
                and isinstance(row["sha256"], str) and HEX.fullmatch(row["sha256"])
                and row["url"] == f"https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{name}",
                "Invalid or unapproved manifest file")
    identity = [{key: row[key] for key in ("path", "size", "sha256")} for row in rows]
    require(value.get("content_sha256") == sha(canonical(identity)), "Manifest content hash mismatch")
    require(type(value.get("installable")) is bool, "Invalid manifest eligibility")
    return value


def retrieve_manifest(base, key):
    global COMPOSE_DEBUG_REVISION
    manifest = validate_manifest(strict_json(fetch(base + "/api/v1/engine/adapter-manifest", MAX_JSON, key)))
    facts = strict_json(fetch(base + "/api/v1/engine/compatibility", MAX_JSON, key))
    require(isinstance(facts, dict) and all(facts.get(k) == manifest[k] for k in
            ("schema_version", "engine_version", "source_commit", "engine_api", "policy_write")),
            "Engine identity or compatibility changed during request")
    COMPOSE_DEBUG_REVISION = manifest["source_commit"]
    return manifest


def download(manifest, directory):
    # Never send the Engine key to GitHub. Paths and URLs were allowlisted.
    validate_manifest(manifest)
    trusted_directory(directory)
    for row in manifest["files"]:
        data = fetch(row["url"], row["size"])
        require(len(data) == row["size"] and hmac.compare_digest(sha(data), row["sha256"]),
                "Adapter file size or SHA-256 mismatch")
        target = directory / row["path"]
        ensure_directory(target.parent)
        harden_osw_directory(target.parent, 0o700)
        trusted_directory(target.parent)
        with target.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    return directory


def check_generation(directory, manifest, *, generation_storage=False):
    validate_manifest(manifest, allow_legacy_paths=generation_storage)
    for row in manifest["files"]:
        path = ASSET_TO_FILE[row["path"]] if generation_storage else row["path"]
        data = regular(directory / path, row["size"])
        require(len(data) == row["size"] and hmac.compare_digest(sha(data), row["sha256"]),
                "Local adapter integrity mismatch")


def legacy_artifacts(root, store, managed=False):
    locations = legacy_locations(root)
    candidates = tuple(locations[name] for name in ("launcher", "etc_manager", "etc_mailcow", "global_runtime",
                         "global_releases", "service", "timer", "enabled"))
    # /var/lib/opensigweave-adapter/private is also used for protected host
    # adapter secret storage; check genuine legacy artifacts under global_data
    # rather than treating the directory's mere existence as a legacy install.
    global_data = locations["global_data"]
    candidates += (
        global_data / "policy",
        global_data / "private/installed-release.json",
        global_data / "private/status-installation-id",
        global_data / "private/backups",
    )
    candidates += (store / "private", store / "runtime", store / "trust")
    rspamd = root / "data/conf/rspamd"
    candidates += tuple(rspamd / ("plugins.d" if name.endswith("/opensigweave.lua") else "lua") / Path(name).name
                        for name in FILES if name.startswith("rspamd/"))
    candidates += (rspamd / "local.d/opensigweave-policy",)
    found = [str(path) for path in candidates if os.path.lexists(path)]
    config = rspamd / "rspamd.conf.local"
    if os.path.lexists(config) and b"opensigweave" in (regular(config, allow_empty=True).replace(REF, b"", 1) if managed else regular(config, allow_empty=True)).lower():
        found.append(str(config))
    return found


def legacy_present(root, store, managed=False):
    return bool(legacy_artifacts(root, store, managed=managed))


def _legacy_artifact_failure(paths, *, phase, reason, action):
    # The candidate set is fixed by legacy_artifacts(); report only JSON-quoted
    # paths, never file contents, credentials, or configuration values.
    detail = json.dumps(sorted(set(paths)), ensure_ascii=True, separators=(",", ":"))
    return Refused(
        f"OSW-ADP-033 phase={phase} reason={reason} paths={detail} action={action}"
    )


def _verified_docker_rspamd_plugin_mountpoint(life, path):
    """Prove the one empty Mailcow source file is hidden by the managed bind."""
    expected_path = life.root / "data/conf/rspamd/plugins.d/opensigweave.lua"
    if path != expected_path:
        return False
    try:
        # Docker may create this host-side placeholder while preparing the
        # nested file bind. Its exact metadata and provenance are part of the
        # exception; a name match alone never grants an exemption.
        trusted_directory(path.parent)
        entry = path.lstat()
        require(stat.S_ISREG(entry.st_mode) and entry.st_uid == OWNER
                and stat.S_IMODE(entry.st_mode) == 0o644
                and entry.st_nlink == 1 and entry.st_size == 0,
                "Untrusted Docker-created Rspamd plugin mountpoint")
        require(regular(path, limit=0, allow_empty=True) == b"",
                "Docker-created Rspamd plugin mountpoint is not empty")
        checked = path.lstat()
        require((checked.st_dev, checked.st_ino, checked.st_mode, checked.st_uid, checked.st_gid,
                 checked.st_nlink, checked.st_size, checked.st_mtime_ns, checked.st_ctime_ns) ==
                (entry.st_dev, entry.st_ino, entry.st_mode, entry.st_uid, entry.st_gid,
                 entry.st_nlink, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns),
                "Docker-created Rspamd plugin mountpoint changed during inspection")

        state = life.state()
        require(state is not None and state["active"],
                "Docker-created Rspamd plugin mountpoint lacks active managed state")
        credentials = life.credentials()
        # A Mailcow refresh can reset the tracked file to its exact upstream
        # bytes. Only a managed update may stage the include again. Verify
        # the generation, both reference binds and the masked plugin first.
        if (COMPOSE_OPERATION == "update" and not os.path.lexists(life.journal)
                and life.read("reference") == STOCK_REFERENCE):
            metadata = life.reference_metadata()
            require(life.stock_reference_metadata in (None, metadata), "Mailcow reference metadata changed")
            life.stock_reference_metadata = metadata
        life.verify(state, credentials)
        effective = life._last_effective_compose
        require(isinstance(effective, dict) and isinstance(effective.get("name"), str),
                "Effective Compose state was not verified")
        service = effective.get("services", {}).get("rspamd-mailcow")
        require(isinstance(service, dict) and isinstance(service.get("volumes"), list),
                "Effective Rspamd Compose mounts were not verified")
        target = "/etc/rspamd/plugins.d"
        compose_mounts = [mount for mount in service["volumes"]
                          if isinstance(mount, dict) and mount.get("target") == target]
        require(len(compose_mounts) == 1, "Expected exactly one Rspamd plugin parent Compose bind")
        compose_mount = compose_mounts[0]
        require(compose_mount.get("type") == "bind"
                and Path(compose_mount.get("source", "")).resolve() == path.parent.resolve()
                and type(compose_mount.get("read_only", False)) is bool,
                "Unexpected Rspamd plugin parent Compose bind")

        # This is a provenance check for Docker's empty bind placeholder. The
        # candidate's controller APIs are checked during activation/update;
        # requiring the old generation's heartbeat here would block bootstrap.
        live = life.verify_live(effective["name"], True, require_active_runtime=False)
        live_mounts = [mount for mount in live.get("Mounts", [])
                       if isinstance(mount, dict) and mount.get("Destination") == target]
        require(len(live_mounts) == 1, "Expected exactly one live Rspamd plugin parent bind")
        live_mount = live_mounts[0]
        require(live_mount.get("Type") == "bind"
                and Path(live_mount.get("Source", "")).resolve() == path.parent.resolve()
                and type(live_mount.get("RW")) is bool
                and live_mount["RW"] == (not compose_mount.get("read_only", False)),
                "Unexpected live Rspamd plugin parent bind")
        if life.stock_reference_metadata:
            local = "/etc/rspamd/rspamd.conf.local"
            source = str(life.paths["reference"])
            configured = [m for m in service["volumes"] if m.get("target") == local]
            running = [m for m in live["Mounts"] if m.get("Destination") == local]
            require(len(configured) == len(running) == 1
                    and configured[0].get("type") == running[0].get("Type") == "bind"
                    and configured[0].get("source") == running[0].get("Source") == source
                    and configured[0].get("read_only", False) is False and running[0].get("RW") is True,
                    "Unexpected Mailcow Rspamd reference bind")
            digest = compose_at(life.root, "live_rspamd_reference", "exec", "-T",
                                "rspamd-mailcow", "sha256sum", local).split()
            require(digest == [sha(STOCK_REFERENCE).encode(), local.encode()],
                    "Live Rspamd reference differs from Mailcow stock file")
        return True
    except BackupApprovalRequired:
        raise
    except (Refused, OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def lifecycle_legacy_artifacts(life, managed=False):
    found = legacy_artifacts(life.root, life.store, managed=managed)
    placeholder = life.root / "data/conf/rspamd/plugins.d/opensigweave.lua"
    if found == [str(placeholder)] and _verified_docker_rspamd_plugin_mountpoint(life, placeholder):
        return []
    return found


def _temporary_rspamd_failure_diagnostic(result):
    """Reduce temporary Rspamd output to a fixed, secret-safe diagnostic token."""
    output = b"\n".join(value if isinstance(value, bytes) else
                       value.encode("utf-8", "ignore") if isinstance(value, str) else b""
                       for value in (getattr(result, "stdout", None), getattr(result, "stderr", None)))
    init = re.search(rb"OSW_RSPAMD_INIT_FAILURE reason=([a-z0-9_]{1,48})(?:\r?\n|$)", output)
    if init:
        allowed = {"architecture_unavailable", "cjson_library_missing", "mountinfo_unavailable",
                   "mount_overlap", "cjson_link_read_failed", "cjson_link_target_mismatch",
                   "cjson_link_target_missing", "cjson_path_occupied", "cjson_link_create_failed"}
        reason = init.group(1).decode("ascii")
        return "rspamd_init_" + (reason if reason in allowed else "guard_failed")
    if b"OSW_RSPAMD_CONFIGTEST_STARTED" in output:
        return "rspamd_configtest_failed"
    return "temporary_container_initialization_failed"


def compose(root, *args):
    # No inherited COMPOSE_FILE/DOCKER_HOST may select a different deployment.
    env = {"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"}
    operation = COMPOSE_OPERATION if re.fullmatch(r"[a-z][a-z0-9_]{0,31}", COMPOSE_OPERATION) else "adapter"
    stage = COMPOSE_STAGE if re.fullmatch(r"[a-z][a-z0-9_]{0,47}", COMPOSE_STAGE) else "compose_command"
    command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", *args]

    def failed(reason, status, diagnostic=None, stderr=b""):
        _record_compose_debug_failure(command, root, status, stderr)
        diagnostic_field = f" diagnostic={diagnostic}" if diagnostic is not None else ""
        raise Refused(
            "OSW-ADP-032 "
            f"operation={operation} stage={stage} reason={reason} exit_status={status}{diagnostic_field} "
            "action=inspect_compose_and_rspamd_state_read_only"
        ) from None

    try:
        result = subprocess.run(command, cwd=root, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=45, check=False)
    except FileNotFoundError:
        failed("docker_cli_unavailable", "unavailable")
    except PermissionError:
        failed("docker_execution_denied", "unavailable")
    except subprocess.TimeoutExpired as error:
        failed("compose_timeout", "timeout", stderr=error.stderr or b"")
    except OSError:
        failed("compose_execution_error", "unavailable")
    if result.returncode != 0:
        diagnostic = (_temporary_rspamd_failure_diagnostic(result)
                      if stage == "temporary_rspamd_configtest" else None)
        failed("compose_exit_status", result.returncode, diagnostic=diagnostic, stderr=result.stderr)
    return result.stdout


def compose_at(root, stage, *args):
    """Run Compose with a fixed, safe operation stage for failure reporting."""
    global COMPOSE_STAGE
    previous = COMPOSE_STAGE
    COMPOSE_STAGE = stage
    try:
        return compose(root, *args)
    finally:
        COMPOSE_STAGE = previous


def _migration_reason_token(message):
    """Return a safe, stable summary without copying arbitrary values into diagnostics."""
    value = str(message)
    value = re.sub(r"OSW-[A-Z]+-[0-9]{3}", "", value)
    value = re.sub(r"(?<![A-Za-z0-9_])/(?:[^\s,;\]\[()<>])+", "<path>", value)
    value = re.sub(r"oswadp_[0-9a-f_]+", "credential", value, flags=re.IGNORECASE)
    value = re.sub(r"(?i)(?:engine[_ -]?key|registration[_ -]?token|credential)(?:\s*[:=]\s*)\S+",
                   "credential=<redacted>", value)
    value = re.sub(r"(?i)(?:sha256|digest)(?:\s*[:=]\s*)[0-9a-f]{32,}", "digest=<redacted>", value)
    value = re.sub(r"(['\"]).*?\1", "<value>", value)
    token = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    return token[:96] or "migration_validation_failed"


def _migration_safe_detail(message):
    """Keep human context while removing paths, secrets, and arbitrary quoted data."""
    value = str(message)
    value = re.sub(r"OSW-[A-Z]+-[0-9]{3}", "", value)
    value = re.sub(r"(?i)(?:engine[_ -]?key|registration[_ -]?token|credential)(?:\s*[:=]\s*)\S+",
                   "credential=<redacted>", value)
    value = re.sub(r"(?i)(?:sha256|digest)(?:\s*[:=]\s*)[0-9a-f]{32,}", "digest=<redacted>", value)
    value = re.sub(r"oswadp_[0-9a-f_]+", "credential=<redacted>", value, flags=re.IGNORECASE)
    value = re.sub(r"(?<![A-Za-z0-9_])/(?:[^\s,;\]\[()<>])+", "<path>", value)
    value = re.sub(r"(['\"]).*?\1", "<value>", value)
    return re.sub(r"\s+", " ", value).strip()[:180]


def _migration_exception_reason(error):
    if isinstance(error, FileNotFoundError):
        return "required_path_missing"
    if isinstance(error, PermissionError):
        return "permission_denied"
    if isinstance(error, subprocess.TimeoutExpired):
        return "command_timeout"
    if isinstance(error, subprocess.CalledProcessError):
        return "command_failed"
    if isinstance(error, json.JSONDecodeError):
        return "invalid_json"
    if isinstance(error, UnicodeError):
        return "invalid_encoding"
    if isinstance(error, KeyError):
        return "required_field_missing"
    return re.sub(r"[^a-z0-9]+", "_", type(error).__name__.lower()).strip("_") or "migration_validation_failed"


def _migration_failure_record(error, fallback_phase="migration"):
    """Keep only bounded, non-secret failure metadata for a resumable journal."""
    message = str(error)
    code = re.search(r"\b(OSW-[A-Z]+-[0-9]{3})\b", message)
    phase = re.search(r"\bphase=([a-z0-9_]+)\b", message)
    reason = re.search(r"\breason=([a-z0-9_]+)\b", message)
    operation = _structured_failure_field(message, "operation")
    stage = _structured_failure_field(message, "stage")
    exit_status = _structured_failure_field(message, "exit_status")
    diagnostic = _structured_failure_field(message, "diagnostic")
    path = None
    path_match = re.search(r'\bpath=("(?:\\.|[^"\\])*")', message)
    if path_match:
        try:
            candidate = json.loads(path_match.group(1))
        except (ValueError, TypeError):
            candidate = None
        if (isinstance(candidate, str) and candidate.startswith("/") and ".." not in Path(candidate).parts
                and len(candidate) <= 4096):
            path = re.sub(r"oswadp_[0-9a-f_]+", "<redacted>", candidate, flags=re.IGNORECASE)
    detail = _migration_safe_detail(message)
    record = {"code": code.group(1) if code else "OSW-ADP-031",
              "phase": phase.group(1) if phase else fallback_phase,
              "reason": reason.group(1) if reason else _migration_exception_reason(error),
              "detail": detail or "migration failed; inspect local state",
              **({"path": path} if path is not None else {})}
    if operation and stage and exit_status:
        record.update(operation=operation, stage=stage, exit_status=exit_status)
    if diagnostic and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", diagnostic):
        record["diagnostic"] = diagnostic
    return record


def _acl_fingerprint(value):
    if value is None:
        return "none"
    if value == "unreadable":
        return "unreadable"
    return "sha256:" + sha(bytes.fromhex(value) if isinstance(value, str) else value)


def _permission_diagnostic(path, *, phase, reason, expected_mode, actual_mode,
                           expected_uid, actual_uid, expected_gid, actual_gid,
                           expected_acl=None, actual_acl=None, detail=None):
    mode_text = lambda value: "absent" if value is None else f"{value:04o}" if type(value) is int else str(value)
    uid_text = lambda value: "absent" if value is None else str(value)
    gid_text = lambda value: "absent" if value is None else str(value)
    safe_path = json.dumps(str(path), ensure_ascii=True)
    suffix = "" if detail is None else " detail=" + json.dumps(_migration_safe_detail(detail), ensure_ascii=True)
    return (f"OSW-ADP-031 phase={phase} reason={reason} path={safe_path} "
            f"expected_mode={mode_text(expected_mode)} actual_mode={mode_text(actual_mode)} "
            f"expected_uid={uid_text(expected_uid)} actual_uid={uid_text(actual_uid)} "
            f"expected_gid={gid_text(expected_gid)} actual_gid={gid_text(actual_gid)} "
            f"expected_acl={_acl_fingerprint(expected_acl)} actual_acl={_acl_fingerprint(actual_acl)}"
            f"{suffix} action=preserve_quarantine_and_review_host_state")


def _structured_failure_field(message, name):
    match = re.search(r"\b" + re.escape(name) + r"=([A-Za-z0-9._:-]+)\b", str(message))
    return match.group(1) if match else None


def _combine_migration_failures(original, rollback, *, action="preserve_quarantine_and_review_host_state"):
    original = original if isinstance(original, dict) else _migration_failure_record(original)
    rollback_message = str(rollback)
    code = _structured_failure_field(rollback_message, "code") or "OSW-ADP-031"
    phase = _structured_failure_field(rollback_message, "phase") or "rollback"
    reason = _structured_failure_field(rollback_message, "reason") or "rollback_failed"
    path = None
    path_match = re.search(r'\bpath=("(?:\\.|[^"\\])*")', rollback_message)
    if path_match:
        try:
            candidate = json.loads(path_match.group(1))
            if isinstance(candidate, str) and candidate.startswith("/") and ".." not in Path(candidate).parts:
                path = candidate
        except (ValueError, TypeError):
            pass
    fields = [f"{code} phase={phase} reason={reason}"]
    if path is not None:
        fields.append("path=" + json.dumps(path, ensure_ascii=True))
    for name in ("expected_mode", "actual_mode", "expected_uid", "actual_uid", "expected_gid", "actual_gid",
                 "expected_acl", "actual_acl"):
        value = _structured_failure_field(rollback_message, name)
        if value is not None:
            fields.append(f"{name}={value}")
    fields.extend((f"original_code={original['code']}", f"original_phase={original['phase']}",
                   f"original_reason={original['reason']}",
                   "original_detail=" + json.dumps(original["detail"], ensure_ascii=True)))
    diagnostic = original.get("diagnostic")
    if isinstance(diagnostic, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", diagnostic):
        fields.append(f"original_diagnostic={diagnostic}")
    for name in ("operation", "stage", "exit_status"):
        value = original.get(name)
        if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,47}|-?[0-9]{1,3}|timeout|unavailable", value):
            fields.append(f"original_{name}={value}")
    if original.get("path") is not None:
        fields.append("original_path=" + json.dumps(original["path"], ensure_ascii=True))
    fields.append("action=" + action)
    return " ".join(fields)


def migration_diagnostics(phase, code="OSW-ADP-030", action="inspect_state_before_retry"):
    """Give remaining legacy-lifecycle refusals a stable code and safe phase/reason."""
    def decorate(function):
        @functools.wraps(function)
        def wrapped(self, *args, **kwargs):
            try:
                return function(self, *args, **kwargs)
            except Refused as error:
                if re.match(r"OSW-[A-Z]+-[0-9]{3}(?:\s|:)", str(error)):
                    raise
                reason = _migration_reason_token(error)
                detail = json.dumps(_migration_safe_detail(error), ensure_ascii=True)
                raise Refused(f"{code} phase={phase} reason={reason} detail={detail} action={action}") from None
            except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as error:
                reason = _migration_exception_reason(error)
                fields = [code, f"phase={phase}", f"reason={reason}",
                          "detail=" + json.dumps(type(error).__name__, ensure_ascii=True)]
                path = getattr(error, "filename", None)
                if isinstance(path, (str, bytes, os.PathLike)):
                    fields.append("path=" + json.dumps(os.fsdecode(path), ensure_ascii=True))
                fields.append(f"action={action}")
                raise Refused(" ".join(fields)) from None
        return wrapped
    return decorate


def _normalized_mount_target(value):
    if not isinstance(value, str) or not value.startswith("/"):
        return None
    path = Path(value)
    if ".." in path.parts:
        return None
    return path.as_posix()


def _path_contains_symlink(path):
    path = Path(path)
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            if stat.S_ISLNK(current.lstat().st_mode):
                return True
        except OSError:
            return True
    return False


def _canonical_bind_matches(source, expected):
    """Compare bind paths by canonical host path without accepting symlink aliases."""
    if not isinstance(source, str) or not source.startswith("/"):
        return False
    candidate = Path(source)
    expected = Path(expected)
    if ".." in candidate.parts or _path_contains_symlink(candidate) or _path_contains_symlink(expected):
        return False
    try:
        return candidate.resolve(strict=True) == expected.resolve(strict=True)
    except (OSError, RuntimeError):
        return False


def _legacy_mount_error(reason, *, phase, service="rspamd-mailcow", target=None,
                        expected=(), observed=(), missing=(), source=None,
                        expected_source=None, kind=None, read_only=None):
    fields = ["OSW-ADP-029", f"phase={phase}", f"service={service}", f"reason={reason}"]
    if target is not None:
        fields.append("target=" + json.dumps(target, ensure_ascii=True))
    if expected:
        fields.append("expected_targets=" + json.dumps(sorted(expected), ensure_ascii=True))
    if observed:
        fields.append("observed_targets=" + json.dumps(sorted(observed), ensure_ascii=True))
    if missing:
        fields.append("missing_targets=" + json.dumps(sorted(missing), ensure_ascii=True))
    if source is not None:
        fields.append("source=" + json.dumps(source, ensure_ascii=True))
    if expected_source is not None:
        fields.append("expected_source=" + json.dumps(str(expected_source), ensure_ascii=True))
    if kind is not None:
        fields.append("mount_type=" + json.dumps(kind, ensure_ascii=True))
    if read_only is not None:
        fields.append("read_only=" + str(read_only).lower())
    fields.append("no changes made")
    raise Refused(" ".join(fields))


def namespace_host_id(mapping, namespace_id, label):
    """Translate an ID in a verified container namespace into a host ID."""
    require(type(namespace_id) is int and 0 <= namespace_id < 2**32,
            f"Invalid Rspamd {label} namespace identity")
    rows = []
    for line in mapping.splitlines():
        fields = line.split()
        require(len(fields) == 3 and all(re.fullmatch(r"[0-9]+", value) for value in fields),
                f"Cannot determine host-side Rspamd {label} mapping")
        inside, host, count = map(int, fields)
        require(count > 0 and inside + count <= 2**32 and host + count <= 2**32,
                f"Invalid host-side Rspamd {label} mapping")
        require(not any(inside < prior_inside + prior_count and prior_inside < inside + count
                        for prior_inside, _, prior_count in rows),
                f"Overlapping host-side Rspamd {label} mapping")
        rows.append((inside, host, count))
    matches = [host + namespace_id - inside for inside, host, count in rows
               if inside <= namespace_id < inside + count]
    require(len(matches) == 1, f"Rspamd {label} is not mapped into the host namespace")
    return matches[0]


def bind_rspamd_identity(identity):
    """Install the already-verified host-side identity for Mailcow path checks."""
    global WORKER_UID, WORKER_GID
    require(isinstance(identity, dict) and type(identity.get("worker_uid")) is int
            and type(identity.get("worker_gid")) is int,
            "Rspamd worker identity unavailable")
    WORKER_UID = identity.get("host_worker_uid", identity["worker_uid"])
    WORKER_GID = identity.get("host_worker_gid", identity["worker_gid"])
    require(type(WORKER_UID) is int and type(WORKER_GID) is int
            and 0 <= WORKER_UID < 2**32 and 0 <= WORKER_GID < 2**32,
            "Invalid host-side Rspamd worker identity")
    require(WORKER_UID != 0 and WORKER_GID != 0,
            "Rspamd worker maps to protected root ownership; no changes made")


def rspamd_version_from_output(output):
    match = re.search(
        r"(?m)^Rspamd daemon version ([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9][A-Za-z0-9.-]*)?)\s*$",
        output,
    )
    return match.group(1) if match else None


def rspamd_modules_from_output(output):
    enabled = re.search(r"(?mi)^\s*Modules enabled:\s*([^\r\n]*)", output)
    failed = re.search(r"(?mi)^\s*Modules disabled \(failed\):\s*([^\r\n]*)", output)
    if enabled is None or failed is None:
        return None
    return (
        {name.strip().lower() for name in enabled.group(1).split(",") if name.strip()},
        {name.strip().lower() for name in failed.group(1).split(",") if name.strip()},
    )


def host_worker_uid(identity):
    return identity.get("host_worker_uid", identity["worker_uid"])


def host_worker_gid(identity):
    return identity.get("host_worker_gid", identity["worker_gid"])


@migration_diagnostics("worker_identity", "OSW-ADP-030", "inspect_live_rspamd_identity_and_namespace_maps")
def worker_identity(root):
    version = compose_at(root, "rspamd_version_query", "exec", "-T", "rspamd-mailcow", "rspamd", "--version").decode("ascii", errors="replace")
    rspamd_version = rspamd_version_from_output(version)
    require(rspamd_version is not None, "Unable to determine a valid installed Rspamd version")
    uid = compose_at(root, "worker_uid_query", "exec", "-T", "rspamd-mailcow", "id", "-u", "_rspamd").decode("ascii").strip()
    gid = compose_at(root, "worker_gid_query", "exec", "-T", "rspamd-mailcow", "id", "-g", "_rspamd").decode("ascii").strip()
    require(re.fullmatch(r"[1-9][0-9]{0,8}", uid) and re.fullmatch(r"[1-9][0-9]{0,8}", gid),
            "Cannot determine non-root Rspamd worker identity")
    project = strict_json(compose_at(root, "worker_compose_project_query", "config", "--format", "json"))
    project_name = project.get("name")
    ids = compose_at(root, "worker_rspamd_container_query", "ps", "-q", "rspamd-mailcow").decode("ascii").split()
    require(isinstance(project_name, str) and len(ids) == 1
            and re.fullmatch(r"[0-9a-f]{12,64}", ids[0]),
            "Cannot identify the running Mailcow Rspamd container")
    inspected = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "inspect", ids[0]],
                               capture_output=True, timeout=30, check=False,
                               env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"})
    require(inspected.returncode == 0 and len(inspected.stdout) <= MAX_JSON,
            "Cannot inspect the running Mailcow Rspamd container")
    rows = strict_json(inspected.stdout)
    require(isinstance(rows, list) and len(rows) == 1, "Invalid Mailcow Rspamd container identity")
    row = rows[0]
    labels = row.get("Config", {}).get("Labels", {})
    require(row.get("State", {}).get("Running") is True
            and labels.get("com.docker.compose.project") == project_name
            and labels.get("com.docker.compose.service") == "rspamd-mailcow"
            and not row.get("HostConfig", {}).get("Privileged"),
            "Unexpected live Mailcow Rspamd container")
    pid = row.get("State", {}).get("Pid")
    require(type(pid) is int and pid > 0, "Cannot determine running Mailcow Rspamd process namespace")
    process = Path("/proc") / str(pid)
    try:
        uid_map = (process / "uid_map").read_text(encoding="ascii")
        gid_map = (process / "gid_map").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        raise Refused("Cannot determine host-side Rspamd UID/GID mapping; no changes made") from None
    worker_uid, worker_gid = int(uid), int(gid)
    host_uid = namespace_host_id(uid_map, worker_uid, "UID")
    host_gid = namespace_host_id(gid_map, worker_gid, "GID")
    require(host_uid != OWNER and host_gid != 0,
            "Rspamd worker maps to a protected host identity; no changes made")
    return {"worker_uid": worker_uid, "worker_gid": worker_gid,
            "host_worker_uid": host_uid, "host_worker_gid": host_gid,
            "rspamd_version": rspamd_version}


def preflight(root):
    regular(root / "docker-compose.yml")
    regular(root / "mailcow.conf", allow_empty=True)
    trusted_directory(root / "data/conf/rspamd")
    regular(root / "data/conf/rspamd/rspamd.conf.local", allow_empty=True)
    for name in ("compose.yml", "compose.yaml", "docker-compose.yaml", "compose.override.yml",
                 "compose.override.yaml", "docker-compose.override.yaml"):
        require(not os.path.lexists(root / name), "Alternate Compose file requires explicit migration review; untouched")
    if os.path.lexists(root / "docker-compose.override.yml"):
        regular(root / "docker-compose.override.yml", allow_empty=True)
    config = strict_json(compose_at(root, "preflight_compose_config", "config", "--format", "json"))
    service = config.get("services", {}).get("rspamd-mailcow")
    require(isinstance(service, dict) and not service.get("privileged"), "Unsupported Rspamd Compose service")
    compose_at(root, "preflight_compose_version", "version", "--short")
    version = compose_at(root, "preflight_rspamd_version", "exec", "-T", "rspamd-mailcow", "rspamd", "--version").decode("ascii", errors="replace")
    require(rspamd_version_from_output(version) is not None,
            "Unable to determine a valid installed Rspamd version")
    compose_at(root, "preflight_rspamd_configtest", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest")


@migration_diagnostics("legacy_service_preflight", "OSW-ADP-030", "inspect_mailcow_service_and_mount_state_read_only")
def legacy_service_preflight(root):
    regular(root / "docker-compose.yml")
    regular(root / "mailcow.conf", allow_empty=True)
    for name in ("compose.yml", "compose.yaml", "docker-compose.yaml", "compose.override.yml",
                 "compose.override.yaml", "docker-compose.override.yaml"):
        require(not os.path.lexists(root / name), "Alternate Compose file requires explicit migration review; untouched")
    compose_at(root, "legacy_compose_version", "version", "--short")
    compose_at(root, "legacy_rspamd_configtest", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest")


@migration_diagnostics("empty_quarantine_validation", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
def clear_empty_migration_quarantine(migration):
    migration.validate_quarantine_permissions()
    require(set(migration.directory.iterdir()) <= {migration.directory / ".gitignore"},
            "Unknown migration quarantine contents; review manually")
    marker = migration.directory / ".gitignore"
    if os.path.lexists(marker):
        require(regular(marker) == b"# Private OpenSigWeave migration recovery data\n*\n",
                "Unknown migration quarantine marker")
        atomic(marker, None)
    migration.directory.rmdir()
    sync_directory(migration.directory.parent)


# The managed file inventory is fixed, including recovery paths. Journals never
# supply filesystem paths. Credentials are not restored from rollback generations.
STOCK_REFERENCE = b"# rspamd.conf.local\n"
REF = b'\n# BEGIN OpenSigWeave shell adapter\n.include(try=false) "/etc/osw-adapter/opensigweave.conf"\n# END OpenSigWeave shell adapter\n'
MODULE_TARGETS = {
    FILES[0]: "/etc/rspamd/plugins.d/opensigweave.lua",
}
LEGACY_MODULE_TARGETS = {
    FILES[0]: "/etc/rspamd/plugins.d/opensigweave.lua",
    FILES[1]: "/etc/rspamd/lua/opensigweave_cid.lua",
    FILES[2]: "/etc/rspamd/lua/opensigweave_domain_policy.lua",
    FILES[3]: "/etc/rspamd/lua/opensigweave_mime.lua",
    FILES[4]: "/etc/rspamd/lua/opensigweave_runtime.lua",
}
# Mailcow's entrypoint creates cjson.so in the image's writable layer.
# A Compose run container gets a fresh layer, so recreate only this link before
# configtest; never rerun Mailcow initialization against host bind mounts.
TEMP_RSPAMD_CONFIGTEST_SCRIPT = r'''set -eu
init_failure() {
    printf 'OSW_RSPAMD_INIT_FAILURE reason=%s\n' "$1" >&2
    exit 78
}
arch=$(uname -m) || init_failure architecture_unavailable
target="/usr/lib/$arch-linux-gnu/liblua5.1-cjson.so.0.0.0"
link="/usr/lib/rspamd/cjson.so"
test -f "$target" || init_failure cjson_library_missing
[ -r /proc/self/mountinfo ] || init_failure mountinfo_unavailable
while read -r mount_id parent_id device root mount_point rest; do
    case "$mount_point" in
        /usr|/usr/lib|/usr/lib/rspamd|/usr/lib/rspamd/cjson.so|/usr/lib/rspamd/cjson.so/*) init_failure mount_overlap ;;
    esac
done < /proc/self/mountinfo
if [ -L "$link" ]; then
    link_target=$(readlink "$link") || init_failure cjson_link_read_failed
    [ "$link_target" = "$target" ] || init_failure cjson_link_target_mismatch
    test -f "$link" || init_failure cjson_link_target_missing
elif [ -e "$link" ]; then
    init_failure cjson_path_occupied
else
    ln -s "$target" "$link" || init_failure cjson_link_create_failed
fi
printf 'OSW_RSPAMD_CONFIGTEST_STARTED\n' >&2
exec rspamadm configtest
'''
LIMIT_JOURNAL = 32 * 1024 * 1024
IGNORE = b"# OpenSigWeave shell adapter private data\n*\n"
OVERRIDE_BEGIN = "# BEGIN OpenSigWeave shell compose mounts"
OVERRIDE_END = "# END OpenSigWeave shell compose mounts"


def _override_metadata(path):
    info = path.lstat()
    require(_is_mailcow_override(path) and stat.S_ISREG(info.st_mode)
            and info.st_uid == OWNER and info.st_nlink == 1 and not info.st_mode & 0o002,
            f"OSW-BST-002 path={path}: Unsafe Mailcow Compose override metadata")
    acl = _legacy_acl_metadata(path, "file")["access_acl"]
    return {"uid": info.st_uid, "gid": info.st_gid, "access_acl": acl}


def _valid_override_metadata(metadata):
    return (isinstance(metadata, dict) and set(metadata) == {"uid", "gid", "access_acl"}
            and type(metadata["uid"]) is int and metadata["uid"] == OWNER
            and type(metadata["gid"]) is int and 0 <= metadata["gid"] < 2**32
            and (metadata["access_acl"] is None
                 or (isinstance(metadata["access_acl"], str) and len(metadata["access_acl"]) <= 131072
                     and len(metadata["access_acl"]) % 2 == 0
                     and re.fullmatch(r"[0-9a-f]*", metadata["access_acl"]))))


def atomic(path, data, mode=0o600, *, file_metadata=None):
    trusted_directory(path.parent)
    orig_stat = None
    original_acl = None
    preserve_host_metadata = _is_rspamd_local_conf(path) or _is_mailcow_override(path)
    if file_metadata is not None:
        require(_is_mailcow_override(path) and _valid_override_metadata(file_metadata),
                f"OSW-ADP-031 phase=rollback reason=unsafe_recovery_permission path={json.dumps(str(path), ensure_ascii=True)} "
                "detail=invalid_override_metadata action=preserve_quarantine_and_review_host_state")
    if os.path.lexists(path):
        regular(path, LIMIT_JOURNAL, allow_empty=True)
        if preserve_host_metadata:
            orig_stat = path.lstat()
            original_acl = _legacy_acl_metadata(path, "file")["access_acl"]
        if file_metadata is not None:
            require(_override_metadata(path) == file_metadata,
                    f"OSW-ADP-031 phase=rollback reason=unsafe_recovery_permission path={json.dumps(str(path), ensure_ascii=True)} "
                    "detail=override_metadata_changed action=preserve_quarantine_and_review_host_state")
    if data is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".osw-write-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                if not _is_mailcow_host_file(path):
                    try:
                        os.removexattr(temporary, "system.posix_acl_access", follow_symlinks=False)
                    except OSError:
                        pass
                target_mode = stat.S_IMODE(orig_stat.st_mode) if orig_stat is not None else mode
                os.fchmod(stream.fileno(), target_mode)
                if file_metadata is not None:
                    target_uid, target_gid = file_metadata["uid"], file_metadata["gid"]
                    temporary_stat = os.fstat(stream.fileno())
                    if (temporary_stat.st_uid, temporary_stat.st_gid) != (target_uid, target_gid):
                        os.fchown(stream.fileno(), target_uid, target_gid)
                elif orig_stat is not None:
                    temporary_stat = os.fstat(stream.fileno())
                    if (temporary_stat.st_uid, temporary_stat.st_gid) != (orig_stat.st_uid, orig_stat.st_gid):
                        os.fchown(stream.fileno(), orig_stat.st_uid, orig_stat.st_gid)
                if file_metadata is not None or orig_stat is not None:
                    try:
                        acl_hex = file_metadata["access_acl"] if file_metadata is not None else original_acl
                        if acl_hex is None:
                            os.removexattr(temporary, "system.posix_acl_access", follow_symlinks=False)
                        else:
                            os.setxattr(temporary, "system.posix_acl_access", bytes.fromhex(acl_hex),
                                        follow_symlinks=False)
                    except OSError as error:
                        if original_acl is None and error.errno in (errno.ENODATA, errno.ENOTSUP,
                                                                    errno.EOPNOTSUPP, errno.EINVAL):
                            pass
                        else:
                            raise Refused(f"OSW-ADP-029 path={json.dumps(str(path), ensure_ascii=True)} "
                                          "reason=acl_preservation_failed; no changes made") from None
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def harden_osw_directory(path, mode=0o700):
    """Strip inherited POSIX ACLs and enforce restrictive permissions on an OSW-owned directory."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        for attr in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.removexattr(fd, attr)
            except OSError as error:
                if error.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                    raise Refused(f"OSW-BST-002 path={json.dumps(str(path), ensure_ascii=True)} "
                                  f"reason=private_acl_removal_failed attribute={attr}") from None
        os.fchmod(fd, mode)
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and stat.S_IMODE(info.st_mode) == mode,
                f"OSW-BST-002 path={json.dumps(str(path), ensure_ascii=True)} reason=private_directory_hardening_failed")
        for attr in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.getxattr(fd, attr)
            except OSError as error:
                if error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                    continue
                raise Refused(f"OSW-BST-002 path={json.dumps(str(path), ensure_ascii=True)} "
                              f"reason=private_acl_verification_failed attribute={attr}") from None
            raise Refused(f"OSW-BST-002 path={json.dumps(str(path), ensure_ascii=True)} "
                          f"reason=private_acl_remains attribute={attr}")
    finally:
        os.close(fd)


def ensure_directory(path):
    if not os.path.lexists(path):
        ensure_directory(path.parent)
        path.mkdir(mode=0o700)
        harden_osw_directory(path, 0o700)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    trusted_directory(path)


def read_optional(path):
    return regular(path, LIMIT_JOURNAL, allow_empty=True) if os.path.lexists(path) else None


def normalize_adapter_options(value):
    defaults = {"inline_images": "external", "max_response_size": 6291456, "timeout": 5.0,
                "max_message_size_mib": 50, "max_output_size_mib": 50, "system_mail_senders": []}
    if value is None:
        return defaults
    require(isinstance(value, dict) and set(value) <= set(defaults), "Unknown administrative adapter setting")
    require(("max_message_size_mib" in value) == ("max_output_size_mib" in value), "Both MIME size limits are required")
    options = dict(defaults, **value)
    senders = options["system_mail_senders"]
    require(options["inline_images"] in ("external", "cid") and type(options["max_response_size"]) is int
            and 1024 <= options["max_response_size"] <= 8388608 and type(options["timeout"]) in (int, float)
            and 0.5 <= options["timeout"] <= 15 and type(options["max_message_size_mib"]) is int
            and type(options["max_output_size_mib"]) is int
            and 1 <= options["max_message_size_mib"] <= 100
            and options["max_message_size_mib"] <= options["max_output_size_mib"] <= 125
            and isinstance(senders, list) and len(senders) <= 64
            and all(isinstance(sender, str) and len(sender) <= 254 and re.fullmatch(r"[a-z0-9._%+\-]+@[a-z0-9][a-z0-9.\-]*\.[a-z]{2,63}", sender) for sender in senders)
            and len(set(senders)) == len(senders), "Invalid administrative adapter settings")
    return options


def validate_settings(value, root, engine):
    require(isinstance(value, dict) and type(value.get("schema_version")) is int and value.get("schema_version") == 1
            and value.get("adapter_type") == "mailcow_rspamd", "Unsupported administrative configuration")
    settings = value.get("settings")
    require(isinstance(settings, dict) and set(settings) in ({"mailcow_root", "engine_url", "failure_policy", "policy_sync_interval_seconds"},
                         {"mailcow_root", "engine_url", "failure_policy", "policy_sync_interval_seconds", "adapter_settings"})
            and settings["mailcow_root"] == str(root) and settings["engine_url"] == engine
            and settings["failure_policy"] in ("enabled", "disabled")
            and type(settings["policy_sync_interval_seconds"]) is int
            and 30 <= settings["policy_sync_interval_seconds"] <= 3600,
            "Invalid or unsupported administrative configuration")
    normalize_adapter_options(settings.get("adapter_settings"))
    require(value.get("config_revision") == sha(canonical(settings)), "Administrative configuration hash mismatch")
    return value


def validate_policy(value, *, fresh=True):
    import time
    require(isinstance(value, dict) and set(value) == {"format", "generated_at", "policy_version", "domains"}
            and value["format"] == "opensigweave-domain-policy-v2", "Unsupported domain policy")
    domains = value["domains"]
    require(type(value["generated_at"]) is int and 0 < value["generated_at"] <= time.time() + 300
            and (not fresh or time.time() - value["generated_at"] <= 300)
            and isinstance(domains, dict) and len(domains) <= 10000, "Stale or invalid domain policy")
    for domain, required in domains.items():
        require(re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", domain)
                and type(required) is bool, "Invalid domain policy entry")
    require(value["policy_version"] == sha(canonical(domains)), "Domain policy hash mismatch")
    return value


def fetch_settings(root, engine, key):
    base = endpoint(engine)
    settings = validate_settings(strict_json(fetch(base + "/api/v1/engine/adapter-config", MAX_JSON, key)), root, engine)
    policy = validate_policy(strict_json(fetch(base + "/api/v1/mail/domain-policy", MAX_JSON, key)))
    return settings, policy


def ucl(settings, key, manifest, state):
    s = settings["settings"]
    runtime = {"runtime_installation_id": state["installation_id"],
               "runtime_root_sha256": sha(s["mailcow_root"].encode("utf-8")),
               "runtime_source_commit": manifest["source_commit"],
               "runtime_content_sha256": manifest["content_sha256"],
               "runtime_config_revision": settings["config_revision"],
               "runtime_engine_version": manifest["engine_version"],
               "runtime_channel": manifest["channel"],
               "runtime_rspamd_version": state["rspamd_version"],
               "domain_policy_runtime_file": "/etc/opensigweave-policy/runtime/policy.json"}
    return ("opensigweave {\n  api_url = " + json.dumps(s["engine_url"]) + ";\n  engine_api_key = " + json.dumps(key)
            + ";\n  failure_policy = " + json.dumps(s["failure_policy"]) + ";\n  domain_policy_file = \"/etc/opensigweave-policy/policy.json\";\n"
            + "  policy_sync_interval_seconds = " + str(s["policy_sync_interval_seconds"]) + ";\n"
            + "".join("  " + name + " = " + json.dumps(value) + ";\n" for name, value in normalize_adapter_options(s.get("adapter_settings")).items())
            + "".join("  " + name + " = " + json.dumps(value) + ";\n" for name, value in runtime.items())
            + "}\n").encode()


def verify_mailcow_backup(root, effective, spec, mount):
    """Recognize only Mailcow's existing read-only backup of the whole installation."""
    image = "ghcr.io/mailcow/restic:nightly-09112026"
    target = "/mailcow/install"
    require(spec.get("image") == image and not spec.get("privileged")
            and spec.get("entrypoint") is None and spec.get("command") is None
            and spec.get("cap_drop") == ["ALL"]
            and spec.get("cap_add") == ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID"]
            and spec.get("security_opt") == ["label=disable", "no-new-privileges:true"]
            and mount.get("source") == str(root) and mount.get("target") == target
            and mount.get("read_only") is True,
            "Unexpected Mailcow backup configuration")
    project = effective.get("name")
    volume_definitions = effective.get("volumes")
    require(isinstance(project, str) and isinstance(volume_definitions, dict),
            "Invalid effective Mailcow backup project")
    ids = compose_at(root, "live_restic_container_query", "ps", "-q", "restic-mailcow").decode().split()
    require(len(ids) == 1 and re.fullmatch(r"[0-9a-f]{12,64}", ids[0]), "Unexpected backup container identity")
    result = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "inspect", ids[0]],
                            capture_output=True, timeout=30, check=True,
                            env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"})
    rows = strict_json(result.stdout)
    require(isinstance(rows, list) and len(rows) == 1, "Invalid backup container inventory")
    row = rows[0]
    config = row["Config"]
    labels = config["Labels"]
    # OCI index and image config digests for the reviewed amd64 and arm64 manifests.
    host = row["HostConfig"]
    require(row["State"]["Running"] is True and host["Privileged"] is False
            and set(host["CapAdd"] or ()) == {"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID"}
            and len(host["CapAdd"] or ()) == 4 and host["CapDrop"] == ["ALL"]
            and set(host["SecurityOpt"] or ()) == {"label=disable", "no-new-privileges:true"}
            and len(host["SecurityOpt"] or ()) == 2
            and labels["com.docker.compose.project"] == project
            and labels["com.docker.compose.service"] == "restic-mailcow"
            and config["Image"] == image and row["Image"] in (
                "sha256:16db931d7597fbc46afe824941f282657d2d6d74d62faf82eca3b95c3e3bc78c",
                "sha256:114f2aa2a5be79a4c708d33b60f05f15d830044b12f22f2bd076274d521a648c",
                "sha256:128118e8d1411af0eb23810edfe6d4599cd90d1eb773fcc8f5462c5ddba6e532")
            and config["Entrypoint"] == ["/sbin/tini", "--"]
            and config["Cmd"] == ["/usr/bin/python3", "-u", "/usr/local/bin/restic_runner.py"],
            "Unexpected live Mailcow backup service")
    expected_targets = {"/var/vmail", "/var/vmail_index", "/mail_crypt", "/redis", "/rspamd",
                        "/sogo_backup", "/var/run/mysqld", target, "/cache", "/restore", "/repository"}
    read_only_targets = expected_targets - {"/cache", "/restore", "/repository"}

    def compose_inventory(rows):
        require(isinstance(rows, list), "Missing Mailcow backup Compose mounts")
        inventory = {}
        for item in rows:
            require(isinstance(item, dict), "Invalid Mailcow backup Compose mount")
            destination = item.get("target")
            require(isinstance(destination, str) and destination.startswith("/")
                    and ".." not in Path(destination).parts and destination in expected_targets
                    and destination not in inventory,
                    "Unexpected or duplicate Mailcow backup Compose target")
            kind, source = item.get("type"), item.get("source")
            read_only = item.get("read_only", False)
            require(type(read_only) is bool and read_only == (destination in read_only_targets)
                    and isinstance(source, str), "Unexpected Mailcow backup Compose permissions")
            if destination == target:
                require(kind == "bind" and source == str(root), "Mailcow backup bind differs")
            elif kind == "bind":
                require(destination == "/repository" and Path(source).is_absolute()
                        and not Path(source).resolve().is_relative_to(root)
                        and not root.is_relative_to(Path(source).resolve()),
                        "Unexpected Mailcow backup bind")
            else:
                definition = volume_definitions.get(source)
                require(kind == "volume" and isinstance(definition, dict)
                        and isinstance(definition.get("name"), str)
                        and not definition.get("external")
                        and definition.get("driver", "local") == "local"
                        and not definition.get("driver_opts"),
                        "Unexpected Mailcow backup volume")
            inventory[destination] = (kind, source, read_only)
        require(set(inventory) == expected_targets, "Mailcow backup mount inventory differs")
        return inventory

    expected = compose_inventory(spec.get("volumes"))
    live_rows = row.get("Mounts")
    require(isinstance(live_rows, list), "Missing live Mailcow backup mounts")
    live_inventory = {}
    for item in live_rows:
        require(isinstance(item, dict), "Invalid live Mailcow backup mount")
        destination = item.get("Destination")
        kind, source, read_write = item.get("Type"), item.get("Source"), item.get("RW")
        require(isinstance(destination, str) and destination in expected_targets
                and destination not in live_inventory and type(read_write) is bool
                and read_write == (destination not in read_only_targets),
                "Unexpected or duplicate live Mailcow backup mount")
        expected_kind, expected_source, _ = expected[destination]
        require(kind == expected_kind, "Live Mailcow backup mount type differs")
        if kind == "bind":
            require(source == expected_source, "Live Mailcow backup bind differs")
        else:
            definition = volume_definitions[expected_source]
            source_path = Path(source) if isinstance(source, str) else Path()
            require(item.get("Name") == definition["name"] and item.get("Driver") == "local"
                    and source_path.is_absolute() and ".." not in source_path.parts
                    and source_path.parts[-2:] == (definition["name"], "_data"),
                    "Live Mailcow backup volume differs")
        live_inventory[destination] = (kind, source, not read_write)
    require(set(live_inventory) == expected_targets, "Live Mailcow backup mount inventory differs")


class Lifecycle:
    def __init__(self, root):
        self.root = root
        self.store = root / "data/conf/osw-adapter"
        self.journal = self.store / "transaction.json"
        self.worker = None
        self._last_effective_compose = None
        self.stock_reference_metadata = None
        self.trust_mailcow_restic = False
        self._warned_rspamd_version = False
        self.runtime_cache = self.store / "policy/runtime"
        self.runtime_heartbeat = self.runtime_cache / "heartbeat.json"
        self.paths = {"script": root / "osw-adapter.sh", "reference": root / "data/conf/rspamd/rspamd.conf.local",
                      "override": root / "docker-compose.override.yml", "ignore": self.store / ".gitignore",
                      "credentials": self.store / "adapter.conf", "state": self.store / "state.json",
                      "policy": self.store / "policy/policy.json", "ucl": self.store / "active/opensigweave.conf"}
        for generation in ("active", "rollback"):
            for name in (*FILES, "manifest.json", "settings.json"):
                self.paths[generation + "/" + name] = self.store / generation / name

    def mode(self, name):
        if name == "script":
            return 0o700
        if name in ("reference", "override", "policy") or name.startswith("active/rspamd/"):
            return 0o644
        return 0o600

    def read(self, name):
        return read_optional(self.paths[name])

    def put(self, name, data, mode=None, override_metadata=None):
        path = self.paths[name]
        if data is not None:
            ensure_directory(path.parent)
        if path.parent.exists():
            atomic(path, data, self.mode(name) if mode is None else mode,
                   file_metadata=override_metadata)

    def _override_volumes(self, *, legacy=False):
        targets = LEGACY_MODULE_TARGETS if legacy else MODULE_TARGETS
        volumes = []
        for name, target in targets.items():
            volumes.append({"type": "bind", "source": str(self.paths["active/" + name]), "target": target,
                            "read_only": True, "bind": {"create_host_path": False}})
        if not legacy:
            # One directory bind avoids creating nested targets under Mailcow's
            # read-only /etc/rspamd/lua mount. Keep the prior runtime path as a
            # read-only alias so the previous signed generation can roll back.
            source = str(self.store / "active/rspamd")
            for target in ("/etc/osw-adapter/lua", "/etc/opensigweave-runtime"):
                volumes.append({"type": "bind", "source": source, "target": target,
                                "read_only": True, "bind": {"create_host_path": False}})
        volumes.append({"type": "bind", "source": str(self.paths["ucl"]), "target": "/etc/osw-adapter/opensigweave.conf",
                        "read_only": True, "bind": {"create_host_path": False}})
        # Independent writer paths: admin snapshot read-only; only the
        # dedicated worker cache is writable. Neither exposes credentials.
        volumes.append({"type": "bind", "source": str(self.store / "policy"), "target": "/etc/opensigweave-policy",
                        "read_only": True, "bind": {"create_host_path": False}})
        volumes.append({"type": "bind", "source": str(self.runtime_cache), "target": "/etc/opensigweave-policy/runtime",
                        "read_only": False, "bind": {"create_host_path": False}})
        return volumes

    def override(self):
        return canonical({"services": {"rspamd-mailcow": {"volumes": self._override_volumes()}}}) + b"\n"

    def legacy_override(self):
        return canonical({"services": {"rspamd-mailcow": {"volumes": self._override_volumes(legacy=True)}}}) + b"\n"

    def override_layouts(self):
        return tuple({volume["target"]: volume for volume in strict_json(value)["services"]["rspamd-mailcow"]["volumes"]}
                     for value in (self.override(), self.legacy_override()))

    def override_block(self, indent, kind, value=None):
        # Insert a strictly bounded YAML block into an existing block-style
        # override. Existing bytes are neither parsed and reserialized nor
        # removed. Compose itself validates the resulting semantic delta.
        prefix = " " * indent
        lines = [prefix + OVERRIDE_BEGIN]
        if kind == "services":
            lines.append(prefix + "services:")
            prefix += "  "
        if kind in ("services", "service"):
            lines.append(prefix + "rspamd-mailcow:")
            prefix += "  "
        if kind in ("services", "service", "volumes"):
            lines.append(prefix + "volumes:")
            prefix += "  "
        raw = self.override() if value is None else value
        for volume in strict_json(raw)["services"]["rspamd-mailcow"]["volumes"]:
            lines.append(prefix + "- " + canonical(volume).decode("ascii"))
        lines.append(" " * indent + OVERRIDE_END)
        return ("\n".join(lines) + "\n").encode("utf-8")

    def combined_override(self, original):
        if original is None:
            return self.override()
        require(len(original) <= MAX_FILE and (not original or original.endswith(b"\n"))
                and b"\r" not in original and b"\t" not in original,
                "Unsupported override formatting; preserve the file and review manually")
        raw = original.decode("utf-8")
        require(OVERRIDE_BEGIN not in raw and OVERRIDE_END not in raw,
                "Untracked managed Compose markers")
        # Support ordinary block mapping/list YAML with fixed indentation.
        # Reject flow maps, aliases, !override, duplicate keys and ambiguous
        # nesting rather than guessing how to merge a foreign file.
        lines = raw.splitlines(keepends=True)
        def significant(i):
            return bool(lines[i].strip()) and not lines[i].lstrip().startswith("#")
        def level(i):
            return len(lines[i]) - len(lines[i].lstrip(" "))
        def end_of(start, limit, indent):
            return next((i for i in range(start + 1, limit) if significant(i) and level(i) <= indent), limit)
        def key_at(start, end, indent, name):
            pattern = re.compile(r"^" + " " * indent + re.escape(name) + r"\s*:")
            hits = [i for i in range(start, end) if significant(i) and pattern.match(lines[i])]
            require(len(hits) <= 1, "Ambiguous duplicate override key")
            if hits:
                require(re.fullmatch(r" " * indent + re.escape(name) + r": *?(?:#.*)?\n", lines[hits[0]]) is not None,
                        "Unsupported flow or tagged override key; untouched")
                return hits[0]
            return None
        require(not any(significant(i) and level(i) == 0 and not re.match(r"^[A-Za-z0-9_.-]+:", lines[i])
                        for i in range(len(lines))), "Unsupported override document syntax; untouched")
        service_map = key_at(0, len(lines), 0, "services")
        if service_map is None:
            where, indent, kind = len(lines), 0, "services"
        else:
            map_end = end_of(service_map, len(lines), 0)
            require(all(level(i) >= 2 for i in range(service_map+1, map_end) if significant(i)),
                    "Unsupported services indentation")
            service = key_at(service_map+1, map_end, 2, "rspamd-mailcow")
            if service is None:
                where, indent, kind = map_end, 2, "service"
            else:
                service_end = end_of(service, map_end, 2)
                require(all(level(i) >= 4 for i in range(service+1, service_end) if significant(i)),
                        "Unsupported Rspamd override indentation")
                volumes = key_at(service+1, service_end, 4, "volumes")
                if volumes is None:
                    where, indent, kind = service_end, 4, "volumes"
                else:
                    volume_end = end_of(volumes, service_end, 4)
                    require(all(level(i) >= 6 and (level(i) != 6 or lines[i].startswith("      - "))
                                for i in range(volumes+1, volume_end) if significant(i)), "Unsupported override volume list")
                    where, indent, kind = volume_end, 6, "items"
        return ("".join(lines[:where]).encode("utf-8") + self.override_block(indent, kind)
                + "".join(lines[where:]).encode("utf-8"))

    def base_override_data(self, raw, active):
        if not active:
            require(raw is None or (OVERRIDE_BEGIN.encode() not in raw and OVERRIDE_END.encode() not in raw),
                    "Untracked managed Compose markers")
            return raw
        if raw in (self.override(), self.legacy_override()):
            return None
        require(raw is not None, "Changed Compose override")
        # Strip only an exact current or legacy generated block, preserving edits elsewhere.
        require(raw.count(OVERRIDE_BEGIN.encode()) == raw.count(OVERRIDE_END.encode()) == 1,
                "Changed Compose override")
        for value in (self.override(), self.legacy_override()):
            for indent, kind in ((0,"services"),(2,"service"),(4,"volumes"),(6,"items")):
                block = self.override_block(indent, kind, value)
                if raw.count(block) == 1:
                    return raw.replace(block, b"", 1)
        raise Refused("Changed Compose override; managed block no longer matches")

    def base_override(self, active):
        return self.base_override_data(self.read("override"), active)

    def normalize_active_override(self):
        raw = self.read("override")
        normalized = self.combined_override(self.base_override_data(raw, True))
        if normalized != raw:
            path = self.paths["override"]
            metadata = _override_metadata(path)
            mode = stat.S_IMODE(path.lstat().st_mode)
            self.put("override", normalized, mode, override_metadata=metadata)

    def validate_override_delta(self, previous, proposed, old_active, new_active):
        # Ask Compose to resolve the actual candidate in a temporary file
        # before mutating the existing override. Compare every non-OSW field.
        if previous is None and not old_active:
            return
        baseline = strict_json(compose_at(self.root, "candidate_baseline_config", "config", "--format", "json"))
        with tempfile.NamedTemporaryFile(dir=self.root, prefix=".osw-compose-", suffix=".yml") as candidate:
            args = ["-f", "docker-compose.yml"]
            if proposed is not None:
                candidate.write(proposed)
                candidate.flush()
                args += ["-f", candidate.name]
            result = strict_json(compose_at(self.root, "generated_override_candidate_config", *args, "config", "--format", "json"))
        layouts = self.override_layouts()
        known_targets = set().union(*(set(layout) for layout in layouts))
        def remove_managed(value, active, allowed_layouts):
            service = value.get("services", {}).get("rspamd-mailcow")
            require(isinstance(service, dict), "Missing Rspamd service in override preflight")
            rows = service.get("volumes", [])
            found = set()
            kept = []
            for row in rows:
                target = row.get("target")
                if target not in known_targets:
                    kept.append(row)
                    continue
                valid = any(target in expected and row.get("type") == "bind"
                            and row.get("source") == expected[target]["source"]
                            and row.get("read_only", False) == expected[target]["read_only"]
                            for expected in allowed_layouts)
                require(active and target not in found and valid,
                        "Foreign Compose override conflicts with adapter mounts")
                found.add(target)
            expected_sets = [set(layout) for layout in allowed_layouts]
            require((active and found in expected_sets) or (not active and not found),
                    "Candidate override mount mismatch")
            if kept:
                service["volumes"] = kept
            else:
                service.pop("volumes", None)
            return value
        baseline = remove_managed(baseline, old_active, layouts if old_active else ())
        result = remove_managed(result, new_active, (layouts[0],) if new_active else ())
        require(baseline == result, "Compose override would change unrelated configuration; untouched")

    def prepare_module_directory(self):
        path = self.store / "active/rspamd"
        ensure_directory(path)
        info = path.lstat()
        expected = {self.paths["active/" + name] for name in FILES[:5]}
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and not info.st_mode & 0o022
                and set(path.iterdir()) == expected, "OSW-BST-002: Unsafe verified Lua module directory")
        # Verify the full signed generation before exposing its Lua directory.
        self.load("active")
        # These verified Lua sources contain no credentials. Rspamd's mapped
        # worker must be able to traverse the read-only directory bind.
        harden_osw_directory(path, 0o755)
        trusted_directory(path)

    def prepare_runtime(self):
        require(self.worker is not None, "Rspamd worker identity unavailable")
        parent = self.runtime_cache.parent
        ensure_directory(parent)
        parent.chmod(0o755)
        if not os.path.lexists(self.runtime_cache):
            self.runtime_cache.mkdir(mode=0o700)
            harden_osw_directory(self.runtime_cache, 0o700)
            os.chown(self.runtime_cache, host_worker_uid(self.worker), host_worker_gid(self.worker))
            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        self.check_runtime()

    def check_runtime(self):
        trusted_directory(self.runtime_cache.parent)
        info = self.runtime_cache.lstat()
        require(self.worker is not None and stat.S_ISDIR(info.st_mode)
                and (info.st_uid, info.st_gid) == (host_worker_uid(self.worker), host_worker_gid(self.worker))
                and stat.S_IMODE(info.st_mode) == 0o700, "Unsafe Rspamd policy cache ownership")

    def runtime_files(self):
        if not os.path.lexists(self.runtime_cache):
            return []
        self.check_runtime()
        result = []
        for path in self.runtime_cache.iterdir():
            require(re.fullmatch(r"(?:policy\.json|heartbeat\.json)(?:\.[a-f0-9]{32}\.tmp)?", path.name),
                    "Unexpected runtime cache file; no deletion permitted")
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid) ==
                    (host_worker_uid(self.worker), host_worker_gid(self.worker))
                    and info.st_nlink == 1 and not info.st_mode & 0o022
                    and info.st_size <= (MAX_HEARTBEAT if path.name.startswith("heartbeat.json") else MAX_JSON),
                    "Unsafe runtime cache file")
            result.append(path)
        return result

    def clear_runtime_heartbeat(self):
        # A marker is valid only for the current container start. Removing the
        # previous one before recreation prevents a stale accepted heartbeat
        # from qualifying a new Rspamd process.
        for path in self.runtime_files():
            if path.name == "heartbeat.json":
                path.unlink()
                fd = os.open(self.runtime_cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)

    def verify_runtime_heartbeat(self, started_at):
        if not os.path.lexists(self.runtime_heartbeat):
            return False
        self.check_runtime()
        self.runtime_files()
        entry = self.runtime_heartbeat.lstat()
        with os.fdopen(os.open(self.runtime_heartbeat, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            require((entry.st_dev, entry.st_ino) == (info.st_dev, info.st_ino)
                    and stat.S_ISREG(info.st_mode)
                    and (info.st_uid, info.st_gid) ==
                    (host_worker_uid(self.worker), host_worker_gid(self.worker))
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_size <= MAX_HEARTBEAT,
                    "Unsafe managed Rspamd controller heartbeat receipt")
            raw = stream.read(MAX_HEARTBEAT + 1)
            final = self.runtime_heartbeat.lstat()
            require(len(raw) == info.st_size
                    and (final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns, final.st_ctime_ns) ==
                    (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns),
                    "Managed Rspamd controller heartbeat receipt changed during read")
        record = strict_json(raw)
        require(isinstance(record, dict) and set(record) == {
            "schema", "event", "installation_id", "source_commit", "content_sha256",
            "applied_config_revision", "observed_at",
        }, "Invalid managed Rspamd controller heartbeat receipt")
        state = strict_json(regular(self.paths["state"], MAX_JSON, private=True))
        manifest, settings = self.load("active")
        expected = {
            "schema": 1,
            "event": "heartbeat",
            "installation_id": state["installation_id"],
            "source_commit": manifest["source_commit"],
            "content_sha256": manifest["content_sha256"],
            "applied_config_revision": settings["config_revision"],
        }
        require(all(record.get(name) == value for name, value in expected.items())
                and type(record.get("observed_at")) is int and record["observed_at"] > 0,
                "Managed Rspamd controller heartbeat receipt does not match the active generation")
        try:
            parsed_started_at = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
            require(parsed_started_at.tzinfo is not None and parsed_started_at.utcoffset() is not None,
                    "Managed Rspamd controller runtime startup timezone is unavailable")
            started_ms = int(parsed_started_at.timestamp() * 1000)
        except (AttributeError, TypeError, ValueError, OverflowError):
            raise Refused("Managed Rspamd controller runtime startup is unavailable") from None
        now_ms = int(time.time() * 1000)
        require(started_ms > 0 and started_ms - 1000 <= record["observed_at"] <= now_ms + 300_000,
                "Managed Rspamd controller heartbeat receipt is stale")
        return True

    def clear_runtime(self):
        # Called only after the runtime mounts have been removed or before
        # the initial transaction has ever been activated.
        for path in self.runtime_files():
            path.unlink()
        if os.path.lexists(self.runtime_cache):
            self.runtime_cache.rmdir()

    def reference_metadata(self):
        path = self.paths["reference"]
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and mode in (0o644, 0o664)
                and (info.st_uid == OWNER or (info.st_uid, info.st_gid) ==
                     (host_worker_uid(self.worker), host_worker_gid(self.worker))),
                "Unsafe Mailcow reference metadata")
        return {"uid": info.st_uid, "gid": info.st_gid, "mode": mode,
                "acl": _legacy_acl_metadata(path, "file")["access_acl"]}

    def reference(self, active):
        data = self.read("reference") or b""
        if active and self.stock_reference_metadata:
            require(data == STOCK_REFERENCE, "Rspamd reference changed during preflight")
            return data
        require(data.count(REF) == (1 if active else 0), "Changed or missing managed Rspamd reference")
        rest = data.replace(REF, b"", 1) if active else data
        require(b"opensigweave" not in rest.lower(), "Unmanaged OpenSigWeave Rspamd configuration; review required")
        return rest

    def config(self, active):
        global COMPOSE_DEBUG_MOUNTS
        COMPOSE_DEBUG_MOUNTS = []
        for name in ("compose.yml", "compose.yaml", "docker-compose.yaml", "compose.override.yml",
                     "compose.override.yaml", "docker-compose.override.yaml"):
            require(not os.path.lexists(self.root / name), "Unexpected alternate Compose file; untouched")
        value = strict_json(compose_at(self.root, "effective_adapter_compose_config", "config", "--format", "json"))
        services = value.get("services", {})
        service = services.get("rspamd-mailcow")
        require(isinstance(service, dict) and not service.get("privileged"), "Unsupported Rspamd service")
        layouts = self.override_layouts()
        known_targets = set().union(*(set(layout) for layout in layouts))
        for volume in value.get("volumes", {}).values():
            device = (volume.get("driver_opts") or {}).get("device", "")
            if isinstance(device, str) and device.startswith("/"):
                path = Path(device).resolve()
                require(not (path == self.store or path in self.store.parents or self.store in path.parents),
                        "Named volume aliases adapter storage")
        found = set()
        for service_name, spec in services.items():
            for mount in spec.get("volumes", []):
                require(isinstance(mount, dict), "Unresolved Compose mount")
                source, target = mount.get("source", ""), mount.get("target", "")
                if service_name == "rspamd-mailcow" and target in known_targets:
                    valid = any(target in expected and mount.get("type") == "bind"
                                and source == expected[target]["source"]
                                and mount.get("read_only", False) == expected[target]["read_only"]
                                for expected in layouts)
                    require(active and target not in found and valid, "Conflicting Rspamd adapter mount")
                    found.add(target)
                else:
                    require(isinstance(target, str) and target.startswith("/") and ".." not in Path(target).parts, "Invalid mount target")
                    if service_name == "rspamd-mailcow":
                        target_path = Path(target)
                        init_link = Path("/usr/lib/rspamd/cjson.so")
                        require(not (target_path == init_link or target_path in init_link.parents
                                     or init_link in target_path.parents),
                                "Foreign mount overlaps temporary Rspamd initialization path")
                    if service_name == "rspamd-mailcow" and mount.get("type") != "bind":
                        require(not any(Path(target) in Path(item).parents or Path(item) in Path(target).parents for item in known_targets),
                                "Foreign non-bind mount overlaps adapter target")
                    if mount.get("type") != "bind":
                        continue
                    require(isinstance(source, str) and source.startswith("/") and ".." not in Path(source).parts, "Unresolved bind source")
                    require(isinstance(target, str) and target.startswith("/") and ".." not in Path(target).parts, "Invalid bind target")
                    source_path = Path(source).resolve()
                    if service_name == "restic-mailcow" and source == str(self.root) and target == "/mailcow/install":
                        if not self.trust_mailcow_restic:
                            raise BackupApprovalRequired(
                                "Mailcow Restic can read protected adapter data; explicit administrator approval "
                                "required before using --trust-mailcow-restic")
                        verify_mailcow_backup(self.root, value, spec, mount)
                        continue
                    require(not (source_path == self.store or source_path in self.store.parents or self.store in source_path.parents),
                            "Foreign bind exposes adapter storage")
                    if service_name == "rspamd-mailcow":
                        target_path = Path(target)
                        for item in known_targets:
                            item_path = Path(item)
                            if item_path in target_path.parents:
                                raise Refused("Foreign mount shadows adapter target")
                            if target_path in item_path.parents:
                                require(str(target_path).startswith("/etc/rspamd") and source_path ==
                                        self.root / "data/conf/rspamd" / target_path.relative_to("/etc/rspamd"),
                                        "Foreign parent mount overlaps adapter target")
        valid_sets = [set(layout) for layout in layouts]
        require((active and found in valid_sets) or (not active and not found),
                "Effective Compose mount inventory does not match")
        require(isinstance(value.get("name"), str) and bool(value["name"]), "Missing Compose project identity")
        if active and isinstance(service.get("volumes", []), list):
            COMPOSE_DEBUG_MOUNTS = [dict((key, mount[key]) for key in ("type", "source", "target", "read_only")
                                         if key in mount)
                                    for mount in service["volumes"][:64] if isinstance(mount, dict)]
        self._last_effective_compose = value
        return value["name"]

    def activate(self, active, *, require_controller_heartbeat=True):
        project = self.config(active)
        compose_at(self.root, "temporary_rspamd_configtest", "run", "--rm", "--no-deps",
                   "--entrypoint", "/bin/sh", "rspamd-mailcow", "-ec", TEMP_RSPAMD_CONFIGTEST_SCRIPT)
        if active:
            self.clear_runtime_heartbeat()
        compose_at(self.root, "rspamd_recreate", "up", "-d", "--no-deps", "--force-recreate", "rspamd-mailcow")
        compose_at(self.root, "post_activation_rspamd_configtest", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest")
        self.verify_live(project, active, require_controller_heartbeat=require_controller_heartbeat)
        if active:
            identity = str(self.worker["worker_uid"]) + ":" + str(self.worker["worker_gid"])
            compose_at(self.root, "runtime_policy_access_probe", "exec", "-T", "--user", identity, "rspamd-mailcow", "sh", "-c",
                    "test -r /etc/opensigweave-policy/policy.json && test -w /etc/opensigweave-policy/runtime && test ! -w /etc/opensigweave-policy/policy.json")

    @migration_diagnostics("rspamd_runtime_capabilities", "OSW-ADP-030", "inspect_rspamd_runtime_capabilities")
    def qualify_rspamd_runtime(self, active, *, require_active_runtime=True):
        # Rspamd's version string identifies the build, not the Lua APIs used
        # by this adapter. Always exercise the effective configuration. An
        # update may defer checks for the currently installed controller until
        # the signed candidate is activated; that candidate is fully qualified
        # before the update transaction commits.
        compose_at(self.root, "rspamd_capability_configtest", "exec", "-T",
                   "rspamd-mailcow", "rspamadm", "configtest")
        if not active or not require_active_runtime:
            return
        output = compose_at(self.root, "rspamd_capability_module_probe", "exec", "-T",
                            "rspamd-mailcow", "rspamadm", "configdump", "-m").decode("ascii", errors="replace")
        modules = rspamd_modules_from_output(output)
        require(modules is not None, "Cannot verify active OpenSigWeave Rspamd module capabilities")
        enabled, failed = modules
        require("opensigweave" in enabled and "opensigweave" not in failed,
                "OpenSigWeave Rspamd runtime capabilities are unavailable")

    def verify_live(self, project, active, *, require_active_runtime=True,
                    require_controller_heartbeat=True):
        ids = compose_at(self.root, "live_rspamd_container_query", "ps", "-q", "rspamd-mailcow").decode().split()
        require(len(ids) == 1 and re.fullmatch(r"[0-9a-f]{12,64}", ids[0]), "Unexpected Rspamd container identity")
        result = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "inspect", ids[0]], capture_output=True, timeout=30, check=True,
                                env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"})
        row = strict_json(result.stdout)[0]
        labels = row.get("Config", {}).get("Labels", {})
        require(row.get("State", {}).get("Running") is True and labels.get("com.docker.compose.project") == project
                and labels.get("com.docker.compose.service") == "rspamd-mailcow"
                and not row.get("HostConfig", {}).get("Privileged"), "Unexpected running Rspamd container")
        layouts = self.override_layouts()
        known_targets = set().union(*(set(layout) for layout in layouts))
        matches = [m for m in row.get("Mounts", []) if m.get("Destination") in known_targets]
        destinations = {m["Destination"] for m in matches}
        valid_sets = [set(layout) for layout in layouts]
        require(len(matches) == len(destinations) and ((active and destinations in valid_sets) or (not active and not matches)),
                "Active Rspamd adapter mount count differs")
        expected = next((layout for layout in layouts if set(layout) == destinations), {})
        for mount in row.get("Mounts", []):
            if mount in matches:
                continue
            source, target = mount.get("Source", ""), mount.get("Destination", "")
            if mount.get("Type") == "bind":
                require(source.startswith("/") and target.startswith("/"), "Unresolved live bind mount")
                path = Path(source).resolve()
                require(not (path == self.store or path in self.store.parents or self.store in path.parents),
                        "Live bind exposes private adapter storage")
            target_path = Path(target)
            for item in known_targets:
                item_path = Path(item)
                require(item_path not in target_path.parents, "Live mount shadows adapter target")
                if target_path in item_path.parents:
                    require(mount.get("Type") == "bind" and str(target_path).startswith("/etc/rspamd") and Path(source).resolve() ==
                            self.root / "data/conf/rspamd" / target_path.relative_to("/etc/rspamd"), "Unexpected live parent mount")
        for mount in matches:
            v = expected[mount["Destination"]]
            require(mount.get("Type") == "bind" and mount.get("Source") == v["source"]
                    and mount.get("RW") == (not v["read_only"]), "Active Rspamd adapter mount differs")
        self.qualify_rspamd_runtime(active, require_active_runtime=require_active_runtime)
        if active and require_active_runtime and require_controller_heartbeat:
            started_at = row.get("State", {}).get("StartedAt")
            require(isinstance(started_at, str) and started_at,
                    "Managed Rspamd controller runtime startup is unavailable")
            deadline = time.monotonic() + 15
            while not self.verify_runtime_heartbeat(started_at):
                require(time.monotonic() < deadline,
                        "Managed Rspamd controller runtime heartbeat is unavailable")
                time.sleep(0.25)
            version = self.worker.get("rspamd_version") if isinstance(self.worker, dict) else None
            if (isinstance(version, str)
                    and not re.fullmatch(r"4\.2\.3(?:[-+][A-Za-z0-9.-]+)?", version)
                    and not self._warned_rspamd_version):
                print("OpenSigWeave: unreviewed Rspamd version passed runtime capability checks "
                      f"(version={version}); complete live acceptance before release", file=sys.stderr)
                self._warned_rspamd_version = True
        return row

    def transaction(self, changes, old_active, new_active, recreate, *, migration=None, baseline=None):
        import base64
        require(not os.path.lexists(self.journal), "Interrupted transaction; recover before changes")
        ensure_directory(self.store)
        def encoded(data):
            return None if data is None else base64.b64encode(data).decode("ascii")
        rows = {}
        for name, data in changes.items():
            before = self.read(name)
            if name == "reference" and self.stock_reference_metadata:
                require(before == STOCK_REFERENCE and data == STOCK_REFERENCE + REF,
                        "Rspamd reference changed before transaction")
            mode = stat.S_IMODE(self.paths[name].stat().st_mode) if before is not None else self.mode(name)
            if before != data or (data is not None and name not in ("reference", "override") and mode != self.mode(name)):
                row = {"before": encoded(before), "after": encoded(data), "mode": mode}
                if name == "reference" and self.stock_reference_metadata:
                    require(self.reference_metadata() == self.stock_reference_metadata,
                            "Mailcow reference metadata changed before transaction")
                    row["reference_metadata"] = self.stock_reference_metadata
                if name == "override" and before is not None:
                    # Preserve host metadata if this transaction removes the
                    # override before an interrupted rollback has to recreate it.
                    row["override_metadata"] = _override_metadata(self.paths[name])
                rows[name] = row
        if not rows:
            if new_active:
                self.prepare_module_directory()
            if recreate:
                self.activate(new_active)
            return
        raw = canonical({"schema": 1, "old_active": old_active, "new_active": new_active,
                         "recreate": recreate, "rows": rows})
        require(len(raw) <= LIMIT_JOURNAL, "Transaction exceeds recovery budget")
        atomic(self.journal, raw)
        try:
            if new_active:
                self.prepare_runtime()
            for name, row in rows.items():
                require(self.read(name) == (None if row["before"] is None else base64.b64decode(row["before"])),
                        "Managed file changed during transaction")
                if name == "override" and "override_metadata" in row:
                    require(_override_metadata(self.paths[name]) == row["override_metadata"],
                            "Mailcow Compose override metadata changed during transaction")
                if name == "reference" and "reference_metadata" in row:
                    require(self.reference_metadata() == row["reference_metadata"],
                            "Mailcow reference metadata changed during transaction")
                self.put(name, changes[name], row["mode"] if name in ("reference", "override") else None,
                         override_metadata=row.get("override_metadata") if name == "override" else None)
            if new_active:
                self.prepare_module_directory()
            if recreate:
                if migration is not None:
                    migration.validate_delta(baseline)
                self.activate(new_active)
        except BaseException as original_error:
            if migration is not None:
                # The outer migration restores the previous adapter before
                # recreating Rspamd; never activate an unsigned intermediate.
                raise
            try:
                # Recovery restores the verified previous generation as a
                # safe state even when its controller cannot contact Engine.
                # Candidate activation still has to pass full qualification.
                self.recover(require_controller_heartbeat=False)
            except BaseException as rollback_error:
                original_failure = _migration_failure_record(original_error)
                raise Refused(_combine_migration_failures(
                    original_failure, rollback_error,
                    action="preserve_transaction_and_review_host_state")) from None
            if self.read("state") is None and self.read("ignore") is None:
                self.clear_runtime()
                self.check_inventory()
                if not any(p.is_file() for p in self.store.rglob("*")):
                    self.remove_empty_directories()
            raise
        if migration is None:
            atomic(self.journal, None)

    def recover(self, *, activate_runtime=True, migration_record=None,
                require_controller_heartbeat=False):
        import base64
        record = strict_json(regular(self.journal, LIMIT_JOURNAL, private=True))
        require(record.get("schema") == 1 and isinstance(record.get("rows"), dict)
                and all(type(record.get(key)) is bool for key in ("old_active", "new_active", "recreate")), "Invalid transaction journal")
        restored = []
        for name, row in record["rows"].items():
            require(name in self.paths and isinstance(row, dict)
                    and (set(row) == {"before", "after", "mode"}
                         or (name == "reference" and set(row) == {"before", "after", "mode", "reference_metadata"})
                         or (name == "override" and set(row) == {"before", "after", "mode", "override_metadata"})),
                    "Unknown or invalid recovery target")
            old = None if row["before"] is None else base64.b64decode(row["before"], validate=True)
            new = None if row["after"] is None else base64.b64decode(row["after"], validate=True)
            require(self.read(name) in (old, new), "External change during interrupted transaction; manual recovery required")
            if name == "override" and record["old_active"] and old is not None:
                old = self.combined_override(self.base_override_data(old, True))
            path = self.paths[name]
            try:
                info = path.lstat()
            except FileNotFoundError:
                info = None
            actual_mode = stat.S_IMODE(info.st_mode) if info is not None else None
            actual_uid = info.st_uid if info is not None else None
            actual_gid = info.st_gid if info is not None else None
            mode_valid = type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
            override_metadata = row.get("override_metadata")
            actual_mode_unsafe = (actual_mode is not None and mode_valid and (
                actual_mode != row["mode"] if override_metadata is not None
                else bool(actual_mode & ~row["mode"])))
            if name == "override" and override_metadata is not None:
                metadata_valid = _valid_override_metadata(override_metadata)
                actual_metadata = _override_metadata(path) if info is not None and metadata_valid else None
                if not metadata_valid or (info is not None and actual_metadata != override_metadata):
                    raise Refused(_permission_diagnostic(
                        path, phase="rollback", reason="unsafe_recovery_permission",
                        expected_mode=row["mode"] if mode_valid else "0..0777",
                        actual_mode=actual_mode,
                        expected_uid=override_metadata.get("uid") if isinstance(override_metadata, dict) else "root",
                        actual_uid=actual_uid,
                        expected_gid=override_metadata.get("gid") if isinstance(override_metadata, dict) else "verified_mailcow_group",
                        actual_gid=actual_gid,
                        expected_acl=override_metadata.get("access_acl") if isinstance(override_metadata, dict) else "verified_acl",
                        actual_acl=_permission_acl_value(path, "system.posix_acl_access") if info is not None else None,
                        detail="Compose override ownership or ACL differs from the transaction record"))
            if name == "reference" and "reference_metadata" in row:
                # The stock reset may retain Mailcow's worker-owned 0664
                # file. Never generalize that mode to other journal rows.
                require(migration_record is None and record["old_active"] and record["new_active"]
                        and record["recreate"] and old == STOCK_REFERENCE and new == STOCK_REFERENCE + REF
                        and mode_valid and actual_mode == row["mode"]
                        and self.reference_metadata() == row["reference_metadata"],
                        "Mailcow reference ownership, mode or ACL differs from the transaction record")
            elif name == "reference" and migration_record is not None:
                expected_mode = migration_record.get("reference_mode")
                worker = migration_record.get("worker")
                mapped_uid = host_worker_uid(worker) if isinstance(worker, dict) else None
                mapped_gid = host_worker_gid(worker) if isinstance(worker, dict) else None
                valid_mapping = (type(mapped_uid) is int and type(mapped_gid) is int
                                 and 0 < mapped_uid < 2**32 and 0 < mapped_gid < 2**32)
                expected_uid = migration_record.get("reference_uid", f"{OWNER}_or_{mapped_uid}")
                expected_gid = migration_record.get("reference_gid", f"{OWNER}_or_{mapped_gid}")
                expected_acl = migration_record.get("reference_acl")
                acl_valid = (expected_acl is None or (isinstance(expected_acl, str) and len(expected_acl) <= 131072
                              and len(expected_acl) % 2 == 0 and re.fullmatch(r"[0-9a-f]*", expected_acl)))
                actual_acl = (_permission_acl_value(path, "system.posix_acl_access") if info is not None else None)
                root_owned = actual_uid == OWNER
                mapped_owned = valid_mapping and (actual_uid, actual_gid) == (mapped_uid, mapped_gid)
                recorded_owner_matches = (
                    ("reference_uid" not in migration_record and "reference_gid" not in migration_record)
                    or (type(migration_record.get("reference_uid")) is int
                        and type(migration_record.get("reference_gid")) is int
                        and (actual_uid, actual_gid) == (migration_record["reference_uid"], migration_record["reference_gid"]))
                )
                owner_allowed = (root_owned or mapped_owned) and recorded_owner_matches
                if (not mode_valid or type(expected_mode) is not int or not 0 <= expected_mode <= 0o777
                        or row["mode"] != expected_mode or actual_mode != expected_mode
                        or not owner_allowed or not acl_valid or actual_acl != expected_acl):
                    raise Refused(_permission_diagnostic(
                        path, phase="rollback", reason="unsafe_recovery_permission",
                        expected_mode=expected_mode if type(expected_mode) is int else "verified_migration_mode",
                        actual_mode=actual_mode, expected_uid=expected_uid, actual_uid=actual_uid,
                        expected_gid=expected_gid, actual_gid=actual_gid,
                        expected_acl=expected_acl, actual_acl=actual_acl,
                        detail="Migration reference mode, mapped owner, or ACL differs from verified legacy metadata"))
            # Outside the verified reference cases above, only the canonical
            # Compose override may retain Mailcow's established 0664 mode.
            elif (not mode_valid
                  or (row["mode"] & 0o022 and not (name == "override" and row["mode"] == 0o664))
                  or actual_mode_unsafe):
                expected_uid = (f"{OWNER}_or_{WORKER_UID}" if name == "reference" and WORKER_UID is not None else OWNER)
                expected_gid = (f"{OWNER}_or_{WORKER_GID}" if name == "reference" and WORKER_GID is not None else OWNER)
                raise Refused(_permission_diagnostic(
                    path, phase="rollback", reason="unsafe_recovery_permission",
                    expected_mode=row["mode"] if mode_valid else "0..0777_without_0022",
                    actual_mode=actual_mode, expected_uid=expected_uid, actual_uid=actual_uid,
                    expected_gid=expected_gid, actual_gid=actual_gid,
                    detail="Transaction mode is unsafe or grants permissions beyond the recorded mode"))
            restored.append((name, old, row["mode"], override_metadata))
        for name, old, mode, override_metadata in restored:
            self.put(name, old, mode, override_metadata=override_metadata if name == "override" else None)
        if record["old_active"]:
            # Also normalize journals from older versions that did not touch the
            # override. Convert only the exact legacy managed block and retain
            # its host mode, ownership and ACL before Rspamd is recreated.
            self.normalize_active_override()
            self.prepare_module_directory()
        if record["recreate"] and activate_runtime:
            self.activate(record["old_active"],
                          require_controller_heartbeat=require_controller_heartbeat)
        atomic(self.journal, None)

    def load(self, generation, *, verify_files=True):
        global COMPOSE_DEBUG_REVISION
        manifest = validate_manifest(
            strict_json(regular(self.paths[generation + "/manifest.json"], MAX_JSON)),
            allow_legacy_paths=True,
        )
        if verify_files:
            check_generation(self.store / generation, manifest, generation_storage=True)
            COMPOSE_DEBUG_REVISION = manifest["source_commit"]
        settings = strict_json(regular(self.paths[generation + "/settings.json"], MAX_JSON))
        return manifest, settings

    def generation(self, name, manifest, settings, files):
        return {name + "/manifest.json": canonical(manifest), name + "/settings.json": canonical(settings),
                **{name + "/" + path: files[path] for path in FILES}}

    def files(self, name):
        return {path: regular(self.paths[name + "/" + path]) for path in FILES}

    def check_inventory(self):
        known = {p for p in self.paths.values() if self.store in p.parents}
        known_dirs = {d for p in known for d in p.parents if self.store in d.parents}
        if self.store.exists():
            runtime_files = set(self.runtime_files())
            for path in self.store.rglob("*"):
                if path == self.runtime_cache or path in runtime_files:
                    continue
                if path in known:
                    regular(path, LIMIT_JOURNAL, allow_empty=True)
                else:
                    require(path in known_dirs, "Foreign file in adapter store; no deletion permitted")
                    trusted_directory(path)

    def remove_empty_directories(self):
        for path in sorted({d for p in self.paths.values() for d in p.parents if self.store in d.parents},
                           key=lambda p: len(p.parts), reverse=True):
            if path.exists():
                path.rmdir()
        self.store.rmdir()

    def state(self):
        if not os.path.lexists(self.store):
            return None
        if not any(self.store.iterdir()):
            return None
        require(self.read("ignore") == IGNORE, "Unrecognized local adapter storage; review required")
        state = strict_json(regular(self.paths["state"], MAX_JSON, private=True))
        require(state.get("schema") == 2 and type(state.get("active")) is bool
                and isinstance(state.get("installation_id"), str) and re.fullmatch(r"[a-f0-9]{32}", state["installation_id"])
                and all(state.get(name) == self.worker[name] for name in ("worker_uid", "worker_gid"))
                and isinstance(state.get("rspamd_version"), str)
                and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", state["rspamd_version"]),
                "Invalid installation state or changed worker identity; review before migration")
        return state

    def credentials(self):
        data = strict_json(regular(self.paths["credentials"], MAX_JSON, private=True))
        endpoint(data["engine_url"])
        protected_secret = read_protected_secret(data.get("adapter_id"))
        if protected_secret is not None:
            data["key"] = protected_secret
        require(re.fullmatch(r"[!-~]{32,4096}", data["key"]), "Invalid stored Engine key")
        return data

    def verify(self, state, credentials, *, repair_policy=False):
        manifest, settings = self.load("active")
        validate_settings(settings, self.root, credentials["engine_url"])
        require(self.read("script") == self.files("active")[SCRIPT], "Local management script integrity mismatch")
        require(regular(self.paths["ucl"], MAX_JSON, private=True) == ucl(settings, credentials["key"], manifest, state), "Local Rspamd configuration integrity mismatch")
        if repair_policy:
            # Repair only a protected administrative snapshot, never a foreign path.
            if os.path.lexists(self.paths["policy"]):
                regular(self.paths["policy"], MAX_JSON, allow_empty=True)
        else:
            validate_policy(strict_json(regular(self.paths["policy"], MAX_JSON)), fresh=False)
        self.reference(state["active"])
        self.base_override(state["active"])
        self.config(state["active"])
        return manifest, settings


# Migration accepts only the previously managed external layout. Ownership is
# proved from protected state, exact hashes, links, configuration and mounts;
# no old executable is imported or run. The old timer is quiesced only after
# the complete new candidate is downloaded and verified.
LEGACY_MODULES = {name: ("plugins.d/" if name.endswith("/opensigweave.lua") else "lua/") + Path(name).name
                  for name in FILES[:4]}
LEGACY_RUNTIME = {"mailcow_setup.py": "installer_hash", "sync_domain_policy.py": "sync_hash",
                  "mailcow_policy_mount.py": "mount_hash", "adapter_lock.py": "lock_hash",
                  "osw_adapter.py": "manager_hash", "mailcow_lifecycle.py": "lifecycle_hash",
                  "adapter_package.py": "package_hash", "adapter_distribution.py": "distribution_hash",
                  "adapter_trust.py": "trust_hash"}
LEGACY_IGNORE = b"# OpenSigWeave managed local data; never commit secrets or backups\n*\n"
LEGACY_BEGIN = b"# BEGIN OpenSigWeave managed Mailcow adapter"
LEGACY_END = b"# END OpenSigWeave managed Mailcow adapter"
SERVICE_NAME = "opensigweave-mailcow-policy.service"
TIMER_NAME = "opensigweave-mailcow-policy.timer"
MAX_LEGACY_ENTRIES = 4096


def legacy_locations(root):
    systemd = Path("/etc/systemd/system")
    return {"etc_manager": Path("/etc/opensigweave-adapter"),
            "etc_mailcow": Path("/etc/opensigweave-mailcow"),
            "global_runtime": Path("/usr/local/lib/opensigweave-mailcow"),
            "global_releases": Path("/usr/local/lib/opensigweave-adapter"),
            "global_data": Path("/var/lib/opensigweave-adapter"),
            "launcher": Path("/usr/local/bin/osw-adapter"),
            "service": systemd / SERVICE_NAME, "timer": systemd / TIMER_NAME,
            "enabled": systemd / "timers.target.wants" / TIMER_NAME,
            "override": root / "docker-compose.override.yml",
            "store": root / "data/conf/osw-adapter",
            "old_policy_dir": root / "data/conf/rspamd/local.d/opensigweave-policy",
            **{"module" + str(i): root / "data/conf/rspamd" / rel
               for i, rel in enumerate(LEGACY_MODULES.values())}}


def rspamd_identity_required(root):
    rspamd = root / "data/conf/rspamd"
    paths = (rspamd, rspamd / "plugins.d", rspamd / "lua", rspamd / "local.d",
             rspamd / "override.d", rspamd / "custom", rspamd / "rspamd.conf.local",
             rspamd / "local.d/opensigweave-policy",
             *(rspamd / ("plugins.d" if name.endswith("/opensigweave.lua") else "lua") / Path(name).name
               for name in FILES if name.startswith("rspamd/")))
    for path in paths:
        if os.path.lexists(path) and path.lstat().st_uid != OWNER:
            return True
    return False


@contextlib.contextmanager
def legacy_lock():
    # The old manager and old synchronizer use this exact transient lock.
    # Share the previous lock namespace without starting its old runtime.
    path = Path("/run/lock/opensigweave-adapter/lifecycle.lock")
    for directory in reversed(path.parents):
        if directory == path.parent and not os.path.lexists(directory):
            directory.mkdir(mode=0o700, exist_ok=True)
            harden_osw_directory(directory, 0o700)
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and
                (not info.st_mode & 0o022 or (directory == Path("/run/lock") and info.st_mode & stat.S_ISVTX)) and
                (directory != path.parent or not info.st_mode & 0o077), "Unsafe legacy lifecycle lock directory")
    # /run is transient; this also recovers a migration interrupted by reboot.
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info, entry = os.fstat(fd), path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and (info.st_dev, info.st_ino) == (entry.st_dev, entry.st_ino),
                "Unsafe legacy lifecycle lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Legacy operation or timer is active; retry migration after it finishes") from None
        yield
    finally:
        os.close(fd)


def legacy_systemctl(*args, codes=(0,)):
    result = subprocess.run(["systemctl", *args], env={"PATH": os.environ["PATH"], "LANG": "C"},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    require(result.returncode in codes and len(result.stdout) <= MAX_JSON, "Legacy systemd operation failed; inspect local units")
    return result.stdout.decode("utf-8").strip()


def legacy_unit_state(locations, targets):
    # Verify the running manager is using the exact unit files, without
    # drop-ins or aliases that could stop a foreign service.
    for label, unit in (("service", SERVICE_NAME), ("timer", TIMER_NAME)):
        raw = legacy_systemctl("show", "--property=FragmentPath,DropInPaths", unit)
        props = dict(line.split("=", 1) for line in raw.splitlines())
        require(props.get("FragmentPath") in (str(locations[label]), str(targets[label]))
                and props.get("DropInPaths") == "", "Legacy unit identity or drop-ins differ; review systemd manually")
    active = legacy_systemctl("is-active", TIMER_NAME, codes=(0, 3))
    require(active in ("active", "inactive", "failed"), "Unexpected legacy timer state")
    enabled = legacy_systemctl("is-enabled", TIMER_NAME, codes=(0, 1))
    require(enabled in ("enabled", "disabled", "linked") and (enabled == "enabled") == os.path.lexists(locations["enabled"]),
            "Unexpected legacy timer enablement")
    # The managed timer only owns the canonical timers.target.wants reference.
    for path in locations["timer"].parent.glob("*.wants/*"):
        if path.name in (SERVICE_NAME, TIMER_NAME):
            require(path == locations["enabled"], "Additional legacy unit activation reference; review manually")
    return active == "active"


@migration_diagnostics("mount_inventory", "OSW-ADP-030", "run_read_only_mount_diagnostics")
def legacy_container(root, expected, protected, *, optional_expected=None, forbidden_targets=()):
    """Verify the recorded legacy mounts before moving any resources.

    Optional targets are used only for versioned legacy layouts: if present,
    they must be the exact read-only bind recorded by the old manager. A
    target adapter mount must never be treated as required legacy state.
    """
    config = strict_json(compose_at(root, "legacy_effective_compose_config", "config", "--format", "json"))
    service = config.get("services", {}).get("rspamd-mailcow")
    require(isinstance(service, dict) and not service.get("privileged") and isinstance(config.get("name"), str),
            "Invalid legacy Rspamd Compose project")

    normalized_expected = {}
    for target, source in expected.items():
        normalized = _normalized_mount_target(target)
        if normalized is None or normalized in normalized_expected:
            _legacy_mount_error("invalid_expected_target", phase="compose", target=target,
                                expected=expected)
        normalized_expected[normalized] = Path(source)

    normalized_optional = {}
    for target, source in (optional_expected or {}).items():
        normalized = _normalized_mount_target(target)
        if normalized is None or normalized in normalized_expected or normalized in normalized_optional:
            _legacy_mount_error("invalid_optional_target", phase="compose", target=target,
                                expected=normalized_expected)
        normalized_optional[normalized] = Path(source)

    normalized_forbidden = set()
    for target in forbidden_targets:
        normalized = _normalized_mount_target(target)
        if normalized is None or normalized in normalized_expected or normalized in normalized_optional:
            _legacy_mount_error("invalid_forbidden_target", phase="compose", target=target,
                                expected=normalized_expected)
        normalized_forbidden.add(normalized)
    guarded_expected = {**normalized_expected, **normalized_optional}
    guarded_targets = set(guarded_expected) | normalized_forbidden

    def overlaps(a, b):
        return a == b or a in b.parents or b in a.parents

    protected_paths = tuple(Path(path).resolve() for path in protected)

    def check(rows, live=False, own=True):
        found = set()
        found_optional = set()
        observed = set()
        for row in rows:
            target = row.get("Destination" if live else "target")
            source = row.get("Source" if live else "source")
            kind = row.get("Type" if live else "type")
            normalized = _normalized_mount_target(target)
            if normalized is None:
                _legacy_mount_error("unresolved_mount_target", phase="live" if live else "compose",
                                    target=target if isinstance(target, str) else None,
                                    expected=guarded_expected, observed=observed)
            observed.add(normalized)
            if normalized in normalized_forbidden:
                _legacy_mount_error("forbidden_mount_present", phase="live" if live else "compose",
                                    target=normalized, expected=guarded_expected, observed=observed)
            if normalized in guarded_expected:
                if not own:
                    _legacy_mount_error("foreign_mount_overlaps_managed_target",
                                        phase="live" if live else "compose", target=normalized,
                                        expected=guarded_expected, observed=observed)
                if normalized in found:
                    _legacy_mount_error("duplicate_managed_target", phase="live" if live else "compose",
                                        target=normalized, expected=guarded_expected,
                                        observed=observed)
                expected_source = guarded_expected[normalized]
                if kind != "bind":
                    _legacy_mount_error("managed_target_is_not_bind", phase="live" if live else "compose",
                                        target=normalized, expected=guarded_expected,
                                        observed=observed, source=source, expected_source=expected_source,
                                        kind=kind)
                if not _canonical_bind_matches(source, expected_source):
                    _legacy_mount_error("managed_bind_source_mismatch", phase="live" if live else "compose",
                                        target=normalized, expected=guarded_expected,
                                        observed=observed, source=source, expected_source=expected_source,
                                        kind=kind)
                read_only = row.get("RW") is False if live else row.get("read_only") is True
                if not read_only:
                    _legacy_mount_error("managed_bind_not_read_only", phase="live" if live else "compose",
                                        target=normalized, expected=guarded_expected,
                                        observed=observed, source=source, expected_source=expected_source,
                                        kind=kind, read_only=not (row.get("RW") if live else row.get("read_only")))
                found.add(normalized)
                if normalized in normalized_optional:
                    found_optional.add(normalized)
            else:
                if any(overlaps(Path(normalized), Path(t)) for t in guarded_targets):
                    _legacy_mount_error("foreign_mount_overlaps_managed_target",
                                        phase="live" if live else "compose", target=normalized,
                                        expected=guarded_expected, observed=observed)
                if kind == "bind":
                    if not isinstance(source, str) or not source.startswith("/") or ".." in Path(source).parts:
                        _legacy_mount_error("unresolved_foreign_bind_source",
                                            phase="live" if live else "compose", target=normalized,
                                            expected=guarded_expected, observed=observed, source=source,
                                            kind=kind)
                    try:
                        source_path = Path(source).resolve(strict=True)
                    except (OSError, RuntimeError):
                        _legacy_mount_error("unresolved_foreign_bind_source",
                                            phase="live" if live else "compose", target=normalized,
                                            expected=guarded_expected, observed=observed, source=source,
                                            kind=kind)
                    if any(overlaps(source_path, path) for path in protected_paths):
                        _legacy_mount_error("foreign_bind_exposes_managed_storage",
                                            phase="live" if live else "compose", target=normalized,
                                            expected=guarded_expected, observed=observed, source=source,
                                            kind=kind)
        missing = set(normalized_expected) - found if own else set()
        if missing:
            _legacy_mount_error("mount_inventory_incomplete", phase="live" if live else "compose",
                                expected=normalized_expected, observed=observed, missing=missing)
        return found_optional

    compose_optional = set()
    for name, spec in config["services"].items():
        found_optional = check(spec.get("volumes", []), own=name == "rspamd-mailcow")
        if name == "rspamd-mailcow":
            compose_optional = found_optional
    for value in config.get("volumes", {}).values():
        device = (value.get("driver_opts") or {}).get("device", "")
        if isinstance(device, str) and device.startswith("/"):
            try:
                resolved_device = Path(device).resolve(strict=True)
            except (OSError, RuntimeError):
                _legacy_mount_error("unresolved_named_volume_device", phase="compose", source=device)
            if any(overlaps(resolved_device, path) for path in protected_paths):
                _legacy_mount_error("named_volume_exposes_managed_storage", phase="compose", source=device)
    ids = compose_at(root, "active_rspamd_container_query", "ps", "-q", "rspamd-mailcow").decode().split()
    if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", ids[0]):
        _legacy_mount_error("unexpected_container_identity", phase="live", observed=ids)
    result = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "inspect", ids[0]], capture_output=True,
                            timeout=30, check=True, env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"})
    rows = strict_json(result.stdout)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        _legacy_mount_error("invalid_live_inspect_result", phase="live", expected=normalized_expected)
    row = rows[0]
    labels = row.get("Config", {}).get("Labels", {})
    if (row.get("State", {}).get("Running") is not True
            or labels.get("com.docker.compose.project") != config["name"]
            or labels.get("com.docker.compose.service") != "rspamd-mailcow"
            or row.get("HostConfig", {}).get("Privileged")):
        _legacy_mount_error("unexpected_live_container_identity", phase="live",
                            expected=normalized_expected)
    live_optional = check(row.get("Mounts", []), live=True)
    if compose_optional != live_optional:
        _legacy_mount_error("compose_live_optional_mount_mismatch", phase="live",
                            expected=normalized_optional,
                            observed=live_optional,
                            missing=compose_optional - live_optional)
    return config


def legacy_mountpoints():
    paths = set()
    mountinfo = Path("/proc/self/mountinfo")
    try:
        rows = mountinfo.read_text().splitlines()
    except OSError:
        raise Refused(f"OSW-ADP-029 path={json.dumps(str(mountinfo), ensure_ascii=True)} "
                      "reason=mount_inventory_unreadable; no changes made") from None
    for number, line in enumerate(rows, 1):
        fields = line.split()
        require(len(fields) >= 10,
                f"OSW-ADP-029 path={json.dumps(str(mountinfo), ensure_ascii=True)} "
                f"reason=invalid_mount_inventory_record line={number}; no changes made")
        paths.add(Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])))
    require(paths, f"OSW-ADP-029 path={json.dumps(str(mountinfo), ensure_ascii=True)} "
                    "reason=empty_mount_inventory; no changes made")
    return paths


def _mount_boundary(path, mountpoints):
    path = Path(path)
    matches = [mount for mount in mountpoints if mount == path or mount in path.parents]
    return max(matches, key=lambda mount: len(mount.parts), default=Path("/"))


def _legacy_acl_metadata(item, kind):
    result = {"access_acl": None, "default_acl": None}
    if kind == "link":
        return result
    attributes = (("access_acl", "system.posix_acl_access"),)
    if kind == "directory":
        attributes += (("default_acl", "system.posix_acl_default"),)
    for key, attribute in attributes:
        try:
            value = os.getxattr(item, attribute, follow_symlinks=False)
        except OSError as error:
            if error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                continue
            safe_path = json.dumps(str(item), ensure_ascii=True)
            raise Refused(f"OSW-ADP-029 path={safe_path} reason=acl_metadata_unreadable; no changes made") from None
        result[key] = value.hex()
    return result


def _permission_acl_snapshot(path, attributes):
    values = {}
    for label, attribute in attributes:
        try:
            value = os.getxattr(path, attribute, follow_symlinks=False)
        except OSError as error:
            if error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                value = None
            else:
                return "unreadable"
        values[label] = value.hex() if value is not None else None
    return None if all(value is None for value in values.values()) else canonical(values).hex()


def _permission_acl_value(path, attribute):
    try:
        return os.getxattr(path, attribute, follow_symlinks=False).hex()
    except OSError as error:
        if error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
            return None
        return "unreadable"


def _legacy_owner_allowed(item, info, *, separately_verified=False, allow_rspamd_worker=True,
                          recorded_rspamd_owner=False):
    if info.st_uid == OWNER:
        return True
    is_rspamd = _is_mailcow_rspamd_dir(item) or _is_mailcow_rspamd_dir(item.parent)
    return (not separately_verified and (recorded_rspamd_owner or (allow_rspamd_worker and is_rspamd))
            and WORKER_UID is not None and (info.st_uid, info.st_gid) == (WORKER_UID, WORKER_GID))


def legacy_snapshot(path, allowed=None, *, verified_credential=None, allow_rspamd_worker=True,
                    include_metadata=True, worker_owned_paths=None, recorded_metadata_paths=None):
    """Bounded root-owned legacy inventory plus a live-identity Rspamd exception."""
    trusted_directory(path.parent)
    mounted = legacy_mountpoints()
    nested_mounts = sorted((p for p in mounted if p == path or path in p.parents), key=str)
    require(not nested_mounts,
            f"OSW-ADP-029 path={json.dumps(str(path), ensure_ascii=True)} "
            f"reason=nested_mountpoint mountpoint={json.dumps(str(nested_mounts[0]), ensure_ascii=True) if nested_mounts else 'null'}; no changes made")
    rows = {}
    total = 0
    counted = 0
    verified_credential = Path(verified_credential) if verified_credential is not None else None
    def visit(item):
        nonlocal total, counted
        rel = str(item.relative_to(path))
        info = item.lstat()
        safe_path = json.dumps(str(item), ensure_ascii=True)
        separately_verified = item == verified_credential
        is_rspamd = _is_mailcow_rspamd_dir(item) or _is_mailcow_rspamd_dir(item.parent)
        recorded_rspamd_owner = worker_owned_paths is not None and rel in worker_owned_paths
        if not _legacy_owner_allowed(item, info, separately_verified=separately_verified,
                                     allow_rspamd_worker=allow_rspamd_worker,
                                     recorded_rspamd_owner=recorded_rspamd_owner):
            raise _legacy_owner_mismatch(item, info, allow_rspamd_worker=allow_rspamd_worker)
        if separately_verified:
            # Registration has already authenticated this single root-only
            # file; keep its digest/mode in the transaction inventory while
            # excluding only this non-legacy item from the legacy entry cap.
            require(stat.S_ISREG(info.st_mode),
                    f"OSW-ADP-029 path={safe_path} reason=verified_credential_not_regular_file; no changes made")
        if not separately_verified:
            require(counted < MAX_LEGACY_ENTRIES,
                    f"OSW-ADP-029 path={safe_path} reason=legacy_entry_limit_{MAX_LEGACY_ENTRIES}_reached current_count={counted}; no changes made")
            counted += 1
        if stat.S_ISLNK(info.st_mode):
            require(item == path and allowed is None, "Unexpected link inside legacy storage")
            row = {"kind": "link", "target": os.readlink(item)}
        elif stat.S_ISDIR(info.st_mode):
            recorded_rspamd = recorded_metadata_paths is not None and rel in recorded_metadata_paths
            if recorded_rspamd:
                require(not info.st_mode & 0o002,
                        f"OSW-ADP-029 path={safe_path} reason=world_writable_directory; no changes made")
            else:
                trusted_directory(item)
            require(allowed is not None and allowed(item, True),
                    f"OSW-ADP-029 path={safe_path} reason=unknown_legacy_directory; no changes made")
            row = {"kind": "directory", "mode": stat.S_IMODE(info.st_mode)}
            for child in sorted(item.iterdir()):
                visit(child)
        else:
            require(allowed is None or allowed(item, False),
                    f"OSW-ADP-029 path={safe_path} reason=unknown_legacy_file; no changes made")
            total += info.st_size
            require(total <= 256 * 1024 * 1024,
                    f"OSW-ADP-029 path={safe_path} reason=inspection_budget_exceeded "
                    f"current_bytes={total} limit_bytes={256 * 1024 * 1024}; no changes made")
            parent_rel = "." if item == path else str(item.parent.relative_to(path))
            recorded_parent = recorded_metadata_paths is not None and parent_rel in recorded_metadata_paths
            raw = regular(item, LIMIT_JOURNAL, allow_empty=True, check_parent=not recorded_parent,
                          recorded_rspamd_owner=recorded_rspamd_owner)
            row = {"kind": "file", "mode": stat.S_IMODE(info.st_mode), "sha256": sha(raw)}
            if separately_verified:
                row["auxiliary"] = "verified-registration-credential"
        if include_metadata and (is_rspamd or (recorded_metadata_paths is not None and rel in recorded_metadata_paths)):
            row["owner_uid"] = info.st_uid
            row["owner_gid"] = info.st_gid
            row.update(_legacy_acl_metadata(item, row["kind"]))
        rows[rel] = row
    visit(path)
    return rows


def legacy_tree_check(path, inventory, *, partial=False):
    # Revalidate every existing entry before restoration or cleanup. Only the
    # fixed relative inventory is considered; never recursively delete extras.
    def allowed(item, directory):
        row = inventory.get(str(item.relative_to(path)))
        return row is not None and (row["kind"] == "directory") == directory
    verified = [path / rel for rel, row in inventory.items()
                if row.get("auxiliary") == "verified-registration-credential"]
    require(len(verified) <= 1, "Invalid separately verified legacy credential count")
    metadata = any("owner_uid" in row for row in inventory.values()) and all(
        all(key in row for key in ("owner_uid", "owner_gid", "access_acl", "default_acl"))
        for row in inventory.values() if "owner_uid" in row)
    worker_owned_paths = {rel for rel, row in inventory.items()
                          if metadata and row.get("owner_uid") == WORKER_UID
                          and row.get("owner_gid") == WORKER_GID}
    metadata_paths = {rel for rel, row in inventory.items() if "owner_uid" in row}
    actual = legacy_snapshot(path, allowed if inventory["."]["kind"] == "directory" else None,
                             verified_credential=verified[0] if verified else None,
                             allow_rspamd_worker=False, include_metadata=metadata,
                             worker_owned_paths=worker_owned_paths,
                             recorded_metadata_paths=metadata_paths)
    if not (all(inventory.get(key) == value for key, value in actual.items()) and (partial or actual == inventory)):
        changed = sorted(key for key in set(inventory) | set(actual) if inventory.get(key) != actual.get(key))
        relative = changed[0] if changed else "."
        failed_path = path if relative == "." else path / relative
        raise Refused(f"OSW-ADP-031 phase=inventory_revalidation path={json.dumps(str(failed_path), ensure_ascii=True)} "
                      "reason=inventory_changed; no changes made; retain migration quarantine for review")
    return actual


def legacy_block(state, key):
    options = state.get("adapter_settings") or {"inline_images": "external", "max_response_size": 6291456, "timeout": 5.0}
    # Check all settings against the same bounds as the old installer.
    normalized = normalize_adapter_options(options)
    text = (LEGACY_BEGIN.decode() + "\nopensigweave {\n  api_url = " + json.dumps(state["engine_url"])
            + ";\n  engine_api_key = " + json.dumps(key) + ";\n  failure_policy = " + json.dumps(state.get("failure_policy", "enabled"))
            + ';\n  domain_policy_file = "/etc/opensigweave-policy/policy.json";\n')
    for name in ("inline_images", "max_response_size", "timeout", "max_message_size_mib", "max_output_size_mib", "system_mail_senders"):
        if name in options:
            text += "  " + name + " = " + json.dumps(options[name]) + ";\n"
    return (text + "}\n" + LEGACY_END.decode()).encode(), normalized


class LegacyMigration:
    def __init__(self, life):
        self.life = life
        self.root = life.root
        self.paths = legacy_locations(self.root)
        self.directory = self.root / "data/conf/.osw-adapter-migration"
        self.journal = self.directory / "journal.json"

    def validate_quarantine_permissions(self, record=None):
        path = self.directory
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        actual_mode = stat.S_IMODE(info.st_mode)
        actual_acl = (_permission_acl_snapshot(
            path, (("access", "system.posix_acl_access"), ("default", "system.posix_acl_default")))
            if stat.S_ISDIR(info.st_mode) else "unreadable")
        expected_uid = OWNER
        try:
            parent_gid = path.parent.stat().st_gid
        except OSError:
            parent_gid = OWNER
        allowed_gids = {OWNER, parent_gid}
        expected_gid = f"{OWNER}_or_parent_{parent_gid}"
        recorded_owner_ok = True
        if record is not None:
            if "quarantine_uid" in record or "quarantine_gid" in record:
                recorded_owner_ok = (type(record.get("quarantine_uid")) is int
                                     and type(record.get("quarantine_gid")) is int
                                     and record["quarantine_uid"] == OWNER
                                     and record["quarantine_gid"] in allowed_gids
                                     and info.st_gid == record["quarantine_gid"])
                if type(record.get("quarantine_gid")) is int:
                    expected_gid = record["quarantine_gid"]
                else:
                    expected_gid = f"{OWNER}_or_parent_{parent_gid}"
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid or info.st_gid not in allowed_gids
                or actual_mode != 0o700 or actual_acl not in (None, canonical({"access": None, "default": None}).hex())
                or not recorded_owner_ok):
            raise Refused(_permission_diagnostic(
                path, phase="journal_validation", reason="unsafe_quarantine_permission",
                expected_mode=0o700, actual_mode=actual_mode, expected_uid=expected_uid,
                actual_uid=info.st_uid, expected_gid=expected_gid, actual_gid=info.st_gid,
                expected_acl=None, actual_acl=actual_acl,
                detail="Quarantine must remain a root-owned 0700 directory without inherited ACLs"))

    def verified_registration_secret(self, credentials):
        """Prove a scoped credential file belongs to this authenticated exchange."""
        key = credentials.get("key") if isinstance(credentials, dict) else None
        if not isinstance(key, str) or not key.startswith("oswadp_"):
            return None
        adapter_id = credentials.get("adapter_id")
        credential_id = credentials.get("credential_id")
        require(isinstance(adapter_id, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", adapter_id)
                and isinstance(credential_id, str) and re.fullmatch(r"[a-f0-9]{32}", credential_id)
                and re.fullmatch(r"oswadp_[0-9a-f]{16}_[0-9a-f]{64}", key),
                "OSW-ADP-019: Invalid Engine-issued adapter credential identity; no files changed")
        _validate_protected_secret_dir()
        path = _protected_secret_path(adapter_id)
        raw = _read_protected_secret_file(path)
        try:
            stored = raw[:-1] if raw.endswith(b"\n") else raw
            stored = stored.decode("ascii")
        except UnicodeError:
            raise Refused("OSW-BST-002: Invalid protected adapter credential file") from None
        require(hmac.compare_digest(stored, key),
                "OSW-ADP-019: Protected adapter credential does not match the authenticated Engine registration; no files changed")
        return {"adapter_id": adapter_id, "credential_id": credential_id,
                "path": path, "sha256": sha(raw)}

    def preserved_secret_path(self, record):
        secret = record.get("preserved_secret")
        if secret is None:
            return None
        require(isinstance(secret, dict) and set(secret) == {"adapter_id", "sha256"}
                and isinstance(secret.get("adapter_id"), str)
                and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", secret["adapter_id"])
                and isinstance(secret.get("sha256"), str) and HEX.fullmatch(secret["sha256"]),
                "Invalid preserved adapter credential migration record")
        path = _protected_secret_path(secret["adapter_id"])
        require(path == self.paths["global_data"] / "private" / path.name,
                "Invalid preserved adapter credential migration path")
        return path

    def verify_preserved_secret(self, record, path=None):
        target = self.preserved_secret_path(record)
        require(target is not None, "Missing preserved adapter credential migration record")
        candidate = Path(path) if path is not None else target
        require(candidate == target, "Unexpected preserved adapter credential path")
        _validate_protected_secret_dir()
        raw = _read_protected_secret_file(candidate)
        require(hmac.compare_digest(sha(raw), record["preserved_secret"]["sha256"]),
                "OSW-BST-002: Preserved adapter credential changed during migration; recovery requires local review")
        return raw

    def preserved_source_inventory(self, record, inventory):
        """Check the recreated protected directory contains only its preserved credential."""
        root = self.paths["global_data"]
        target = self.preserved_secret_path(record)
        relative = str(target.relative_to(root))
        private = root / "private"
        def allowed(item, directory):
            return ((item == root or item == private) if directory else item == target)
        marked = inventory.get(relative, {}).get("auxiliary") == "verified-registration-credential"
        actual = legacy_snapshot(root, allowed,
                                 verified_credential=target if marked and os.path.lexists(target) else None)
        expected = {".": inventory["."], "private": inventory["private"]}
        if not os.path.lexists(private):
            expected = {".": inventory["."]}
        if os.path.lexists(target):
            self.verify_preserved_secret(record, target)
            expected[relative] = inventory[relative]
        require(actual == expected,
                "OSW-ADP-019: Preserved credential storage changed during migration; recovery requires local review")
        require(inventory.get(relative, {}).get("sha256") == record["preserved_secret"]["sha256"],
                "Invalid preserved adapter credential inventory")
        return actual

    def verify_reference_acl(self, record, phase="journal_validation"):
        expected_mode = record.get("reference_mode")
        expected_acl = record.get("reference_acl")
        path = self.life.paths["reference"]
        try:
            info = path.lstat()
        except FileNotFoundError:
            info = None
        actual_mode = stat.S_IMODE(info.st_mode) if info is not None else None
        actual_uid = info.st_uid if info is not None else None
        actual_gid = info.st_gid if info is not None else None
        worker = record.get("worker")
        mapped_uid = host_worker_uid(worker) if isinstance(worker, dict) else None
        mapped_gid = host_worker_gid(worker) if isinstance(worker, dict) else None
        valid_mapping = (type(mapped_uid) is int and type(mapped_gid) is int
                         and 0 < mapped_uid < 2**32 and 0 < mapped_gid < 2**32)
        owner_allowed = actual_uid == OWNER or (valid_mapping and (actual_uid, actual_gid) == (mapped_uid, mapped_gid))
        if "reference_uid" in record or "reference_gid" in record:
            owner_allowed = (owner_allowed and type(record.get("reference_uid")) is int
                             and type(record.get("reference_gid")) is int
                             and (actual_uid, actual_gid) == (record.get("reference_uid"), record.get("reference_gid")))
        actual_acl = (_permission_acl_value(path, "system.posix_acl_access") if info is not None else None)
        acl_valid = (expected_acl is None or (isinstance(expected_acl, str) and len(expected_acl) <= 131072
                      and len(expected_acl) % 2 == 0 and re.fullmatch(r"[0-9a-f]*", expected_acl)))
        if (info is None or not stat.S_ISREG(info.st_mode) or type(expected_mode) is not int
                or not 0 <= expected_mode <= 0o777 or actual_mode != expected_mode
                or not owner_allowed or not acl_valid or actual_acl != expected_acl):
            raise Refused(_permission_diagnostic(
                path, phase=phase, reason="unsafe_recovery_permission",
                expected_mode=expected_mode if type(expected_mode) is int else "verified_migration_mode",
                actual_mode=actual_mode,
                expected_uid=record.get("reference_uid", f"{OWNER}_or_{mapped_uid}"), actual_uid=actual_uid,
                expected_gid=record.get("reference_gid", f"{OWNER}_or_{mapped_gid}"), actual_gid=actual_gid,
                expected_acl=expected_acl, actual_acl=actual_acl,
                detail="Rspamd reference mode, mapped owner, or ACL differs from verified legacy metadata"))

    def rehome_preserved_secret(self, record, inventory):
        target = self.preserved_secret_path(record)
        relative = str(target.relative_to(self.paths["global_data"]))
        source = self.directory / "global_data" / relative
        require(inventory.get(relative, {}).get("kind") == "file"
                and inventory[relative].get("sha256") == record["preserved_secret"]["sha256"]
                and not os.path.lexists(self.paths["global_data"]),
                "OSW-ADP-019: Protected credential inventory changed during migration")
        root = self.paths["global_data"]
        private = root / "private"
        trusted_directory(root.parent)
        os.mkdir(root, inventory["."]["mode"])
        os.chmod(root, inventory["."]["mode"])
        sync_directory(root.parent)
        os.mkdir(private, inventory["private"]["mode"])
        os.chmod(private, inventory["private"]["mode"])
        sync_directory(root)
        trusted_directory(root)
        _validate_protected_secret_dir()
        require(not os.path.lexists(target), "Protected adapter credential destination appeared during migration")
        raw = _read_protected_secret_file(source)
        require(hmac.compare_digest(sha(raw), record["preserved_secret"]["sha256"]),
                "OSW-BST-002: Preserved adapter credential changed during migration; recovery requires local review")
        mode = inventory[relative]["mode"]
        require(mode & 0o077 == 0, "OSW-BST-002: Preserved adapter credential permissions changed")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            os.fchmod(fd, mode)
            offset = 0
            while offset < len(raw):
                written = os.write(fd, raw[offset:])
                require(written > 0, "OSW-BST-002: Protected credential copy failed")
                offset += written
            os.fsync(fd)
        finally:
            os.close(fd)
        sync_directory(source.parent)
        sync_directory(target.parent)
        self.verify_preserved_secret(record, target)
        source.unlink()
        sync_directory(source.parent)

    def restore_global_data(self, record, inventory, quarantined):
        """Restore quarantined legacy children while leaving the verified credential in place."""
        source = self.paths["global_data"]
        target = self.preserved_secret_path(record)
        relative = str(target.relative_to(source))
        actual = legacy_tree_check(quarantined, inventory, partial=True)
        missing = set(inventory) - set(actual)
        require(missing in (set(), {relative}),
                "Legacy migration resource changed; recovery requires local review")
        if not os.path.lexists(source):
            require(not missing, "Preserved adapter credential is missing; recovery requires local review")
            os.rename(quarantined, source)
            sync_directory(source.parent)
            sync_directory(quarantined.parent)
            legacy_tree_check(source, inventory)
            return

        source_rows = self.preserved_source_inventory(record, inventory)
        if os.path.lexists(target):
            if not missing:
                # Recovery may observe the short copy-before-unlink window in
                # the durable credential handoff. Drop only the byte-verified
                # quarantine duplicate; the canonical protected copy remains.
                duplicate = quarantined / relative
                duplicate_raw = _read_protected_secret_file(duplicate)
                require(hmac.compare_digest(sha(duplicate_raw), record["preserved_secret"]["sha256"]),
                        "OSW-BST-002: Duplicate protected credential changed during recovery")
                duplicate.unlink()
                sync_directory(duplicate.parent)
                actual = legacy_tree_check(quarantined, inventory, partial=True)
                missing = set(inventory) - set(actual)
            require(missing == {relative}, "Credential and legacy quarantine overlap; recovery requires local review")
            for child in sorted(quarantined.iterdir(), key=lambda item: item.name):
                if child.name == "private":
                    for old_item in sorted(child.iterdir(), key=lambda item: item.name):
                        destination = source / "private" / old_item.name
                        require(old_item.name != target.name and not os.path.lexists(destination),
                                "External file appeared during legacy migration; recovery refused")
                        os.rename(old_item, destination)
                        sync_directory(destination.parent)
                    child.rmdir()
                else:
                    destination = source / child.name
                    require(not os.path.lexists(destination),
                            "External file appeared during legacy migration; recovery refused")
                    os.rename(child, destination)
                    sync_directory(destination.parent)
            quarantined.rmdir()
            sync_directory(source.parent)
            sync_directory(quarantined.parent)
            legacy_tree_check(source, inventory)
            return

        # A crash can occur after recreating empty secure directories but
        # before moving the credential out of quarantine. Remove only those
        # verified empty directories, then restore the complete original tree.
        require(not missing and set(source_rows) in ({"."}, {".", "private"}),
                "Preserved credential storage changed during migration; recovery requires local review")
        if (source / "private").exists():
            (source / "private").rmdir()
        source.rmdir()
        os.rename(quarantined, source)
        sync_directory(source.parent)
        sync_directory(quarantined.parent)
        legacy_tree_check(source, inventory)

    def expected_mounts(self, local):
        policy = self.life.store / "policy" if local else self.paths["global_data"] / "policy"
        mounts = {"/etc/opensigweave-policy": policy}
        if local:
            mounts["/etc/osw-adapter/rspamd"] = self.life.store / "rspamd"
        return mounts

    @migration_diagnostics("preflight", "OSW-ADP-030", "run_read_only_migration_diagnostics")
    def audit(self, credentials, target, desired):
        global MAILCOW_ROOT
        MAILCOW_ROOT = self.root
        bind_rspamd_identity(self.life.worker)
        p = self.paths
        local = os.path.lexists(p["store"])
        global_names = ("etc_manager", "etc_mailcow", "global_runtime", "global_releases", "global_data")
        registered_secret = self.verified_registration_secret(credentials)
        if local:
            require(not any(os.path.lexists(p[name]) for name in global_names if name != "global_data"),
                    "Mixed global/local legacy installations; review before migration")
            if os.path.lexists(p["global_data"]):
                require(registered_secret is not None
                        and registered_secret["path"] == p["global_data"] / "private" / registered_secret["path"].name,
                        "Mixed global/local legacy installations; review before migration")
                secret_path = registered_secret["path"]
                def secret_only(path, directory):
                    return ((path == p["global_data"] or path == secret_path.parent) if directory
                            else path == secret_path)
                secret_inventory = legacy_snapshot(p["global_data"], secret_only)
                require(set(secret_inventory) == {".", "private", str(secret_path.relative_to(p["global_data"]))},
                        "Mixed global/local legacy installations; review before migration")
            require(regular(p["store"] / ".gitignore") == LEGACY_IGNORE, "Legacy storage marker is missing or changed")
            private, runtime = p["store"] / "private", p["store"] / "runtime"
            config, key_path = p["store"] / "config/config.json", private / "engine.key"
            status_id = private / "status-installation-id"
            policy = p["store"] / "policy/policy.json"
            backup, releases = p["store"] / "backups", p["store"] / "releases"
            targets = {"launcher": p["store"] / "bin/osw-adapter", "service": p["store"] / "systemd" / SERVICE_NAME,
                       "timer": p["store"] / "systemd" / TIMER_NAME, "override": p["store"] / "compose/docker-compose.override.yml"}
            module_paths = {name: p["store"] / "rspamd" / rel for name, rel in LEGACY_MODULES.items()}
            roots = {"store": p["store"]}
            fixed = {p["store"] / ".gitignore", private / "installed-release.json", p["store"] / "trust/publisher.json",
                     p["store"] / "trust/accepted-releases.json", *targets.values(), *module_paths.values()}
        else:
            private, runtime = p["etc_mailcow"], p["global_runtime"]
            config, key_path = p["etc_manager"] / "config.json", private / "engine.key"
            status_id = p["global_data"] / "private/status-installation-id"
            policy = p["global_data"] / "policy/policy.json"
            backup, releases = p["global_data"] / "private/backups", p["global_releases"] / "releases"
            targets = {name: p[name] for name in ("service", "timer")}
            if os.path.lexists(p["launcher"]):
                targets["launcher"] = p["launcher"]
            # Shared docker-compose.override.yml is never subject to historical
            # whole-file checksum validation or legacy removal/archival.
            module_paths = {name: p["module" + str(i)] for i, name in enumerate(LEGACY_MODULES)}
            roots = {name: p[name] for name in global_names if os.path.lexists(p[name])}
            fixed = {p["global_data"] / "private/installed-release.json", p["etc_manager"] / "trust/publisher.json",
                     p["etc_manager"] / "trust/accepted-releases.json"}
        state_path = private / "install-state.json"
        require(os.path.lexists(state_path), "OSW-ADP-019: No recognized managed legacy state; do not remove manual or foreign installation")
        state = strict_json(regular(state_path, MAX_JSON, private=True))
        require(state.get("root") == str(self.root),
                f"OSW-ADP-019: Legacy state root mismatch (expected {self.root}); review manually")
        legacy_backup_path = private / "legacy-backup.json"
        if os.path.lexists(legacy_backup_path) or state.get("legacy_backup_sha256"):
            expected_backup_sha = state.get("legacy_backup_sha256")
            require(
                os.path.lexists(legacy_backup_path)
                and isinstance(expected_backup_sha, str)
                and HEX.fullmatch(expected_backup_sha)
                and hmac.compare_digest(sha(regular(legacy_backup_path, LIMIT_JOURNAL, private=True)), expected_backup_sha),
                f"OSW-ADP-019 path={legacy_backup_path}: Adopted legacy backup failed integrity verification; inspect or remove before migration",
            )
        activation_status = state.get("activation_status")
        recoverable_statuses = ("configured-unverified", "inactive", "uninstalled", "pending", "failed", None)
        require(activation_status in recoverable_statuses,
                f"OSW-ADP-019: Unrecognized legacy activation_status={activation_status!r}; review legacy state manually")
        require(state.get("engine_url") == credentials["engine_url"],
                "OSW-ADP-019: Legacy Engine endpoint differs; review configuration before migration")
        legacy_key = regular(key_path, 4097, private=True).decode("ascii").removesuffix("\n")
        if not credentials["key"].startswith("oswadp_"):
            require(hmac.compare_digest(legacy_key, credentials["key"]),
                    "OSW-ADP-019: Legacy Engine key differs; use an Engine-generated registration token to migrate")
        if local or os.path.lexists(p["etc_manager"]):
            legacy_cfg = strict_json(regular(config, MAX_JSON, private=True))
            require(legacy_cfg.get("adapter") == "mailcow_rspamd" and legacy_cfg.get("root") == str(self.root),
                    "OSW-ADP-019: Legacy manager root or adapter type differs")
        require(set(state.get("files", {})) <= set(LEGACY_MODULES), "Unknown legacy module inventory")
        def checked_hash(path, expected):
            require(isinstance(expected, str) and HEX.fullmatch(expected) and hmac.compare_digest(sha(regular(path, LIMIT_JOURNAL)), expected),
                    f"OSW-ADP-019 path={path}: Legacy managed file missing or modified (hash mismatch); inspect before migration")
        for name, field in LEGACY_RUNTIME.items():
            if os.path.lexists(runtime / name):
                checked_hash(runtime / name, state.get(field))
        for name, path in module_paths.items():
            if os.path.lexists(path):
                checked_hash(path, state["files"].get(name))
        for label in targets:
            if os.path.lexists(targets[label]):
                checked_hash(targets[label], state.get(label + "_hash"))
                if local:
                    info = p[label].lstat()
                    require(stat.S_ISLNK(info.st_mode) and info.st_uid == OWNER and os.readlink(p[label]) == str(targets[label]),
                            "Legacy integration reference differs")
        if local:
            for i, name in enumerate(LEGACY_MODULES):
                link = p["module" + str(i)]
                if os.path.lexists(link):
                    require(link.is_symlink() and link.lstat().st_uid == OWNER and os.readlink(link) == os.path.relpath(module_paths[name], link.parent),
                            "Legacy Rspamd module reference differs")
        if os.path.lexists(p["old_policy_dir"]):
            trusted_directory(p["old_policy_dir"])
            require(not any(p["old_policy_dir"].iterdir()), "Nonempty old policy directory requires manual review; untouched")
        require(not os.path.lexists(self.root / "data/conf/rspamd/lua/opensigweave_runtime.lua"),
                "Mixed manual and managed legacy resources; review before migration")
        if os.path.lexists(p["enabled"]):
            require(p["enabled"].is_symlink() and p["enabled"].lstat().st_uid == OWNER and
                    os.readlink(p["enabled"]) in (str(p["timer"]), str(targets.get("timer", p["timer"]))), "Foreign timer enablement reference")
        checkpoint = private / "previous-managed.json"
        if os.path.lexists(checkpoint):
            checked_hash(checkpoint, state.get("update_backup_sha256"))
        previous_policy = validate_policy(strict_json(regular(policy, MAX_JSON)), fresh=False) if os.path.lexists(policy) else None
        installation_id = regular(status_id, 33, private=True).decode("ascii").removesuffix("\n") if os.path.lexists(status_id) else None
        require(installation_id is None or re.fullmatch(r"[a-f0-9]{32}", installation_id), "Invalid legacy installation identity")
        block, options = legacy_block(state, legacy_key)
        wanted_options = normalize_adapter_options(desired["settings"].get("adapter_settings"))
        # New managed Engines deliberately replace the old transport-wide
        # image mode and size knobs. Preserve strict matching for all other
        # settings and for older Engine configurations.
        comparable = dict(options)
        managed_defaults = {"inline_images": "cid", "max_message_size_mib": 100, "max_output_size_mib": 125}
        if all(wanted_options[name] == value for name, value in managed_defaults.items()):
            comparable.update(managed_defaults)
        require(state.get("failure_policy", "enabled") == desired["settings"]["failure_policy"] and
                comparable == wanted_options,
                "Legacy administrative settings differ from Engine; save matching Adapter Settings before migration")
        raw = self.life.read("reference") or b""
        if LEGACY_BEGIN in raw or LEGACY_END in raw:
            require(raw.count(LEGACY_BEGIN) == raw.count(LEGACY_END) == raw.count(block) == 1,
                    "Legacy Rspamd configuration differs; no files changed")
            clean = raw.replace(block, b"", 1)
        else:
            clean = raw
        require(b"opensigweave" not in clean.lower(), "Unmanaged OpenSigWeave section; review before migration")
        # This is the verified legacy layout, not the target adapter layout.
        # Earlier managed installs may predate the external policy bind;
        # accept its absence, but verify the known old-manager source and
        # read-only mode if the old installation already has it.
        mounts = self.expected_mounts(local)
        policy_mount_source = mounts.pop("/etc/opensigweave-policy")
        # Ownership of override, service, and timer units is already verified
        # by exact SHA-256 hashes in install-state.json above.
        # Prove full storage ownership (including only recognized old cache
        # names). No wildcard deletion of an arbitrary directory.
        fixed.update({state_path, key_path, config, status_id, policy, checkpoint, legacy_backup_path,
                      private / "transaction-pending.json",
                      *(runtime / n for n in LEGACY_RUNTIME),
                      *((registered_secret["path"],) if registered_secret is not None
                        and registered_secret["path"].parent == p["global_data"] / "private" else ())})
        allowed_dirs = {backup, releases, runtime / "__pycache__", *roots.values()}
        for item in fixed | allowed_dirs:
            allowed_dirs.update(d for d in item.parents if any(d == r or r in d.parents for r in roots.values()))
        def allowed(path, directory):
            if path in (allowed_dirs if directory else fixed):
                return True
            if path.parent == backup and not directory:
                return re.fullmatch(r"\d+-[a-f0-9]{32}\.json", path.name) is not None
            if path.parent == runtime / "__pycache__" and not directory:
                return any(re.fullmatch(re.escape(Path(name).stem) + r"\.cpython-\d+(?:\.opt-[12])?\.pyc", path.name) for name in LEGACY_RUNTIME)
            if releases in path.parents:
                parts = path.relative_to(releases).parts
                if re.fullmatch(r"adapter-mailcow-rspamd-\d+\.\d+\.\d+-(?:stable|beta)-[a-f0-9]{64}", parts[0]):
                    rel = "/".join(parts[1:])
                    return rel in ("", "scripts", "rspamd") if directory else rel in (*LEGACY_MODULES, *("scripts/" + n for n in LEGACY_RUNTIME), ".opensigweave-mailcow-source.json")
            return False
        entries = {}
        for name, path in roots.items():
            verified_credential = None
            if (not local and name == "global_data" and registered_secret is not None
                    and registered_secret["path"] == path / "private" / registered_secret["path"].name):
                verified_credential = registered_secret["path"]
            entries[name] = legacy_snapshot(path, allowed, verified_credential=verified_credential)
        preserved_secret = None
        if (not local and registered_secret is not None
                and registered_secret["path"] == p["global_data"] / "private" / registered_secret["path"].name):
            secret_rel = str(registered_secret["path"].relative_to(p["global_data"]))
            require("global_data" in entries and secret_rel in entries["global_data"]
                    and entries["global_data"][secret_rel].get("sha256") == registered_secret["sha256"],
                    "OSW-ADP-019: Registered adapter credential is not in the verified legacy inventory")
            preserved_secret = {"adapter_id": registered_secret["adapter_id"],
                                "sha256": registered_secret["sha256"]}
        if os.path.lexists(p["old_policy_dir"]):
            entries["old_policy_dir"] = legacy_snapshot(p["old_policy_dir"], lambda path, directory: directory and path == p["old_policy_dir"])
        entry_names = ("launcher", "service", "timer", "enabled", *(("override",) if local else ()), *("module" + str(i) for i in range(len(LEGACY_MODULES))))
        for name in entry_names:
            if os.path.lexists(p[name]):
                entries[name] = legacy_snapshot(p[name])
        # Verify live and effective state before any change, and record the
        # timer's exact state. The old worker continues to run until activation.
        protected = {*roots.values(), self.directory, self.life.store}
        if registered_secret is not None:
            protected.add(PROTECTED_SECRET_DIR)
        baseline = legacy_container(
            self.root, mounts, tuple(protected),
            optional_expected={"/etc/opensigweave-policy": policy_mount_source},
        )
        policy_mount_present = any(
            _normalized_mount_target(volume.get("target")) == "/etc/opensigweave-policy"
            for volume in baseline["services"]["rspamd-mailcow"].get("volumes", [])
        )
        timer_active = legacy_unit_state(p, targets)
        import base64
        reference_stat = self.life.paths["reference"].lstat()
        reference_acl = _legacy_acl_metadata(self.life.paths["reference"], "file")["access_acl"]
        return {"schema": 1, "root": str(self.root), "phase": "prepared", "local": local,
                "policy_mount_present": policy_mount_present,
                "entries": entries, "worker": self.life.worker, "timer_active": timer_active,
                "preserved_secret": preserved_secret,
                "reference": base64.b64encode(raw).decode("ascii"), "clean": base64.b64encode(clean).decode("ascii"),
                "reference_mode": stat.S_IMODE(reference_stat.st_mode),
                "reference_uid": reference_stat.st_uid, "reference_gid": reference_stat.st_gid,
                "reference_acl": reference_acl,
                "installation_id": installation_id,
                "policy_generated_at": previous_policy["generated_at"] if previous_policy else None,
                "policy_version": previous_policy["policy_version"] if previous_policy else None}, baseline

    @migration_diagnostics("journal_validation", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
    def read_record(self):
        self.validate_quarantine_permissions()
        record = strict_json(regular(self.journal, LIMIT_JOURNAL, private=True))
        require(record.get("schema") == 1 and record.get("root") == str(self.root) and record.get("phase") in ("prepared", "activated")
                and type(record.get("local")) is bool and type(record.get("timer_active")) is bool
                and ("policy_mount_present" not in record or type(record["policy_mount_present"]) is bool)
                and isinstance(record.get("entries"), dict) and bool(record["entries"]) and set(record["entries"]) <= set(self.paths),
                "Invalid legacy migration journal")
        require(("store" in record["entries"]) == record["local"], "Invalid legacy layout in journal")
        self.validate_quarantine_permissions(record)
        require(type(record.get("reference_mode")) is int and 0 <= record["reference_mode"] <= 0o777,
                "Invalid reference permission metadata in migration journal")
        require(("reference_uid" not in record and "reference_gid" not in record)
                or (type(record.get("reference_uid")) is int and type(record.get("reference_gid")) is int
                    and 0 <= record["reference_uid"] < 2**32 and 0 <= record["reference_gid"] < 2**32),
                "Invalid reference ownership metadata in migration journal")
        require("reference_acl" not in record or record["reference_acl"] is None
                or (isinstance(record["reference_acl"], str) and len(record["reference_acl"]) <= 131072
                    and len(record["reference_acl"]) % 2 == 0 and re.fullmatch(r"[0-9a-f]*", record["reference_acl"])),
                "Invalid reference ACL metadata in migration journal")
        failure = record.get("original_failure")
        if failure is not None:
            failure_fields = {"code", "phase", "reason", "detail", "path", "operation", "stage", "exit_status", "diagnostic"}
            transaction_fields = {"operation", "stage", "exit_status"}
            require(isinstance(failure, dict) and set(failure) <= failure_fields
                    and {"code", "phase", "reason", "detail"} <= set(failure)
                    and (not (transaction_fields & set(failure)) or transaction_fields <= set(failure))
                    and isinstance(failure["code"], str) and re.fullmatch(r"OSW-[A-Z]+-[0-9]{3}", failure["code"])
                    and isinstance(failure["phase"], str) and re.fullmatch(r"[a-z0-9_]{1,48}", failure["phase"])
                    and isinstance(failure["reason"], str) and re.fullmatch(r"[a-z0-9_]{1,96}", failure["reason"])
                    and isinstance(failure["detail"], str) and len(failure["detail"]) <= 180
                    and ("operation" not in failure or re.fullmatch(r"[a-z][a-z0-9_]{0,31}", failure["operation"]))
                    and ("stage" not in failure or re.fullmatch(r"[a-z][a-z0-9_]{0,47}", failure["stage"]))
                    and ("exit_status" not in failure or re.fullmatch(r"-?[0-9]{1,3}|timeout|unavailable", failure["exit_status"]))
                    and ("diagnostic" not in failure or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", failure["diagnostic"]))
                    and ("path" not in failure or (isinstance(failure["path"], str) and failure["path"].startswith("/")
                         and ".." not in Path(failure["path"]).parts and len(failure["path"]) <= 4096)),
                    "Invalid original failure metadata in migration journal")
        if record.get("preserved_secret") is not None:
            path = self.preserved_secret_path(record)
            inventory = record["entries"].get("global_data")
            relative = str(path.relative_to(self.paths["global_data"]))
            require(not record["local"] and inventory is not None
                    and inventory.get(relative, {}).get("kind") == "file"
                    and inventory[relative].get("sha256") == record["preserved_secret"]["sha256"],
                    "Invalid preserved adapter credential migration record")
            marked = {name for name, row in inventory.items() if row.get("auxiliary") is not None}
            require(marked in (set(), {relative})
                    and (not marked or inventory[relative].get("auxiliary") == "verified-registration-credential"),
                    "Invalid preserved adapter credential inventory marker")
        else:
            require(not any(row.get("auxiliary") is not None
                            for inventory in record["entries"].values() for row in inventory.values()),
                    "Unexpected separately verified legacy inventory entry")
        worker = record["worker"]
        require(type(worker["worker_uid"]) is int and type(worker["worker_gid"]) is int and
                0 <= worker["worker_uid"] < 2**31 and 0 <= worker["worker_gid"] < 2**31 and
                isinstance(worker["rspamd_version"], str), "Invalid recovery worker identity")
        require(("host_worker_uid" not in worker or type(worker["host_worker_uid"]) is int)
                and ("host_worker_gid" not in worker or type(worker["host_worker_gid"]) is int)
                and 0 <= host_worker_uid(worker) < 2**32 and 0 <= host_worker_gid(worker) < 2**32,
                "Invalid recovery host-side Rspamd identity")
        self.life.worker = worker
        bind_rspamd_identity(worker)
        return record

    @migration_diagnostics("prepare", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
    def prepare(self, record):
        import base64
        require(not os.path.lexists(self.directory), "Interrupted migration; run rollback before changes")
        quarantine_device = self.directory.parent.stat().st_dev
        mountpoints = legacy_mountpoints()
        quarantine_mount = _mount_boundary(self.directory.parent, mountpoints)
        for name in record["entries"]:
            source = self.paths[name]
            nested_mounts = sorted((mount for mount in mountpoints
                                    if mount == source or source in mount.parents), key=str)
            require(not nested_mounts,
                    f"OSW-ADP-029 phase=prepare path={json.dumps(str(source), ensure_ascii=True)} "
                    f"reason=nested_mountpoint mountpoint={json.dumps(str(nested_mounts[0]), ensure_ascii=True) if nested_mounts else 'null'}; no changes made")
            info = source.lstat()
            source_mount = _mount_boundary(source, mountpoints)
            if info.st_dev != quarantine_device or source_mount != quarantine_mount:
                rspamd_path = _is_mailcow_rspamd_dir(source) or _is_mailcow_rspamd_dir(source.parent)
                reason = "rspamd_cross_device_move_not_safe" if rspamd_path else "cross_device_move_not_safe"
                raise Refused(f"OSW-ADP-029 phase=prepare path={json.dumps(str(source), ensure_ascii=True)} reason={reason} "
                              f"source_mountpoint={json.dumps(str(source_mount), ensure_ascii=True)} "
                              f"quarantine_mountpoint={json.dumps(str(quarantine_mount), ensure_ascii=True)} "
                              f"source_device={info.st_dev} quarantine_device={quarantine_device}; no changes made")
        self.directory.mkdir(mode=0o700)
        harden_osw_directory(self.directory, 0o700)
        self.validate_quarantine_permissions()
        quarantine_info = self.directory.lstat()
        record["quarantine_uid"], record["quarantine_gid"] = quarantine_info.st_uid, quarantine_info.st_gid
        require(len(canonical(record)) <= LIMIT_JOURNAL, "Legacy migration journal exceeds recovery budget")
        sync_directory(self.directory.parent)
        atomic(self.directory / ".gitignore", b"# Private OpenSigWeave migration recovery data\n*\n")
        atomic(self.journal, canonical(record))
        # No legacy commands can run while the old lock is held. Do not call
        # uninstall: that would recreate Rspamd without mandatory signatures.
        for name, inventory in record["entries"].items():
            legacy_tree_check(self.paths[name], inventory)
        legacy_systemctl("stop", TIMER_NAME, SERVICE_NAME)
        for name, inventory in record["entries"].items():
            legacy_tree_check(self.paths[name], inventory)
        # Move the store last so the old bound policy directory remains usable
        # by the running Rspamd until the replacement is activated.
        for name in sorted(record["entries"], key=lambda n: record["entries"][n]["."]["kind"] == "directory"):
            inventory = record["entries"][name]
            source, dest = self.paths[name], self.directory / name
            require(not os.path.lexists(dest), "Migration quarantine collision")
            try:
                os.rename(source, dest)
            except OSError as exc:
                if exc.errno == errno.EXDEV:
                    raise Refused(f"OSW-ADP-029 phase=prepare path={json.dumps(str(source), ensure_ascii=True)} "
                                  "reason=filesystem_boundary_changed_during_prepare; recovery_required=true; "
                                  "retain_migration_journal") from None
                raise
            sync_directory(source.parent)
            sync_directory(self.directory)
            legacy_tree_check(dest, inventory)
            if name == "global_data" and record.get("preserved_secret") is not None:
                self.rehome_preserved_secret(record, inventory)
        old, clean = base64.b64decode(record["reference"], validate=True), base64.b64decode(record["clean"], validate=True)
        require(self.life.read("reference") == old, "Legacy configuration changed during migration")
        self.verify_reference_acl(record, phase="prepare")
        self.life.put("reference", clean, record["reference_mode"])
        legacy_systemctl("daemon-reload")

    @migration_diagnostics("compose_delta", "OSW-ADP-031", "inspect_compose_and_quarantine_read_only")
    def validate_delta(self, baseline):
        # The old override is exclusively owned, so only its verified mounts
        # may disappear and only the new managed mounts may appear.
        candidate = strict_json(compose_at(self.root, "migration_effective_compose_config", "config", "--format", "json"))
        for config, targets in ((baseline, self.expected_mounts("store" in self.read_record()["entries"])),
                                (candidate, {v["target"]: v for v in strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]})):
            service = config["services"]["rspamd-mailcow"]
            keep = [row for row in service.get("volumes", []) if row.get("target") not in targets]
            if keep:
                service["volumes"] = keep
            else:
                service.pop("volumes", None)
        require(baseline == candidate, "Migration would change unrelated Compose configuration")

    @migration_diagnostics("rollback", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
    def recover(self, record):
        import base64
        self.validate_quarantine_permissions(record)
        require(record["phase"] == "prepared", "Activated migration must be finalized, not rolled back")
        mountpoints = legacy_mountpoints()
        quarantine_mount = _mount_boundary(self.directory.parent, mountpoints)
        quarantine_device = self.directory.parent.stat().st_dev
        for name in record["entries"]:
            source = self.paths[name]
            source_mount = _mount_boundary(source, mountpoints)
            if source_mount != quarantine_mount:
                raise Refused(f"OSW-ADP-029 phase=rollback path={json.dumps(str(source), ensure_ascii=True)} "
                              f"reason=cross_device_restore_not_safe source_mountpoint={json.dumps(str(source_mount), ensure_ascii=True)} "
                              f"quarantine_mountpoint={json.dumps(str(quarantine_mount), ensure_ascii=True)}; no changes made")
            if os.path.lexists(source) and source.lstat().st_dev != quarantine_device:
                raise Refused(f"OSW-ADP-029 phase=rollback path={json.dumps(str(source), ensure_ascii=True)} "
                              f"reason=cross_device_restore_not_safe source_device={source.lstat().st_dev} "
                              f"quarantine_device={quarantine_device}; no changes made")
        # A new transaction may be partially applied. Restore its files only;
        # never activate an unsigned/inactive intermediate configuration.
        moved_store = os.path.lexists(self.directory / "store") or not record["local"]
        if moved_store and os.path.lexists(self.life.store):
            if os.path.lexists(self.life.journal):
                self.life.recover(activate_runtime=False, migration_record=record)
            require(self.life.read("state") is None and self.life.read("ignore") is None,
                    "Unexpected new state during migration rollback")
            self.life.clear_runtime()
            self.life.check_inventory()
            require(not any(p.is_file() for p in self.life.store.rglob("*")), "Unexpected new files during migration rollback")
            self.life.remove_empty_directories()
        # Validate all destinations before restoring any old item.
        for name, inventory in record["entries"].items():
            source, dest = self.paths[name], self.directory / name
            if name == "global_data" and record.get("preserved_secret") is not None:
                if os.path.lexists(dest):
                    actual = legacy_tree_check(dest, inventory, partial=True)
                    relative = str(self.preserved_secret_path(record).relative_to(source))
                    require(set(inventory) - set(actual) in (set(), {relative}),
                            "Legacy migration resource changed; recovery requires local review")
                    if os.path.lexists(source):
                        self.preserved_source_inventory(record, inventory)
                else:
                    legacy_tree_check(source, inventory)
            elif os.path.lexists(dest):
                require(not os.path.lexists(source), "External file appeared during legacy migration; recovery refused")
                legacy_tree_check(dest, inventory)
            else:
                legacy_tree_check(source, inventory)
        old, clean = base64.b64decode(record["reference"], validate=True), base64.b64decode(record["clean"], validate=True)
        require(self.life.read("reference") in (old, clean), "External Rspamd configuration change; recovery refused")
        self.verify_reference_acl(record, phase="rollback")
        for name in sorted(record["entries"], key=lambda n: record["entries"][n]["."]["kind"] != "directory"):
            source, dest = self.paths[name], self.directory / name
            if os.path.lexists(dest):
                if name == "global_data" and record.get("preserved_secret") is not None:
                    self.restore_global_data(record, record["entries"][name], dest)
                else:
                    os.rename(dest, source)
                    sync_directory(source.parent)
                    sync_directory(self.directory)
        self.life.put("reference", old, record["reference_mode"])
        self.verify_reference_acl(record, phase="rollback")
        legacy_systemctl("daemon-reload")
        compose_at(self.root, "rollback_rspamd_recreate", "up", "-d", "--no-deps", "--force-recreate", "rspamd-mailcow")
        compose_at(self.root, "rollback_rspamd_configtest", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest")
        roots = tuple(self.paths[n] for n, rows in record["entries"].items() if rows["."]["kind"] == "directory")
        legacy_mounts = self.expected_mounts(record["local"])
        # Journals written before policy_mount_present existed were created
        # only after the former validator proved the policy bind was present.
        policy_mount_present = record.get("policy_mount_present", True)
        forbidden_targets = ()
        if not policy_mount_present:
            legacy_mounts.pop("/etc/opensigweave-policy")
            forbidden_targets = ("/etc/opensigweave-policy",)
        legacy_container(self.root, legacy_mounts, roots, forbidden_targets=forbidden_targets)
        if record["timer_active"]:
            legacy_systemctl("start", TIMER_NAME)
        self.finish_directory()

    @migration_diagnostics("finalize", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
    def finalize(self, record):
        self.validate_quarantine_permissions(record)
        require(record["phase"] == "activated", "Migration activation has not been committed")
        self.verify_reference_acl(record, phase="finalize")
        state = self.life.state()
        require(state and state["active"], "New adapter state is missing; retain legacy quarantine")
        self.life.verify(state, self.life.credentials())
        self.life.verify_live(self.life.config(True), True)
        # The new transaction journal is deliberately kept until a durable
        # migration commit marker exists. Never recover it to unsigned state.
        if os.path.lexists(self.life.journal):
            atomic(self.life.journal, None)
        for name, inventory in record["entries"].items():
            item = self.directory / name
            if not os.path.lexists(item):
                continue
            actual = legacy_tree_check(item, inventory, partial=True)
            for rel, row in sorted(actual.items(), key=lambda entry: (len(Path(entry[0]).parts), entry[0]), reverse=True):
                latest = legacy_tree_check(item, inventory, partial=True)
                require(latest.get(rel) == row,
                        "Legacy migration artifact changed before cleanup; retained for local review")
                path = item / rel
                if row["kind"] == "directory":
                    path.rmdir()
                else:
                    path.unlink()
                sync_directory(path.parent)
        self.finish_directory()

    @migration_diagnostics("quarantine_cleanup", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
    def finish_directory(self):
        self.validate_quarantine_permissions()
        require(set(self.directory.iterdir()) == {self.journal, self.directory / ".gitignore"}, "Unexpected migration quarantine contents; retain for review")
        require(regular(self.directory / ".gitignore") == b"# Private OpenSigWeave migration recovery data\n*\n", "Changed migration quarantine marker")
        atomic(self.journal, None)
        atomic(self.directory / ".gitignore", None)
        self.directory.rmdir()
        sync_directory(self.directory.parent)

    @migration_diagnostics("migration", "OSW-ADP-031", "preserve_quarantine_and_review_host_state")
    def migrate(self, credentials, target, desired, policy, files):
        import secrets
        try:
            record, baseline = self.audit(credentials, target, desired)
        except FileNotFoundError as error:
            missing = getattr(error, "filename", None) or "unknown"
            detected = ", ".join(legacy_artifacts(self.root, self.life.store, managed=True)) or "none"
            raise Refused(
                f"OSW-ADP-019 path={missing} detected=[{detected}]: Missing legacy ownership evidence file; "
                "inspect or remove the detected obsolete legacy artifacts before re-running install"
            ) from error
        except PermissionError as error:
            target_path = getattr(error, "filename", None) or "unknown"
            raise Refused(f"OSW-BST-002 path={target_path}: Unreadable legacy ownership evidence") from error
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            raise Refused(
                f"OSW-ADP-019: Incomplete or unreadable legacy ownership evidence ({type(error).__name__}); "
                "inspect legacy state before re-running install"
            ) from error
        if record.get("policy_generated_at") is not None:
            require(policy["generated_at"] > record["policy_generated_at"] or
                    (policy["generated_at"] == record["policy_generated_at"] and policy["policy_version"] == record["policy_version"]),
                    "Engine policy is older than or conflicts with the active legacy snapshot; retry after verifying Engine time")
        # Enforce the budget before any mutation or timer stop.
        require(len(canonical(record)) <= LIMIT_JOURNAL, "Legacy migration journal exceeds recovery budget")
        new_state = {"schema": 2, "active": True, "installation_id": record["installation_id"] or secrets.token_hex(16), **self.life.worker}
        try:
            self.prepare(record)
            remaining_legacy = legacy_artifacts(self.root, self.life.store)
            if remaining_legacy:
                raise _legacy_artifact_failure(
                    remaining_legacy, phase="migration", reason="legacy_references_remain",
                    action="preserve_quarantine_and_review",
                )
            changes = self.life.generation("active", target, desired, files)
            changes.update(ignore=IGNORE, credentials=canonical(credentials), state=canonical(new_state), script=files[SCRIPT],
                           ucl=ucl(desired, credentials["key"], target, new_state), override=self.life.override(),
                           reference=self.life.reference(False) + REF, policy=canonical(policy))
            self.life.transaction(changes, False, True, True, migration=self, baseline=baseline)
        except BaseException as original_error:
            original_failure = _migration_failure_record(original_error)
            if os.path.lexists(self.journal):
                record["original_failure"] = original_failure
                try:
                    atomic(self.journal, canonical(record))
                except BaseException as journal_error:
                    rollback_failure = Refused(
                        "OSW-ADP-031 phase=rollback reason=original_failure_journal_write_failed "
                        f"detail={json.dumps(_migration_safe_detail(journal_error), ensure_ascii=True)} "
                        "action=preserve_quarantine_and_review_host_state")
                    raise Refused(_combine_migration_failures(original_failure, rollback_failure)) from None
                try:
                    self.recover(record)
                except BaseException as rollback_error:
                    raise Refused(_combine_migration_failures(original_failure, rollback_error)) from None
            raise
        record["phase"] = "activated"
        atomic(self.journal, canonical(record))
        self.finalize(record)
        report_action("install", new_state, target, desired, credentials, policy, "success")
        print("Verified legacy migration completed; SMTP unverified")


PROTECTED_SECRET_DIR = Path("/var/lib/opensigweave-adapter/private")


def _protected_secret_path(adapter_id):
    require(bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", adapter_id or "")), "Invalid adapter identity")
    return PROTECTED_SECRET_DIR / f"adapter-secret-{adapter_id}.key"


def _validate_protected_secret_parent():
    parent = PROTECTED_SECRET_DIR.parent
    require(parent.is_absolute() and ".." not in parent.parts,
            "OSW-BST-002: Unsafe protected secret storage path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open("/", flags)
    try:
        for component in parent.parts[1:]:
            try:
                following = os.open(component, flags, dir_fd=current)
            except FileNotFoundError:
                os.mkdir(component, 0o755, dir_fd=current)
                following = os.open(component, flags, dir_fd=current)
            info = os.fstat(following)
            require(stat.S_ISDIR(info.st_mode), "OSW-BST-002: Unsafe protected secret storage path")
            if info.st_mode & 0o022:
                require(bool(info.st_mode & stat.S_ISVTX) and bool(info.st_mode & 0o002),
                        "OSW-BST-002: Writable protected secret storage ancestor")
            os.close(current)
            current = following
    finally:
        os.close(current)


def _read_protected_secret_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER and info.st_nlink == 1
                and not (info.st_mode & 0o077) and 1 <= info.st_size <= 4097,
                "OSW-BST-002: Unsafe protected adapter credential file")
        try:
            os.getxattr(path, "system.posix_acl_access", follow_symlinks=False)
        except OSError as error:
            require(error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP),
                    "OSW-BST-002: Unable to verify protected adapter credential ACL")
        else:
            raise Refused("OSW-BST-002: Protected adapter credential has an access ACL")
        data = os.read(fd, 4098)
        require(len(data) == info.st_size, "OSW-BST-002: Protected adapter credential changed during read")
        return data
    finally:
        os.close(fd)


def _validate_protected_secret_dir():
    _validate_protected_secret_parent()
    info = PROTECTED_SECRET_DIR.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and not (info.st_mode & 0o077),
            "OSW-BST-002: Unsafe protected secret storage directory")
    for attr in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.getxattr(PROTECTED_SECRET_DIR, attr, follow_symlinks=False)
        except OSError as error:
            require(error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP),
                    "OSW-BST-002: Unable to verify protected secret directory ACL")
        else:
            raise Refused("OSW-BST-002: Protected secret directory retains an ACL")


def _ensure_protected_secret_dir():
    _validate_protected_secret_parent()
    if os.path.lexists(PROTECTED_SECRET_DIR):
        info = PROTECTED_SECRET_DIR.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER,
                "OSW-BST-002: Unsafe protected secret storage directory")
    PROTECTED_SECRET_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(PROTECTED_SECRET_DIR, 0o700)
    for attr in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.removexattr(PROTECTED_SECRET_DIR, attr, follow_symlinks=False)
        except OSError:
            pass
    _validate_protected_secret_dir()


def read_protected_secret(adapter_id):
    """Return the durable root-only credential copy when a registered adapter has one."""
    if not adapter_id or not os.path.lexists(PROTECTED_SECRET_DIR):
        return None
    _validate_protected_secret_dir()
    target = _protected_secret_path(adapter_id)
    if not os.path.lexists(target):
        return None
    try:
        raw_secret = _read_protected_secret_file(target).decode("ascii")
    except UnicodeError:
        raise Refused("OSW-BST-002: Invalid protected adapter credential file") from None
    if raw_secret.endswith("\n"):
        raw_secret = raw_secret[:-1]
    require(bool(re.fullmatch(r"[!-~]{32,4096}", raw_secret)),
            "OSW-BST-002: Invalid protected adapter credential file")
    return raw_secret


def persist_protected_secret(adapter_id, raw_secret):
    """Store adapter secret atomically in root-only 0600 host storage outside Mailcow."""
    _ensure_protected_secret_dir()
    target = _protected_secret_path(adapter_id)
    tmp = PROTECTED_SECRET_DIR / f".tmp-secret-{os.getpid()}-{adapter_id}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (raw_secret + "\n").encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    for attr in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.removexattr(tmp, attr, follow_symlinks=False)
        except OSError:
            pass
    os.replace(tmp, target)
    return target


def remove_protected_secret(adapter_id):
    """Remove protected host secret file if present."""
    if not adapter_id or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", adapter_id):
        return
    target = PROTECTED_SECRET_DIR / f"adapter-secret-{adapter_id}.key"
    try:
        if os.path.lexists(PROTECTED_SECRET_DIR):
            _validate_protected_secret_dir()
            if os.path.lexists(target):
                _read_protected_secret_file(target)
                os.unlink(target)
    except FileNotFoundError:
        pass


def exchange_registration_token(engine_url, raw_token, root):
    """Exchange a one-time registration token over HTTPS for dedicated adapter credentials."""
    from urllib.error import HTTPError, URLError
    payload = canonical({
        "token": raw_token,
        "target_root": str(root),
        "adapter_type": "mailcow_rspamd",
    })
    request = Request(
        endpoint(engine_url) + "/api/v1/adapter/register",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "Accept-Encoding": "identity"},
    )
    try:
        with build_opener(
            ProxyHandler({}),
            NoRedirect(),
            HTTPSHandler(context=ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")),
        ).open(request, timeout=15) as response:
            raw = response.read(8193)
            require(response.status == 200 and len(raw) <= 8192, "OSW-ADP-025: Adapter registration failed")
            data = strict_json(raw)
    except HTTPError as exc:
        if exc.code in (409, 410):
            raise Refused("OSW-ADP-026: Registration token expired or already used; generate a new install command") from None
        raise Refused(f"OSW-ADP-025: Adapter registration rejected (HTTP {exc.code})") from None
    except (URLError, OSError, ssl.SSLError):
        raise Refused("OSW-ADP-025: Unable to reach OpenSigWeave Engine for adapter registration") from None
    adapter_id = data.get("adapter_id", "")
    credential_id = data.get("credential_id", "")
    adapter_credential = data.get("adapter_credential", "")
    require(
        isinstance(adapter_id, str) and bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", adapter_id))
        and isinstance(adapter_credential, str) and bool(re.fullmatch(r"[!-~]{32,4096}", adapter_credential)),
        "OSW-ADP-025: Engine returned invalid adapter credential payload",
    )
    return {
        "engine_url": engine_url,
        "key": adapter_credential,
        "adapter_id": adapter_id,
        "credential_id": credential_id,
    }


def revoke_remote_credential(engine_url, key):
    """Attempt narrowly scoped self-revocation on the Engine during uninstall --all."""
    from urllib.error import HTTPError, URLError
    request = Request(
        endpoint(engine_url) + "/api/v1/adapter/revoke",
        data=b"{}",
        method="POST",
        headers={"X-Engine-Key": key, "Content-Type": "application/json", "Accept-Encoding": "identity"},
    )
    try:
        with build_opener(
            ProxyHandler({}),
            NoRedirect(),
            HTTPSHandler(context=ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")),
        ).open(request, timeout=10) as response:
            raw = response.read(4097)
            return response.status == 200 and len(raw) <= 4096 and strict_json(raw).get("revoked") is True
    except (HTTPError, URLError, OSError, ssl.SSLError, ValueError, TypeError, Refused):
        return False


def verified_bootstrap_script(script_path):
    """Read the downloaded bootstrap script safely, supporting standard 1777 temp root + private 0700 temp dir."""
    script_path = Path(os.path.abspath(str(script_path)))
    parent = script_path.parent
    tmp_root = Path(os.path.abspath(tempfile.gettempdir()))
    if parent.parent == tmp_root and parent.name.startswith(".osw-adapter."):
        trusted_directory(tmp_root.parent)
        tmp_info = tmp_root.lstat()
        require(stat.S_ISDIR(tmp_info.st_mode) and tmp_info.st_uid == OWNER
                and bool(tmp_info.st_mode & stat.S_ISVTX),
                f"OSW-BST-002 path={tmp_root}: Unsafe temporary directory ownership, sticky bit or symlink")
        dir_info = parent.lstat()
        require(stat.S_ISDIR(dir_info.st_mode) and dir_info.st_uid == OWNER
                and (dir_info.st_mode & 0o777) == 0o700,
                f"OSW-BST-002 path={parent}: Unsafe bootstrap temporary directory ownership or permissions")
        for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.getxattr(parent, attribute, follow_symlinks=False)
            except OSError as error:
                if error.errno != errno.ENODATA:
                    raise Refused(f"OSW-BST-002 path={parent}: Unreadable ACL on bootstrap temporary directory") from None
            else:
                raise Refused(f"OSW-BST-002 path={parent}: Unexpected POSIX ACL on bootstrap temporary directory")
        with os.fdopen(os.open(script_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER and info.st_nlink == 1
                    and not (info.st_mode & 0o022) and 1 <= info.st_size <= MAX_FILE,
                    "OSW-BST-002: Unsafe bootstrap script file")
            data = stream.read(MAX_FILE + 1)
        require(len(data) == info.st_size, "Bootstrap script changed during read")
        return data
    return regular(script_path)


def read_terminal_secret(prompt):
    """Read a bounded secret from the controlling terminal with echo disabled."""
    import termios
    try:
        fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        raise Refused("Registration token prompt requires an interactive terminal") from None
    original = None
    try:
        require(os.isatty(fd), "Registration token prompt requires an interactive terminal")
        original = termios.tcgetattr(fd)
        hidden = original[:]
        hidden[3] &= ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        os.write(fd, prompt.encode("ascii"))
        value = bytearray()
        while True:
            character = os.read(fd, 1)
            if character in (b"\n", b"\r"):
                return bytes(value)
            require(bool(character), "Registration token prompt was closed")
            require(len(value) < 4096, "Registration token input is too long")
            value.extend(character)
    except KeyboardInterrupt:
        raise Refused("Registration token prompt cancelled") from None
    except (OSError, termios.error, UnicodeError):
        raise Refused("Registration token prompt unavailable") from None
    finally:
        try:
            if original is not None:
                termios.tcsetattr(fd, termios.TCSADRAIN, original)
                os.write(fd, b"\n")
        finally:
            os.close(fd)


def bootstrap_credentials(script, args, credentials=None):
    require(args.action in ("install", "repair") and args.engine_url
            and (args.registration_token_stdin or getattr(args, "registration_token_prompt", False) or args.key_stdin)
            and args.commit and args.channel and args.engine_version and args.script_sha256,
            "Use the complete Engine-generated bootstrap command")
    require(HEX.fullmatch(args.script_sha256) and hmac.compare_digest(sha(verified_bootstrap_script(script)),
            args.script_sha256), "Bootstrap script SHA-256 mismatch")
    endpoint(args.engine_url)
    if (args.action in ("install", "repair") and isinstance(credentials, dict)
            and credentials.get("adapter_id") and str(credentials.get("key", "")).startswith("oswadp_")
            and not getattr(args, "replace_credential", False) and not args.key_stdin):
        return credentials
    if getattr(args, "registration_token_prompt", False):
        raw_secret = read_terminal_secret("OpenSigWeave one-time registration token: ")
    else:
        with os.fdopen(3, "rb", closefd=False) as input_stream:
            require(not os.isatty(3), "Use noninteractive bootstrap credentials, not a terminal prompt")
            raw_secret = input_stream.read(4097).rstrip(b"\n")
    require(re.fullmatch(rb"[!-~]{32,4096}", raw_secret), "Invalid bootstrap credential or registration token")
    secret_text = raw_secret.decode("ascii")
    if args.registration_token_stdin or getattr(args, "registration_token_prompt", False):
        requested = exchange_registration_token(args.engine_url, secret_text, MAILCOW_ROOT)
        persist_protected_secret(requested["adapter_id"], requested["key"])
        return requested
    requested = {"engine_url": args.engine_url, "key": secret_text}
    require(credentials is None or requested == credentials, "Credential or Engine replacement requires migration review")
    return requested


def post_report(engine, key, payload):
    request = Request(endpoint(engine) + "/api/v1/engine/adapter-status", data=canonical(payload), method="POST",
                      headers={"X-Engine-Key": key, "Content-Type": "application/json", "Accept-Encoding": "identity"})
    with build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(
            cafile="/etc/ssl/certs/ca-certificates.crt"))).open(request, timeout=10) as response:
        raw = response.read(4097)
        require(response.status == 200 and len(raw) <= 4096
                and strict_json(raw).get("status") == "accepted", "Status delivery failed or host binding rejected")


def report_action(action, state, manifest, settings, credentials, policy=None, sync_result="unknown"):
    import time
    observed = int(time.time() * 1000)
    active = state["active"]
    payload = {"schema_version": 2, "adapter": "mailcow_rspamd", "installation_id": state["installation_id"],
               "root_sha256": sha(settings["settings"]["mailcow_root"].encode("utf-8")),
               "observed_at": observed, "installation_state": "installed" if active else "uninstalled", "event": action,
               "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
               "engine_version": manifest["engine_version"], "channel": manifest["channel"],
               "rspamd_version": state["rspamd_version"],
               "applied_config_revision": settings["config_revision"] if active else None,
               "integrity": ("verified" if policy is not None else "failed") if active else "unknown",
               "integrity_checked_at": observed if active else None,
               "compatibility": "host_preflight_passed" if active else "unknown", "last_sync_result": sync_result,
               "policy_version": policy["policy_version"] if policy else None,
               "last_successful_sync_at": observed if sync_result == "success" else None}
    try:
        post_report(credentials["engine_url"], credentials["key"], payload)
    except (Refused, OSError, ValueError, TypeError, AttributeError):
        print("OpenSigWeave: local operation completed; status delivery unavailable", file=sys.stderr)


def parse(argv):
    parser = argparse.ArgumentParser(prog="osw-adapter.sh", description="Engine-owned Mailcow adapter administration")
    parser.add_argument("action", choices=("install", "update", "sync", "status", "verify", "rollback",
                                           "recover", "uninstall", "repair", "help"))
    parser.add_argument("--root")
    parser.add_argument("--engine-url")
    parser.add_argument("--registration-token-stdin", action="store_true",
                        help="Read one-time Engine registration token from invoking stdin, never argv")
    parser.add_argument("--registration-token-prompt", action="store_true",
                        help="Securely prompt on the terminal for the one-time registration token")
    parser.add_argument("--replace-credential", action="store_true",
                        help="For an explicit repair, redeem the replacement token and revoke the previous credential")
    parser.add_argument("--key-stdin", action="store_true", help="Read Engine credential from invoking stdin, never argv")
    parser.add_argument("--commit")
    parser.add_argument("--channel", choices=("beta", "stable"))
    parser.add_argument("--engine-version")
    parser.add_argument("--script-sha256")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--trust-mailcow-restic", action="store_true",
                        help="Authorize the verified Mailcow Restic backup to read protected data for this operation")
    parser.add_argument("--debug-compose", action="store_true",
                        help="Print bounded, redacted Compose and Rspamd stderr diagnostics after a failure")
    args = parser.parse_args(argv)
    require(not args.all or args.action == "uninstall", "--all is only valid for uninstall")
    require(sum(map(bool, (args.registration_token_stdin, args.registration_token_prompt, args.key_stdin))) <= 1,
            "Specify only one of --registration-token-prompt, --registration-token-stdin or --key-stdin")
    require(not args.replace_credential or (args.action == "repair" and
            (args.registration_token_stdin or args.registration_token_prompt)),
            "Credential replacement requires a repair registration-token command")
    require(args.action in ("install", "repair") or not any((args.engine_url, args.registration_token_stdin, args.registration_token_prompt,
                                                             args.key_stdin, args.commit, args.channel,
                                                             args.engine_version, args.script_sha256)),
            "Bootstrap options are install/repair-only")
    return parser, args


def main(script, argv):
    global MAILCOW_ROOT, COMPOSE_OPERATION, COMPOSE_DEBUG, COMPOSE_DEBUG_REVISION, COMPOSE_DEBUG_MOUNTS
    parser, args = parse(argv)
    COMPOSE_DEBUG = args.debug_compose
    COMPOSE_DEBUG_REVISION = "unverified"
    COMPOSE_DEBUG_MOUNTS = []
    COMPOSE_DEBUG_FAILURES.clear()
    if args.action == "help":
        parser.print_help()
        return 0
    require(os.geteuid() == 0, "Run the adapter administration as root")
    root = Path(args.root) if args.root else Path(os.path.abspath(script)).parent
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)) and root != Path("/") and not str(root).startswith("//"), "Invalid Mailcow root")
    MAILCOW_ROOT = root
    if args.action == "recover":
        args.action = "rollback"
    COMPOSE_OPERATION = args.action
    trusted_directory(root)
    trusted_directory(root / "data/conf")
    life = Lifecycle(root)
    life.trust_mailcow_restic = args.trust_mailcow_restic
    with contextlib.ExitStack() as stack:
        lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, lock)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Another adapter operation is active") from None
        if os.path.lexists(life.store):
            trusted_directory(life.store)
        migration = LegacyMigration(life)
        if os.path.lexists(migration.directory):
            if not os.path.lexists(migration.journal):
                clear_empty_migration_quarantine(migration)
            else:
                require(args.action not in ("status", "verify"),
                        "OSW-ADP-031 phase=resume reason=interrupted_migration action=run_rollback_or_finish_cleanup")
                with legacy_lock():
                    record = migration.read_record()
                    if record["phase"] == "prepared":
                        migration.recover(record)
                        print("Interrupted migration restored the previous adapter; SMTP unverified")
                    else:
                        migration.finalize(record)
                        print("Committed migration cleanup completed; SMTP unverified")
                return 0
        if (life.worker is None
                and (os.path.lexists(life.store) or args.action in ("install", "repair")
                     or rspamd_identity_required(root))):
            life.worker = worker_identity(root)
            bind_rspamd_identity(life.worker)
        detected_legacy = lifecycle_legacy_artifacts(life, managed=True)
        if detected_legacy:
            if args.action not in ("install", "repair"):
                raise _legacy_artifact_failure(
                    detected_legacy, phase="preflight", reason="legacy_state_detected",
                    action="review_listed_paths_before_migration",
                )
            if os.path.lexists(life.paths["state"]) or os.path.lexists(life.journal):
                raise _legacy_artifact_failure(
                    detected_legacy, phase="preflight", reason="mixed_legacy_managed_state",
                    action="preserve_state_and_review",
                )
            # Get the complete authenticated candidate before stopping the old
            # timer or making changes to the running integration.
            credentials = bootstrap_credentials(script, args)
            engine, key = credentials["engine_url"], credentials["key"]
            target = retrieve_manifest(endpoint(engine), key)
            require((target["source_commit"], target["channel"], target["engine_version"]) ==
                    (args.commit, args.channel, args.engine_version) and target["files"][-1]["sha256"] == args.script_sha256,
                    "Engine target changed; regenerate bootstrap command")
            require(target["installable"], "Engine manifest is not installable; runtime integration pending")
            desired, policy = fetch_settings(root, engine, key)
            with tempfile.TemporaryDirectory(prefix=".osw-stage-", dir=root) as temporary:
                directory = Path(temporary)
                harden_osw_directory(directory, 0o700)
                download(target, directory)
                check_generation(directory, target)
                files = {logical: regular(directory / asset)
                         for logical, asset in zip(FILES, ASSETS)}
            require(life.read("script") in (None, files[SCRIPT]), "Untracked root management script; no overwrite")
            with legacy_lock():
                bind_rspamd_identity(life.worker)
                # Local legacy overrides are exact symlinks; their protected
                # content and effective/live project are checked by audit.
                legacy_service_preflight(root)
                migration.migrate(credentials, target, desired, policy, files)
            return 0
        if os.path.lexists(life.store) or args.action in ("install", "repair"):
            if life.worker is None:
                life.worker = worker_identity(root)
                bind_rspamd_identity(life.worker)
        # Recovery is only available to a trusted root operator. Read-only
        # commands never recreate a service as a side effect.
        if os.path.lexists(life.journal):
            require(args.action not in ("status", "verify"), "Interrupted transaction; run rollback to recover")
            recovery_legacy = lifecycle_legacy_artifacts(life, managed=True)
            if recovery_legacy:
                raise _legacy_artifact_failure(
                    recovery_legacy, phase="recovery", reason="mixed_legacy_state",
                    action="preserve_journal_and_review",
                )
            life.recover()
            if life.read("state") is None and life.read("ignore") is None:
                life.clear_runtime()
                life.check_inventory()
                require(not any(p.is_file() for p in life.store.rglob("*")), "Recovered store is not empty; review required")
                life.remove_empty_directories()
            if args.action == "rollback":
                print("Interrupted transaction recovered; SMTP unverified")
                return 0
        state = life.state()
        remaining_legacy = lifecycle_legacy_artifacts(life, managed=state is not None)
        if remaining_legacy:
            raise _legacy_artifact_failure(
                remaining_legacy, phase="state_check", reason="legacy_or_mixed_state_detected",
                action="preserve_installation_and_review",
            )
        active = state is not None and state["active"]
        if state is not None:
            life.check_inventory()
        if state is None and args.action == "status":
            print("Not installed")
            return 0
        if state is None:
            require(args.action in ("install", "repair"), "No installed generation; no changes made")
            preflight(root)
            life.base_override(False)
            life.verify_live(life.config(False), False)
        credentials = life.credentials() if state is not None else None
        manifest, settings = None, None
        previous_verified = False
        if state is not None:
            try:
                manifest, settings = life.verify(state, credentials, repair_policy=args.action == "sync")
                previous_verified = True
            except (Refused, OSError, ValueError, TypeError, KeyError):
                if args.action != "repair":
                    raise
                # Ownership metadata, credentials, references and effective
                # mounts must still be valid. Repair only the fixed inventory;
                # never adopt a foreign reference or trust damaged file bytes.
                manifest, settings = life.load("active", verify_files=False)
                validate_settings(settings, root, credentials["engine_url"])
                life.reference(active)
                life.base_override(active)
                life.config(active)
        if active:
            # Preserve file, Compose, container and mount checks before an
            # update, but defer the old generation's controller capability
            # check until the signed candidate is active. Verify/status still
            # require the live controller qualification here.
            life.verify_live(life.config(True), True,
                             require_active_runtime=args.action != "update")
        if args.action in ("status", "verify"):
            if args.action == "verify":
                report_action("verify", state, manifest, settings, credentials,
                              validate_policy(strict_json(life.read("policy")), fresh=False))
            print(json.dumps({"installation_state": "installed" if active else "uninstalled", "integrity": "verified",
                              "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
                              "channel": manifest["channel"], "applied_config_revision": settings["config_revision"] if active else None,
                              "policy_version": strict_json(life.read("policy"))["policy_version"],
                              "smtp_verified": False}))
            return 0
        if args.action == "uninstall":
            inactive = dict(state, active=False)
            original_override = life.base_override(active)
            if active:
                life.validate_override_delta(life.read("override"), original_override, True, False)
            changes = {"state": canonical(inactive), "override": original_override,
                       "reference": life.reference(active) if active else life.read("reference")}
            life.transaction(changes, active, False, active)
            report_action("uninstall", inactive, manifest, settings, credentials)
            if args.all:
                adapter_id = credentials.get("adapter_id") or state.get("installation_id") or "unknown"
                remote_revoked = revoke_remote_credential(credentials["engine_url"], credentials["key"])
                # Remove the worker cache only after the live mount is gone.
                # Always remove local credentials and protected host secret even if Engine is unreachable.
                life.clear_runtime()
                life.transaction({name: None for name in life.paths if name not in ("reference", "override")}, False, False, False)
                remove_protected_secret(credentials.get("adapter_id"))
                life.remove_empty_directories()
                if remote_revoked:
                    print(f"Adapter integration removed and remote credential revoked (adapter_id={adapter_id}); SMTP unverified")
                else:
                    print(
                        f"OSW-ADP-028: Adapter integration and local credentials removed, but remote credential revocation "
                        f"could not be confirmed (adapter_id={adapter_id}). Revoke this adapter manually in the OpenSigWeave admin interface.",
                        file=sys.stderr,
                    )
                    print("Adapter integration removed locally; remote revocation outstanding; SMTP unverified")
                return 0
            print("Adapter integration removed; SMTP unverified")
            return 0
        if args.action == "rollback":
            require(active, "No active installation to roll back")
            previous, prior_settings = life.load("rollback")
            validate_settings(prior_settings, root, credentials["engine_url"])
            require(previous["channel"] == manifest["channel"] and previous["engine_api"] == manifest["engine_api"]
                    and previous["policy_write"] == manifest["policy_write"], "Rollback generation is incompatible")
            changes = life.generation("rollback", manifest, settings, life.files("active"))
            prior_files = life.files("rollback")
            changes.update(life.generation("active", previous, prior_settings, prior_files))
            refreshed = dict(state, **life.worker)
            original_override = life.base_override(True)
            override = life.combined_override(original_override)
            if override != life.read("override"):
                life.validate_override_delta(life.read("override"), override, True, True)
            changes.update(script=prior_files[SCRIPT], state=canonical(refreshed),
                           ucl=ucl(prior_settings, credentials["key"], previous, refreshed), override=override)
            life.transaction(changes, True, True, True)
            report_action("rollback", refreshed, previous, prior_settings, credentials,
                          validate_policy(strict_json(life.read("policy")), fresh=False))
            print("Previous generation restored; SMTP unverified")
            return 0
        if args.action == "sync":
            require(active, "Install the adapter before synchronizing")
            try:
                prior_policy = validate_policy(strict_json(life.read("policy")), fresh=False)
            except (Refused, OSError, ValueError, TypeError, KeyError):
                prior_policy = None
            try:
                desired, policy = fetch_settings(root, credentials["engine_url"], credentials["key"])
            except (Refused, OSError, ValueError, TypeError, KeyError):
                report_action("sync", state, manifest, settings, credentials,
                              prior_policy, "failed")
                raise
            # Never fetch or change software in sync. Keep the prior software
            # rollback generation untouched, and restore config on failure.
            refreshed = dict(state, **life.worker)
            changed = desired != settings or refreshed != state
            original_override = life.base_override(True)
            override = life.combined_override(original_override)
            if override != life.read("override"):
                life.validate_override_delta(life.read("override"), override, True, True)
            try:
                life.transaction({"active/settings.json": canonical(desired), "state": canonical(refreshed),
                                  "ucl": ucl(desired, credentials["key"], manifest, refreshed),
                                  "policy": canonical(policy), "override": override},
                                 True, True, changed or override != life.read("override"))
            except (Refused, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                if not os.path.lexists(life.journal):
                    report_action("sync", state, manifest, settings, credentials,
                                  prior_policy, "failed")
                raise
            report_action("sync", refreshed, manifest, desired, credentials, policy, "success")
            print("Administrative configuration and policy synchronized; SMTP unverified")
            return 0
        require(args.action in ("install", "update", "repair"), "Unsupported lifecycle action")
        if args.action == "update":
            require(active, "Install the adapter before updating")
        bootstrap = any((args.engine_url, args.registration_token_stdin, args.registration_token_prompt, args.key_stdin, args.commit, args.channel, args.engine_version, args.script_sha256))
        if bootstrap or credentials is None:
            credentials = bootstrap_credentials(script, args, credentials)
        engine, key = credentials["engine_url"], credentials["key"]
        target = retrieve_manifest(endpoint(engine), key)
        if bootstrap:
            require((target["source_commit"], target["channel"], target["engine_version"]) ==
                    (args.commit, args.channel, args.engine_version), "Engine target changed; regenerate bootstrap command")
            require(target["files"][-1]["sha256"] == args.script_sha256, "Bootstrap differs from Engine manifest")
        require(target["installable"], "Engine manifest is not installable; runtime integration pending")
        if manifest is not None:
            require(target["channel"] == manifest["channel"], "Release channel differs; automatic switch refused")
        desired, policy = fetch_settings(root, engine, key)
        repairing = args.action == "repair"
        same = not repairing and manifest is not None and manifest["content_sha256"] == target["content_sha256"]
        if same:
            files = life.files("active")
            target = manifest
            if args.action == "update" and active and not life.stock_reference_metadata:
                # A no-op update still proves the installed controller, and
                # must not turn a deferred preflight into an implicit bypass.
                life.verify_live(life.config(True), True)
        else:
            with tempfile.TemporaryDirectory(prefix=".osw-stage-", dir=root) as temporary:
                directory = Path(temporary)
                harden_osw_directory(directory, 0o700)
                download(target, directory)
                check_generation(directory, target)
                files = {logical: regular(directory / asset)
                         for logical, asset in zip(FILES, ASSETS)}
        if state is None:
            require(life.read("script") in (None, files[SCRIPT]), "Untracked root management script; no overwrite")
        changes = life.generation("active", target, desired, files)
        if active and not same and previous_verified and (not repairing or manifest["content_sha256"] != target["content_sha256"]):
            changes.update(life.generation("rollback", manifest, settings, life.files("active")))
        import secrets
        # Snapshot the current worker version into the candidate state. For an
        # update this state is committed only after candidate activation has
        # passed runtime qualification, so the stored version follows the
        # successfully qualified Rspamd runtime.
        installed = {"schema": 2, "active": True, "installation_id": state["installation_id"] if state else secrets.token_hex(16), **life.worker}
        original_override = life.base_override(active)
        override = life.combined_override(original_override)
        if override != life.read("override"):
            life.validate_override_delta(life.read("override"), override, active, True)
        changes.update({"ignore": IGNORE, "credentials": canonical(credentials), "state": canonical(installed),
                        "script": files[SCRIPT], "ucl": ucl(desired, key, target, installed), "override": override,
                        "reference": life.reference(active) + REF, "policy": canonical(policy)})
        # Restoring the include changes the effective runtime even for an
        # identical software generation. Activation must qualify it in full.
        recreate = (repairing or not active or not same or desired != settings
                    or installed != state or life.stock_reference_metadata is not None)
        life.transaction(changes, active, True, recreate)
        report_action(args.action, installed, target, desired, credentials, policy, "success")
        print("Adapter repaired; SMTP unverified" if repairing else "Adapter configuration applied; SMTP unverified")
        return 0

if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1], sys.argv[2:]))
    except (Refused, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, subprocess.SubprocessError) as error:
        # Never reflect raw network bodies, environment variables or credentials.
        print("OpenSigWeave: " + (str(error) if isinstance(error, Refused) else "Operation failed; no success claimed"), file=sys.stderr)
        debug_output = _compose_debug_output()
        if debug_output:
            print(debug_output, file=sys.stderr, end="")
        sys.exit(4)
PY
