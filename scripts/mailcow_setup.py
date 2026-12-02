#!/usr/bin/env python3
"""Root-operated, agentless Mailcow adapter setup.

Run from the Mailcow Compose checkout. Only a pinned, SHA-256-verified source
directory is accepted by the UI-generated bootstrap. This tool manages only
its named Rspamd files and a delimited section in rspamd.conf.local.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

FILES = {
    "rspamd/opensigweave.lua": "plugins.d/opensigweave.lua",
    "rspamd/opensigweave_mime.lua": "lua/opensigweave_mime.lua",
    "rspamd/opensigweave_cid.lua": "lua/opensigweave_cid.lua",
    "rspamd/opensigweave_domain_policy.lua": "lua/opensigweave_domain_policy.lua",
}
BEGIN = "# BEGIN OpenSigWeave managed Mailcow adapter"
END = "# END OpenSigWeave managed Mailcow adapter"
RUNTIME = Path("/usr/local/lib/opensigweave-mailcow")
SECRET = Path("/etc/opensigweave-mailcow/engine.key")
RECEIPT_SECRET = Path("/etc/opensigweave-mailcow/submission-receipt.key")
STATE = Path("/etc/opensigweave-mailcow/install-state.json")
LEGACY_BACKUP = Path("/etc/opensigweave-mailcow/legacy-backup.json")
SERVICE = Path("/etc/systemd/system/opensigweave-mailcow-policy.service")
TIMER = Path("/etc/systemd/system/opensigweave-mailcow-policy.timer")
POLICY_REL = "local.d/opensigweave-policy/policy.json"
ENGINE_SUFFIX = "/api/v1/engine/signatures/"
MAX_SIZE = 1024 * 1024
COMMIT = re.compile(r"[a-f0-9]{40}\Z")


def digest(data: bytes) -> str:
    """SHA-256 for nonsecret adapter file integrity only."""
    return hashlib.sha256(data).hexdigest()


def run(args: list[str], cwd: Path | None = None) -> None:
    subprocess.run(args, cwd=cwd, check=True)


def checked_regular(path: Path) -> bytes | None:
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(meta.st_mode):
        raise ValueError(f"Refusing non-regular file: {path}")
    if meta.st_size > MAX_SIZE:
        raise ValueError(f"Refusing oversized file: {path}")
    return path.read_bytes()


def protected_bytes(path: Path) -> bytes | None:
    """Read root-only credentials or state; never accept permissive metadata."""
    data = checked_regular(path)
    if data is None:
        return None
    info = path.stat()
    if info.st_mode & 0o077 or (os.geteuid() == 0 and info.st_uid != 0):
        raise ValueError("Protected installer state or credential has unsafe owner/mode")
    return data


def atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".osw-stage-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        # A committed rename must survive a power failure, not only a
        # process crash. fsync the containing directory after the file data.
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def root_only() -> None:
    if os.geteuid() != 0:
        raise ValueError("Run as root using sudo; no Docker socket or network mode changes are needed")


def mailcow_root(value: str) -> Path:
    root = Path(value).resolve(strict=True)
    if not (root / "docker-compose.yml").is_file() and not (root / "compose.yaml").is_file():
        raise ValueError("Run this command from the Mailcow Docker Compose directory")
    rspamd = root / "data/conf/rspamd"
    if not rspamd.is_dir():
        raise ValueError("Mailcow Rspamd configuration directory was not found")
    services = subprocess.run(["docker", "compose", "config", "--services"],
                              cwd=root, capture_output=True, text=True, check=True)
    if "rspamd-mailcow" not in services.stdout.splitlines():
        raise ValueError("Current Compose project has no rspamd-mailcow service")
    return root


def engine_url(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path != ENGINE_SUFFIX
            or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parsed.netloc)):
        raise ValueError("Use the configured HTTPS signature endpoint, with a trusted certificate")
    return value


def load_state() -> dict | None:
    data = protected_bytes(STATE)
    if data is None:
        return None
    value = json.loads(data)
    if (not isinstance(value, dict)
            or not {"root", "revision", "engine_url", "files", "sync_hash"} <= set(value)
            or set(value) - {"root", "revision", "engine_url", "files", "sync_hash",
                             "failure_policy", "adapter_settings", "legacy_backup_sha256",
                             "submission_receipt_url", "submission_bridge_ip",
                             "full_install_id", "full_backup_sha256"}
            or not COMMIT.fullmatch(value["revision"])
            or not isinstance(value["sync_hash"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["sync_hash"])
            or ("failure_policy" in value and value["failure_policy"] not in ("enabled", "disabled"))
            or ("adapter_settings" in value and not valid_adapter_settings(value["adapter_settings"]))
            or ("legacy_backup_sha256" in value and not re.fullmatch(
                r"[a-f0-9]{64}", str(value["legacy_backup_sha256"])))
            or ("full_install_id" in value and not re.fullmatch(
                r"[a-f0-9]{32}", str(value["full_install_id"])))
            or ("full_backup_sha256" in value and not re.fullmatch(
                r"[a-f0-9]{64}", str(value["full_backup_sha256"])))
            or ("submission_receipt_url" in value and not isinstance(
                value["submission_receipt_url"], str))
            or ("submission_bridge_ip" in value and not isinstance(
                value["submission_bridge_ip"], str))
            or not isinstance(value["files"], dict) or set(value["files"]) != set(FILES)
            or not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
                       for v in value["files"].values())):
        raise ValueError("Invalid installer state; manual recovery required")
    return value



def valid_adapter_settings(settings: object) -> bool:
    return (isinstance(settings, dict)
            and set(settings) == {"inline_images", "max_response_size", "timeout"}
            and settings["inline_images"] in ("external", "cid")
            and type(settings["max_response_size"]) is int
            and 1024 <= settings["max_response_size"] <= 8388608
            and type(settings["timeout"]) in (int, float)
            and 0.5 <= settings["timeout"] <= 15.0)


def extract_unmanaged_config(config: str, expected_url: str) -> tuple[str, dict]:
    """Accept only a simple, standalone legacy UCL block; never guess at custom code.

    Unrecognized/nested options refuse migration rather than silently dropping
    settings or accepting a different Engine URL or secret.
    """
    if BEGIN in config or END in config:
        raise ValueError("This is not an unmanaged OpenSigWeave configuration")
    starts = list(re.finditer(r"(?m)^[ \t]*opensigweave[ \t]*\{[ \t]*(?:#.*)?$", config))
    if len(starts) != 1:
        raise ValueError("Expected exactly one standalone unmanaged opensigweave block")
    start = starts[0]
    tail = config[start.end():]
    closing = re.search(r"(?m)^[ \t]*\}[ \t]*;?[ \t]*(?:#.*)?$", tail)
    if not closing:
        raise ValueError("Unmanaged OpenSigWeave block has no standalone closing brace")
    body = tail[:closing.start()]
    if "{" in body or "}" in body:
        raise ValueError("Nested or complex legacy OpenSigWeave configuration requires manual review")
    options: dict[str, object] = {}
    allowed = {"api_url", "engine_api_key", "failure_policy", "inline_images",
               "max_response_size", "timeout"}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        match = re.fullmatch(r"([a-z_][a-z_0-9]*)\s*=\s*(.+?)\s*;\s*(?:#.*)?", stripped)
        if not match or match.group(1) not in allowed or match.group(1) in options:
            raise ValueError("Unexpected, duplicate or unsafe unmanaged OpenSigWeave option")
        try:
            value = json.loads(match.group(2))
        except (ValueError, TypeError):
            raise ValueError("Unsupported unmanaged OpenSigWeave value syntax") from None
        options[match.group(1)] = value
    if options.get("api_url") != expected_url:
        raise ValueError("Unmanaged Engine URL differs from the verified migration target")
    key = options.get("engine_api_key")
    if (not isinstance(key, str) or len(key) < 32 or
            any(ord(c) < 33 or ord(c) > 126 for c in key)):
        raise ValueError("Invalid unmanaged Engine key; inspect locally without sharing it")
    policy = options.get("failure_policy", "disabled")
    if policy not in ("enabled", "disabled"):
        raise ValueError("Unrecognized legacy failure policy; explicit manual review needed")
    settings = {
        "inline_images": options.get("inline_images", "external"),
        "max_response_size": options.get(
            "max_response_size", 6291456 if options.get("inline_images") == "cid" else 65536),
        "timeout": options.get("timeout", 5.0),
    }
    if not valid_adapter_settings(settings):
        raise ValueError("Legacy adapter settings outside supported bounds")
    remaining = config[:start.start()] + tail[closing.end():]
    if re.search(r"(?m)^\s*opensigweave\s*\{", remaining):
        raise ValueError("Duplicate unmanaged OpenSigWeave configuration")
    return remaining.rstrip(), {
        "engine_api_key": key, "failure_policy": policy, "adapter_settings": settings,
    }


def _legacy_archive(root: Path, config: bytes | None) -> bytes:
    """Snapshot only known files to a root-only archive; no arbitrary paths."""
    records = {"rspamd.conf.local": None if config is None else base64.b64encode(config).decode("ascii")}
    for rel in FILES.values():
        raw = checked_regular(root / "data/conf/rspamd" / rel)
        records[rel] = None if raw is None else base64.b64encode(raw).decode("ascii")
    return (json.dumps({"version": 1, "files": records}, sort_keys=True) + "\n").encode()


def _restore_legacy(root: Path, payload: bytes) -> None:
    data = json.loads(payload)
    expected = {"rspamd.conf.local", *FILES.values()}
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("Invalid legacy backup format")
    files = data.get("files")
    if not isinstance(files, dict) or set(files) != expected:
        raise ValueError("Legacy backup path inventory mismatch")
    decoded = {}
    for rel, encoded in files.items():
        if encoded is not None and not isinstance(encoded, str):
            raise ValueError("Invalid legacy backup entry")
        decoded[rel] = None if encoded is None else base64.b64decode(encoded, validate=True)
    for rel, contents in decoded.items():
        destination = root / "data/conf/rspamd" / rel
        if contents is None:
            destination.unlink(missing_ok=True)
        else:
            atomic(destination, contents, 0o600 if rel == "rspamd.conf.local" else 0o644)


def managed_block(url: str, secret: str, failure_policy: str = "enabled",
                  adapter_settings: dict | None = None,
                  submission_receipt_url: str | None = None,
                  submission_receipt_key: str | None = None) -> str:
    if failure_policy not in ("enabled", "disabled"):
        raise ValueError("Failure Policy must be enabled or disabled")
    settings = adapter_settings or {"inline_images": "external",
                                   "max_response_size": 6291456, "timeout": 5.0}
    if not valid_adapter_settings(settings):
        raise ValueError("Invalid adapter settings")
    if (submission_receipt_url is None) != (submission_receipt_key is None):
        raise ValueError("Incomplete independent Submission receipt configuration")
    if submission_receipt_url is not None:
        parsed = urlsplit(submission_receipt_url)
        try:
            address = ipaddress.ip_address(parsed.hostname or "")
        except ValueError as exc:
            raise ValueError("Receipt service requires an explicit private Docker bridge IPv4") from exc
        allowed = tuple(ipaddress.ip_network(cidr) for cidr in
                        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        if (parsed.scheme != "http" or parsed.port != 10044
                or parsed.path != "/receipt" or parsed.query or parsed.fragment
                or parsed.username or parsed.password
                or not isinstance(address, ipaddress.IPv4Address)
                or not any(address in net for net in allowed)
                or not isinstance(submission_receipt_key, str)
                or not 32 <= len(submission_receipt_key) <= 256
                or any(not 33 <= ord(ch) <= 126 for ch in submission_receipt_key)):
            raise ValueError("Invalid isolated submission receipt settings")
    receipt_options = ("" if submission_receipt_url is None else
                       "  submission_receipt_url = " + json.dumps(submission_receipt_url) + ";\n"
                       + "  submission_receipt_key = " + json.dumps(submission_receipt_key) + ";\n")
    # JSON string quoting is valid UCL quoting and cannot inject a new section.
    return (BEGIN + "\n"
            + "opensigweave {\n"
            + "  api_url = " + json.dumps(url) + ";\n"
            + "  engine_api_key = " + json.dumps(secret) + ";\n"
            + "  failure_policy = " + json.dumps(failure_policy) + ";\n"
            + '  domain_policy_file = "/etc/rspamd/local.d/opensigweave-policy/policy.json";\n'
            + "  inline_images = " + json.dumps(settings["inline_images"]) + ";\n"
            + "  max_response_size = " + json.dumps(settings["max_response_size"]) + ";\n"
            + "  timeout = " + json.dumps(settings["timeout"]) + ";\n"
            + receipt_options
            + "}\n" + END)


def split_config(existing: str, state: dict | None, key: str | None = None) -> tuple[str, str | None]:
    nstart, nend = existing.count(BEGIN), existing.count(END)
    if nstart != nend or nstart > 1:
        raise ValueError("Conflicting OpenSigWeave managed block markers; refusing update")
    old = None
    if nstart:
        head, remaining = existing.split(BEGIN, 1)
        body, tail = remaining.split(END, 1)
        old = BEGIN + body + END
        if not state:
            raise ValueError("Existing managed block has no trusted installation state")
        if key is None:
            key = _key()
        # Reconstruct the entire expected block from the root-only key and
        # saved endpoint. No password-derived hash or MAC is ever stored.
        proof_url = state.get("submission_receipt_url")
        proof_key = _receipt_key() if proof_url else None
        if not hmac.compare_digest(old, managed_block(engine_url(state["engine_url"]), key, state.get("failure_policy", "enabled"),
                                             state.get("adapter_settings"), proof_url, proof_key)):
            raise ValueError("Existing managed configuration was changed; refusing to overwrite")
        existing = head + tail
    if re.search(r"(?m)^\s*opensigweave\s*\{", existing):
        raise ValueError("Unmanaged/duplicate OpenSigWeave configuration exists; migrate it manually")
    return existing.rstrip(), old


def _key() -> str:
    previous = protected_bytes(SECRET)
    if previous is not None:
        meta = SECRET.stat()
        if meta.st_mode & 0o077:
            raise ValueError("Engine key file must have mode 0600")
        return previous.decode("utf-8").strip()
    if not sys.stdin.isatty():
        raise ValueError("First installation needs a TTY for masked secret entry")
    value = getpass.getpass("Paste ENGINE_API_KEY (input hidden): ").strip()
    if len(value) < 32 or any(ch.isspace() or ord(ch) < 33 for ch in value):
        raise ValueError("ENGINE_API_KEY must contain at least 32 non-whitespace characters")
    SECRET.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(SECRET, (value + "\n").encode(), 0o600)
    return value


def _receipt_key() -> str:
    data = protected_bytes(RECEIPT_SECRET)
    if data is None:
        raise ValueError("Protected Submission receipt key is missing or unsafe")
    try:
        value = data.decode("ascii").strip()
    except UnicodeError as exc:
        raise ValueError("Invalid Submission receipt key encoding") from exc
    if not 32 <= len(value) <= 256 or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError("Invalid protected Submission receipt key")
    return value


def sync_policy(root: Path, url: str) -> None:
    script = RUNTIME / "sync_domain_policy.py"
    if checked_regular(script) is None:
        raise ValueError("Domain synchronization helper is missing")
    policy_url = url.removesuffix(ENGINE_SUFFIX) + "/api/v1/mail/domain-policy"
    destination = root / "data/conf/rspamd" / POLICY_REL
    run([sys.executable, str(script), "--url", policy_url,
         "--key-file", str(SECRET), "--output", str(destination)])


def _require_legacy_backup(state: dict) -> None:
    if state.get("legacy_backup_sha256"):
        content = protected_bytes(LEGACY_BACKUP)
        if content is None or not hmac.compare_digest(
                digest(content), state["legacy_backup_sha256"]):
            raise ValueError("Legacy recovery backup is missing or modified")


def status(root: Path) -> None:
    state = load_state()
    if not state or state["root"] != str(root):
        raise ValueError("This Mailcow installation has no matching managed state")
    _require_legacy_backup(state)
    for source, rel in FILES.items():
        current = checked_regular(root / "data/conf/rspamd" / rel)
        if current is None or digest(current) != state["files"][source]:
            raise ValueError("Missing or modified Rspamd adapter: " + rel)
    helper = checked_regular(RUNTIME / "sync_domain_policy.py")
    if helper is None or digest(helper) != state["sync_hash"]:
        raise ValueError("Missing or modified synchronization helper")
    conf = (root / "data/conf/rspamd/rspamd.conf.local").read_text()
    split_config(conf, state)
    run([sys.executable, str(RUNTIME / "sync_domain_policy.py"), "--status",
         "--output", str(root / "data/conf/rspamd" / POLICY_REL)])
    print("Configured files, managed block, and local policy validated; SMTP delivery NOT tested")


def prepare(root: Path, source: Path, revision: str, url: str,
            failure_policy: str | None = None, adopt_unmanaged: bool = False) -> None:
    if not COMMIT.fullmatch(revision):
        raise ValueError("A pinned 40-character release revision is required")
    url = engine_url(url)
    policy_was_requested = failure_policy is not None
    previous = load_state()
    if adopt_unmanaged and previous is not None:
        raise ValueError("Unmanaged adoption is only possible before managed installation")
    if failure_policy is None:
        # Legacy managed installations always generated Enabled. A repeat
        # prepare must preserve the saved choice rather than reset Disabled.
        failure_policy = previous.get("failure_policy", "enabled") if previous else "enabled"
    if failure_policy not in ("enabled", "disabled"):
        raise ValueError("Failure Policy must be enabled or disabled")
    if previous and previous["root"] != str(root):
        raise ValueError("Existing installer state refers to another Mailcow installation")
    if previous:
        _require_legacy_backup(previous)
        if previous.get("full_install_id"):
            raise ValueError("Full-stack installation must use the dedicated upgrade path")
    values = {}
    for src in (*FILES, "scripts/sync_domain_policy.py", "scripts/mailcow_setup.py"):
        payload = checked_regular(source / src)
        if payload is None:
            raise ValueError("Missing verified release artifact: " + src)
        values[src] = payload
    conf_path = root / "data/conf/rspamd/rspamd.conf.local"
    raw_conf = checked_regular(conf_path)
    original_conf = raw_conf.decode("utf-8") if raw_conf is not None else ""
    legacy = None
    if adopt_unmanaged:
        rest, legacy = extract_unmanaged_config(original_conf, url)
        if policy_was_requested and failure_policy != legacy["failure_policy"]:
            raise ValueError("Migration cannot silently change the live failure policy")
        failure_policy = legacy["failure_policy"]
        if checked_regular(STATE) is not None or checked_regular(LEGACY_BACKUP) is not None:
            raise ValueError("Existing managed state or legacy backup requires review")
        if checked_regular(SECRET) is not None:
            raise ValueError("Existing managed Engine key conflicts with legacy adoption")
        if checked_regular(root / "data/conf/rspamd" / POLICY_REL) is not None:
            raise ValueError("Existing policy snapshot requires manual review")
        if TIMER.exists() or SERVICE.exists():
            raise ValueError("Existing managed policy units require manual review")
        if RUNTIME.is_symlink() or SECRET.parent.is_symlink():
            raise ValueError("Symlinked OpenSigWeave runtime or secret directory is unsafe")
    else:
        rest, old = split_config(original_conf, previous)
    adapter_settings = legacy["adapter_settings"] if legacy else (
        previous.get("adapter_settings") if previous else None)
    for src, rel in FILES.items():
        target = root / "data/conf/rspamd" / rel
        existing = checked_regular(target)
        if existing is not None and (not previous or digest(existing) != previous["files"][src]):
            if existing != values[src] and not adopt_unmanaged:
                raise ValueError("Unmanaged or locally edited adapter file: " + str(target))
    key = legacy["engine_api_key"] if legacy else _key()
    if len(key) < 32 or "\n" in key or "\r" in key:
        raise ValueError("Invalid saved ENGINE_API_KEY")
    # Explicit adoption preserves the entire legacy configuration and module
    # inventory, so a failed staged deployment can restore those exact bytes.
    legacy_payload = _legacy_archive(root, raw_conf) if legacy else None
    local_sync = RUNTIME / "sync_domain_policy.py"
    existing_sync = checked_regular(local_sync)
    if existing_sync is not None:
        if previous and digest(existing_sync) != previous["sync_hash"]:
            raise ValueError("Locally edited synchronization helper; refusing overwrite")
        if not previous and existing_sync != values["scripts/sync_domain_policy.py"]:
            raise ValueError("Existing, unmanaged synchronization helper")
    if legacy and checked_regular(RUNTIME / "mailcow_setup.py") is not None:
        raise ValueError("Existing installer runtime requires manual review")
    if legacy:
        atomic(LEGACY_BACKUP, legacy_payload, 0o600)
        atomic(SECRET, (key + "\n").encode(), 0o600)
    # Synchronize first and fail closed: do not activate incomplete offline policies.
    try:
        RUNTIME.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic(local_sync, values["scripts/sync_domain_policy.py"], 0o644)
        policy_directory = root / "data/conf/rspamd/local.d/opensigweave-policy"
        if policy_directory.is_symlink():
            raise ValueError("Refusing symlinked Rspamd OpenSigWeave policy directory")
        policy_directory.mkdir(parents=True, exist_ok=True, mode=0o755)
        sync_policy(root, url)
    except Exception:
        if existing_sync is None:
            local_sync.unlink(missing_ok=True)
        else:
            atomic(local_sync, existing_sync, 0o644)
        if legacy:
            (root / "data/conf/rspamd" / POLICY_REL).unlink(missing_ok=True)
            SECRET.unlink(missing_ok=True)
            LEGACY_BACKUP.unlink(missing_ok=True)
        raise
    block = managed_block(url, key, failure_policy, adapter_settings)
    new_config = (rest + "\n\n" if rest else "") + block + "\n"
    if original_conf == new_config and previous and previous["revision"] == revision:
        print("Already prepared at the same revision; configuration left unchanged")
        return
    conf_mode = stat.S_IMODE(conf_path.stat().st_mode) if raw_conf is not None else 0o644
    backup = {str(conf_path): raw_conf}
    for src, rel in FILES.items():
        path = root / "data/conf/rspamd" / rel
        backup[str(path)] = checked_regular(path)
    try:
        for src, rel in FILES.items():
            atomic(root / "data/conf/rspamd" / rel, values[src], 0o644)
        # Config contains the secret: prevent ordinary host users from reading it.
        atomic(conf_path, new_config.encode(), 0o600)
        atomic(RUNTIME / "mailcow_setup.py", values["scripts/mailcow_setup.py"], 0o755)
        next_state = {
            "root": str(root), "revision": revision, "engine_url": url,
            "failure_policy": failure_policy,
            "files": {src: digest(values[src]) for src in FILES},
            "sync_hash": digest(values["scripts/sync_domain_policy.py"]),
        }
        if adapter_settings:
            next_state["adapter_settings"] = adapter_settings
        if legacy:
            next_state["legacy_backup_sha256"] = digest(legacy_payload)
        elif previous and previous.get("legacy_backup_sha256"):
            # Never lose the original manual-install recovery path on upgrade.
            next_state["legacy_backup_sha256"] = previous["legacy_backup_sha256"]
        atomic(STATE, (json.dumps(next_state, sort_keys=True) + "\n").encode(), 0o600)
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
             "rspamadm", "configtest"], root)
    except Exception:
        for path, content in backup.items():
            target = Path(path)
            if content is None:
                target.unlink(missing_ok=True)
            else:
                atomic(target, content, conf_mode if target == conf_path else 0o644)
        if previous is None:
            STATE.unlink(missing_ok=True)
        else:
            atomic(STATE, (json.dumps(previous, sort_keys=True) + "\n").encode(), 0o600)
        if legacy:
            (RUNTIME / "mailcow_setup.py").unlink(missing_ok=True)
            (root / "data/conf/rspamd" / POLICY_REL).unlink(missing_ok=True)
            if existing_sync is None:
                local_sync.unlink(missing_ok=True)
            SECRET.unlink(missing_ok=True)
            LEGACY_BACKUP.unlink(missing_ok=True)
        raise
    print("Prepared and passed rspamadm configtest. Activation is a separate explicit step.")


def activate(root: Path) -> None:
    state = load_state()
    if state and state.get("full_install_id"):
        raise ValueError("Full-stack installation requires activate-full, not the legacy activate action")
    status(root)
    if shutil.which("systemctl") is None or not Path("/run/systemd/system").is_dir():
        raise ValueError("Automatic synchronization requires a systemd timer; configure an equivalent root cron job manually")
    state = load_state()
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", str(root)):
        raise ValueError("Mailcow directory contains unsupported systemd path characters")
    url = state["engine_url"].removesuffix(ENGINE_SUFFIX) + "/api/v1/mail/domain-policy"
    destination = root / "data/conf/rspamd" / POLICY_REL
    service = ("[Unit]\nDescription=OpenSigWeave authenticated domain policy synchronization\n"
               "[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 "
               + str(RUNTIME / "sync_domain_policy.py") + " --url " + url
               + " --key-file " + str(SECRET) + " --output " + str(destination) + "\n"
               "NoNewPrivileges=true\nPrivateTmp=true\n")
    timer = ("[Unit]\nDescription=OpenSigWeave domain policy synchronization timer\n"
             "[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\nPersistent=true\n"
             "[Install]\nWantedBy=timers.target\n")
    for target, content in ((SERVICE, service), (TIMER, timer)):
        old = checked_regular(target)
        if old is not None and b"OpenSigWeave" not in old:
            raise ValueError("Refusing to overwrite an unrelated systemd unit")
        atomic(target, content.encode(), 0o644)
    sync_policy(root, state["engine_url"])
    run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
    # A valid host file alone cannot prove that the running Rspamd container
    # sees the same mounted policy and adapter files.
    run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "sh", "-c",
         "test -r /etc/rspamd/local.d/opensigweave-policy/policy.json && "
         "test -r /etc/rspamd/lua/opensigweave_domain_policy.lua && "
         "test -r /etc/rspamd/plugins.d/opensigweave.lua"], root)
    run(["docker", "compose", "restart", "rspamd-mailcow"], root)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", TIMER.name])
    print("Rspamd restarted; 5-minute domain synchronization enabled.")
    print("Send and inspect a real authenticated SMTP message. HTTP/configtest is NOT SMTP acceptance.")


def rollback(root: Path) -> None:
    state = load_state()
    if state and state.get("full_install_id"):
        raise ValueError("Refusing partial legacy rollback; use rollback-all for the full-stack installation")
    if not state or state["root"] != str(root):
        raise ValueError("No matching managed installation")
    # Rollback also works if a local policy snapshot was damaged.
    for src, rel in FILES.items():
        current = checked_regular(root / "data/conf/rspamd" / rel)
        if current is None or digest(current) != state["files"][src]:
            raise ValueError("Locally modified adapter; refusing rollback: " + rel)
    path = root / "data/conf/rspamd/rspamd.conf.local"
    raw = path.read_text()
    rest, old = split_config(raw, state)
    if not old:
        raise ValueError("Managed block is absent")
    backup_payload = None
    if state.get("legacy_backup_sha256"):
        backup_payload = protected_bytes(LEGACY_BACKUP)
        if backup_payload is None or not hmac.compare_digest(
                digest(backup_payload), state["legacy_backup_sha256"]):
            raise ValueError("Legacy backup missing or modified; refusing destructive rollback")
        old_record = json.loads(backup_payload)["files"]["rspamd.conf.local"]
        if not isinstance(old_record, str):
            raise ValueError("Legacy backup has no original Rspamd configuration")
        previous_config = base64.b64decode(old_record, validate=True).decode("utf-8")
        original_rest, _ = extract_unmanaged_config(previous_config, state["engine_url"])
        if rest != original_rest:
            raise ValueError("Unrelated Rspamd configuration changed after adoption; refusing rollback")
    if TIMER.exists():
        run(["systemctl", "disable", "--now", TIMER.name])
    managed_snapshot = _legacy_archive(root, raw.encode()) if backup_payload is not None else None
    if backup_payload is not None:
        _restore_legacy(root, backup_payload)
    else:
        atomic(path, (rest + "\n").encode(), 0o600)
    try:
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
    except Exception:
        if managed_snapshot is not None:
            _restore_legacy(root, managed_snapshot)
        else:
            atomic(path, raw.encode(), 0o600)
        raise
    run(["docker", "compose", "restart", "rspamd-mailcow"], root)
    if backup_payload is None:
        for src, rel in FILES.items():
            (root / "data/conf/rspamd" / rel).unlink()
    STATE.unlink()
    print("Managed adapter rolled back; restored legacy files where available.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="OpenSigWeave Mailcow integration (run as root)")
    parser.add_argument("action", choices=("prepare", "activate", "status", "sync", "rollback", "prepare-full", "activate-full", "status-full", "update-full", "recover-full", "rollback-all"))
    parser.add_argument("--mailcow-root", default=".")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--bridge-ip", default="", help="Verified private Mailcow Docker bridge IPv4")
    parser.add_argument("--source-sha256", default="",
                        help="Trusted out-of-band digest of the pinned update source manifest")
    parser.add_argument("--revision", default="")
    parser.add_argument("--engine-url", default="")
    parser.add_argument("--adopt-unmanaged", action="store_true",
                        help="Explicitly adopt a single reviewed legacy adapter; root-only backup required")
    parser.add_argument("--failure-policy", choices=("enabled", "disabled"),
                        default=None, help="Desired Mailcow failure policy; omitted preserves existing setting")
    args = parser.parse_args(argv)
    try:
        root_only()
        root = mailcow_root(args.mailcow_root)
        if args.action in ("prepare-full", "activate-full", "status-full", "update-full", "recover-full", "rollback-all"):
            try:
                from . import mailcow_full_stack
            except ImportError:
                import mailcow_full_stack
            mailcow_full_stack.dispatch(args.action, root, source=args.source,
                                        bridge_ip=args.bridge_ip,
                                        revision=args.revision,
                                        source_sha256=args.source_sha256)
        elif args.action == "prepare":
            if args.source is None:
                raise ValueError("--source is required")
            prepare(root, args.source, args.revision, args.engine_url, args.failure_policy,
                    adopt_unmanaged=args.adopt_unmanaged)
        elif args.action == "activate":
            activate(root)
        elif args.action == "status":
            status(root)
        elif args.action == "sync":
            state = load_state()
            if not state or state["root"] != str(root):
                raise ValueError("Mailcow integration not installed")
            sync_policy(root, state["engine_url"])
        else:
            rollback(root)
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError, UnicodeError) as exc:
        print("Mailcow setup failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
