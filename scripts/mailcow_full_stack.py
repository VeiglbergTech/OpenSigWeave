#!/usr/bin/env python3
"""Opt-in, journal-backed host-only Mailcow Submission integration (Issue #14).

This manages an upgrade of a verified Stage-A Mailcow adapter. It does NOT
claim SMTP acceptance testing. Never use on a production host before the
documented real Mailcow staging acceptance.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import time
import subprocess
import sys

try:
    from . import mailcow_setup as setup
    from . import mailcow_recovery as recovery
    from . import mailcow_service_units as service_units
    from . import plan_mailcow_submission_milter as planner
    from . import render_mailcow_submission_master as renderer
    from . import audit_mailcow_submission as audit
    from . import check_mailcow_full_stack_preflight as preflight
    from . import mailcow_rollback_entrypoint as entrypoint
except ImportError:
    import mailcow_setup as setup
    import mailcow_recovery as recovery
    import mailcow_service_units as service_units
    import plan_mailcow_submission_milter as planner
    import render_mailcow_submission_master as renderer
    import audit_mailcow_submission as audit
    import check_mailcow_full_stack_preflight as preflight
    import mailcow_rollback_entrypoint as entrypoint

BASE = Path("/etc/opensigweave-mailcow")
SNAPSHOT = BASE / "full-rollback-before.json"
INSTALLED = BASE / "full-rollback-installed.json"
JOURNAL = BASE / "full-rollback-journal.json"
MANIFEST = entrypoint.MANIFEST
COMPLETE = entrypoint.COMPLETE
LAUNCHER = Path("/opt/opensigweave/rollback.py")
RECOVERY_BIN = BASE / "recovery-bin"
GATE_UNIT = Path("/etc/systemd/system/opensigweave-mailcow-gate.service")
MILTER_UNIT = Path("/etc/systemd/system/opensigweave-mailcow-milter.service")
ASSETS = (
    "mailcow_setup.py",
    "mailcow_full_stack.py",
    "mailcow_recovery.py",
    "mailcow_service_units.py",
    "opensigweave_submission_gate.py",
    "opensigweave_submission_milter.py",
    "opensigweave_receipt_secret.py",
    "plan_mailcow_submission_milter.py",
    "render_mailcow_submission_master.py",
    "audit_mailcow_submission.py",
    "check_mailcow_full_stack_preflight.py",
    "mailcow_rollback_entrypoint.py",
)
UNITS = ("opensigweave-mailcow-gate.service", "opensigweave-mailcow-milter.service")

# The original SNAPSHOT is immutable. These records describe only the currently
# pending transition from one verified, active full-stack generation to another.
UPDATE_BEFORE = BASE / "full-update-before.json"
UPDATE_TARGET = BASE / "full-update-target.json"
UPDATE_PAYLOADS = BASE / "full-update-payloads.json"
UPDATE_INTENT = BASE / "full-update-intent.json"
UPDATE_RECOVERY = BASE / "full-update-recovery-journal.json"
UPDATE_HISTORY = BASE / "full-update-history.json"
UPDATE_FORMAT = "opensigweave-mailcow-full-update-v1"
UPDATE_FILES = (UPDATE_BEFORE, UPDATE_TARGET, UPDATE_PAYLOADS, UPDATE_INTENT,
                UPDATE_RECOVERY)


def _run(*command: str, root: Path | None = None) -> str:
    return subprocess.run(list(command), cwd=root, check=True, text=True,
                          capture_output=True, timeout=60).stdout


def _safe_parents(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Noncanonical managed installation path")
    current = path.parent
    while current != current.parent:
        if current.is_symlink():
            raise ValueError("Symlinked managed installation parent")
        current = current.parent
    if path.is_symlink():
        raise ValueError("Symlinked managed installation file")


def _protected(path: Path) -> bytes:
    _safe_parents(path)
    raw = setup.protected_bytes(path)
    if raw is None:
        raise ValueError("Required protected full-stack recovery record is missing")
    if len(raw) > recovery.LIMIT:
        raise ValueError("Oversized full-stack recovery record")
    return raw


def _private_directory() -> None:
    if BASE.is_symlink():
        raise ValueError("Symlinked recovery directory")
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = BASE.stat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Recovery directory must be owned by root with mode 0700")


def _paths(root: Path) -> dict[str, Path]:
    """The fixed inventory is code, never read from attacker-supplied JSON."""
    base = root / "data/conf/rspamd"
    found = {
        "postfix_submission": root / "data/conf/postfix/master.cf",
        "rspamd_config": base / "rspamd.conf.local",
        "installer_state": setup.STATE,
        "engine_secret": setup.SECRET,
        "receipt_secret": setup.RECEIPT_SECRET,
        "gate_unit": GATE_UNIT,
        "milter_unit": MILTER_UNIT,
    }
    for source, rel in setup.FILES.items():
        found["rspamd_" + source.rsplit("/", 1)[-1]] = base / rel
    found["policy_sync"] = setup.RUNTIME / "sync_domain_policy.py"
    for filename in ASSETS:
        found["runtime_" + filename] = setup.RUNTIME / filename
    for value in found.values():
        _safe_parents(value)
    if len({str(p) for p in found.values()}) != len(found):
        raise ValueError("Duplicate full-stack file destination")
    return found


def _file_bytes(source: Path) -> bytes:
    if source.is_symlink():
        raise ValueError("Symlinked release asset")
    contents = setup.checked_regular(source)
    if contents is None:
        raise ValueError("Missing complete release asset")
    return contents


def _expected(snapshot: bytes, paths: dict[str, Path],
              changed: dict[str, tuple[bytes, int]]) -> bytes:
    """Write all expected file hashes BEFORE modifying any managed file.

    This is essential: a crash mid-install is recoverable using only exact
    original/expected bytes, without trusting a partially written manifest.
    """
    before = recovery.unique_json(snapshot)
    original = before["files"]
    installed = {}
    for key in paths:
        if key in changed:
            data, mode = changed[key]
            installed[key] = {"sha256": recovery.sha(data), "mode": mode,
                              "uid": os.geteuid(), "gid": os.getegid()}
        else:
            old = original[key]
            installed[key] = None if old is None else {
                field: old[field] for field in ("sha256", "mode", "uid", "gid")
            }
    return recovery.encode({
        "format": recovery.FORMAT, "install_id": before["install_id"],
        "root": before["root"], "files": installed,
    })


def _write(path: Path, data: bytes, mode: int = 0o600) -> None:
    _safe_parents(path)
    if path.exists():
        raise ValueError("Protected recovery file already exists; use rollback first")
    setup.atomic(path, data, mode)


def _records(root: Path) -> tuple[dict, bytes, bytes, bytes]:
    state = setup.load_state()
    if not state or state["root"] != str(root) or not state.get("full_install_id"):
        raise ValueError("No matching full-stack installation")
    before, after, manifest_raw = _protected(SNAPSHOT), _protected(INSTALLED), _protected(MANIFEST)
    if not hmac.compare_digest(recovery.sha(before), state["full_backup_sha256"]):
        raise ValueError("Full-stack original snapshot hash mismatch")
    manifest = entrypoint.unique_json(manifest_raw)
    if (manifest.get("install_id") != state["full_install_id"]
            or manifest.get("install_state_sha256") != recovery.sha(_protected(setup.STATE))
            or manifest.get("mailcow_root") != str(root)):
        raise ValueError("Full-stack manifest identity mismatch")
    backend = RECOVERY_BIN / "mailcow_setup.py"
    launcher_source = RECOVERY_BIN / "mailcow_rollback_entrypoint.py"
    for path in (backend, launcher_source, LAUNCHER):
        _safe_parents(path)
    backend_bytes = recovery.regular(backend)
    launcher_bytes = recovery.regular(LAUNCHER)
    expected_launcher = recovery.regular(launcher_source)
    if (backend_bytes is None or launcher_bytes is None or expected_launcher is None
            or recovery.sha(backend_bytes[0]) != manifest.get("rollback_backend_sha256")
            or launcher_bytes[0] != expected_launcher[0]
            or not stat.S_IMODE(launcher_bytes[1].st_mode) & 0o100):
        raise ValueError("Protected one-command rollback backend is missing or modified")
    staged_master = recovery.regular(RECOVERY_BIN / "submission-master.cf")
    expected = recovery.unique_json(after)["files"]["postfix_submission"]
    if (staged_master is None or expected is None
            or recovery.sha(staged_master[0]) != expected["sha256"]
            or expected["mode"] != 0o644):
        raise ValueError("Protected pending Postfix master configuration is missing or modified")
    recovery._validate(recovery.unique_json(before), recovery.unique_json(after), _paths(root))
    return state, before, after, manifest_raw


def _check_systemd() -> None:
    if not Path("/run/systemd/system").is_dir():
        raise ValueError("Full-stack integration requires active systemd")
    _run("systemctl", "--version")


def _validate_bridge(root: Path, ip: str) -> None:
    info = json.loads(_run("ip", "-j", "-4", "address", "show"))
    preflight.bridge_address(ip, info)
    # Check the exact interpreter used in the installed Milter service.
    _run("/usr/bin/python3", "-c", "import Milter")
    common = None
    for service in ("postfix-mailcow", "rspamd-mailcow"):
        ids = _run("docker", "compose", "ps", "-q", service, root=root).splitlines()
        if len(ids) != 1 or not ids[0].isalnum():
            raise ValueError("Mailcow container identity could not be verified")
        raw = _run("docker", "inspect", "--format",
                   "{{json .NetworkSettings.Networks}}", ids[0], root=root)
        networks = json.loads(raw)
        if not isinstance(networks, dict):
            raise ValueError("Mailcow network inspection failed")
        matched = {
            net.get("NetworkID") for net in networks.values()
            if isinstance(net, dict) and net.get("Gateway") == ip
            and isinstance(net.get("NetworkID"), str) and net["NetworkID"]
        }
        if not matched:
            raise ValueError("Bridge address is not the container's Docker gateway")
        common = matched if common is None else common & matched
    if not common:
        raise ValueError("Postfix and Rspamd have no verified shared proof bridge")


def _check_listeners(ip: str, *, attempts: int = 20) -> None:
    """Check all proof TCP endpoints are bound before enabling Postfix.

    Type=simple reports service active before the Python gate has finished
    binding. This is a bounded readiness check, NOT live SMTP acceptance.
    """
    for port in (10043, 10044, 10045):
        ready = False
        for attempt in range(attempts):
            try:
                with socket.create_connection((ip, port), timeout=0.25):
                    ready = True
                    break
            except OSError:
                if attempt + 1 < attempts:
                    time.sleep(0.2)
        if not ready:
            raise ValueError(f"Independent Submission proof listener {port} is not ready")


def _postfix_configuration(root: Path, ip: str) -> str:
    def postconf(switch: str) -> str:
        return _run("docker", "compose", "exec", "-T", "postfix-mailcow",
                    "postconf", switch, root=root)
    plan = planner.proposed_changes(
        postconf("-n"), postconf("-M"), postconf("-P"),
        proof_endpoint=f"inet:{ip}:10045")
    if not plan["ready_for_manual_review"]:
        raise ValueError("Postfix Submission isolation plan has blockers")
    original = _file_bytes(root / "data/conf/postfix/master.cf").decode("utf-8")
    rendered = renderer.render_master_cf(original, plan)
    if rendered == original:
        raise ValueError("Independent Milter configuration is already present")
    return rendered




def _verify_effective_postfix(root: Path, bridge_ip: str) -> None:
    """Fail if the live Postfix view lacks a protected Submission listener.

    Postfix global/inbound settings are checked independently by the planner;
    the receipt Milter must occur last and the failure action must be tempfail
    on every discovered authenticated listener.
    """
    def postconf(switch: str) -> str:
        return _run("docker", "compose", "exec", "-T", "postfix-mailcow",
                    "postconf", switch, root=root)
    result = planner.proposed_changes(
        postconf("-n"), postconf("-M"), postconf("-P"),
        proof_endpoint=f"inet:{bridge_ip}:10045")
    if not result["ready_for_manual_review"]:
        raise ValueError("Effective Postfix port-25/Submission isolation failed")
    changes = result["proposed_service_overrides"]
    if not changes or any(
        item["current_milters"] != item["required_milters"]
        or item["current_milter_default_action"] != "tempfail"
        or item["current_daemon_marker"] != planner.MARKER
        for item in changes
    ):
        raise ValueError("Not all authenticated Submission listeners enforce the Milter")


def _source_bytes(source: Path) -> dict[str, bytes]:
    """Read each update artifact exactly once before integrity verification."""
    if not source.is_dir() or source.is_symlink():
        raise ValueError("Missing or symlinked full-stack update source")
    names = [*(f"scripts/{name}" for name in ASSETS),
             "scripts/sync_domain_policy.py", *setup.FILES]
    contents = {}
    for name in names:
        file = source / name
        if file.parent.is_symlink() or file.is_symlink():
            raise ValueError("Symlinked update source path")
        _safe_parents(file)
        contents[name] = _file_bytes(file)
    return contents


def _source_digest(revision: str, values: dict[str, bytes]) -> str:
    if not setup.COMMIT.fullmatch(revision):
        raise ValueError("A trusted 40-character target commit is required")
    return recovery.sha(recovery.encode({
        "revision": revision,
        "files": {name: recovery.sha(data) for name, data in values.items()},
    }))


def source_hash(source: Path, revision: str) -> str:
    """Candidate source digest; it becomes trusted ONLY via out-of-band pin."""
    return _source_digest(revision, _source_bytes(source))


def _update_payloads(root: Path, source: Path, revision: str,
                     expected_source_sha256: str, state: dict) -> dict[str, tuple[bytes, int]]:
    values = _source_bytes(source)
    if (not isinstance(expected_source_sha256, str)
            or len(expected_source_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in expected_source_sha256)
            or not hmac.compare_digest(_source_digest(revision, values),
                                       expected_source_sha256)):
        raise ValueError("Target release checksum not verified; refusing update")
    if revision == state["revision"]:
        raise ValueError("Target revision is already installed")
    changed = {}
    for name in ASSETS:
        changed["runtime_" + name] = (values["scripts/" + name], 0o755)
    changed["policy_sync"] = (values["scripts/sync_domain_policy.py"], 0o644)
    for name in setup.FILES:
        changed["rspamd_" + name.rsplit("/", 1)[-1]] = (values[name], 0o644)
    # Unit templates are security-critical: a changed template or deployment
    # contract requires a separately reviewed migration. Do not execute code
    # read from a writable source tree while running as root.
    if values["scripts/mailcow_service_units.py"] != _file_bytes(
            setup.RUNTIME / "mailcow_service_units.py"):
        raise ValueError("Incompatible systemd unit template; explicit migration required")
    generated = service_units.units(state["submission_bridge_ip"], root)
    if set(generated) != set(UNITS):
        raise ValueError("Untrusted update service inventory")
    for key, unit in (("gate_unit", UNITS[0]), ("milter_unit", UNITS[1])):
        changed[key] = (generated[unit].encode(), 0o644)
    updated = dict(state)
    updated["revision"] = revision
    updated["files"] = {name: recovery.sha(values[name]) for name in setup.FILES}
    updated["sync_hash"] = recovery.sha(changed["policy_sync"][0])
    changed["installer_state"] = (
        (json.dumps(updated, sort_keys=True) + "\n").encode(), 0o600)
    # Never touch Postfix master.cf, Rspamd settings, domain policy or keys.
    return changed


def _update_intent() -> dict:
    txn = recovery.unique_json(_protected(UPDATE_INTENT))
    expected = {"format", "install_id", "transaction_id", "from_revision",
                "to_revision", "before_sha256", "target_sha256",
                "old_inventory", "old_manifest", "next_manifest", "phase"}
    if (set(txn) != expected or txn["format"] != UPDATE_FORMAT
            or txn["phase"] not in ("working", "committed")
            or not isinstance(txn["install_id"], str)
            or not isinstance(txn["transaction_id"], str)
            or len(txn["transaction_id"]) != 32
            or any(ch not in "0123456789abcdef" for ch in txn["transaction_id"])):
        raise ValueError("Invalid protected full-stack update journal")
    before, target = _protected(UPDATE_BEFORE), _protected(UPDATE_TARGET)
    if (recovery.sha(before) != txn["before_sha256"]
            or recovery.sha(target) != txn["target_sha256"]):
        raise ValueError("Update recovery snapshots are missing or modified")
    for name in ("old_inventory", "old_manifest", "next_manifest"):
        try:
            base64.b64decode(txn[name], validate=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid update evidence") from exc
    original = recovery.unique_json(before)
    next_state = recovery.unique_json(target)
    if (original["install_id"] != txn["install_id"]
            or next_state["install_id"] != txn["install_id"]
            or original["root"] != next_state["root"]):
        raise ValueError("Update installation identity mismatch")
    recovery._validate(original, next_state, _paths(Path(original["root"])))
    return txn


def _transaction_bytes(txn: dict, key: str) -> bytes:
    return base64.b64decode(txn[key], validate=True)


def _append_update_history(txn: dict, outcome: str) -> None:
    if UPDATE_HISTORY.exists():
        history = recovery.unique_json(_protected(UPDATE_HISTORY))
        if (set(history) != {"format", "install_id", "entries"}
                or history["format"] != UPDATE_FORMAT
                or history["install_id"] != txn["install_id"]
                or not isinstance(history["entries"], list)):
            raise ValueError("Damaged full-stack update history")
    else:
        history = {"format": UPDATE_FORMAT, "install_id": txn["install_id"], "entries": []}
    entry = {"transaction_id": txn["transaction_id"],
             "from_revision": txn["from_revision"],
             "to_revision": txn["to_revision"],
             "outcome": outcome,
             "before_sha256": txn["before_sha256"],
             "target_sha256": txn["target_sha256"]}
    matching = [row for row in history["entries"]
                if row.get("transaction_id") == txn["transaction_id"]]
    if matching:
        if matching != [entry]:
            raise ValueError("Conflicting full-stack update history entry")
    else:
        history["entries"].append(entry)
        setup.atomic(UPDATE_HISTORY, recovery.encode(history), 0o600)


def _finish_update(txn: dict, outcome: str) -> None:
    _append_update_history(txn, outcome)
    # Remove intent FIRST after durable success/recovery history. A crash
    # during staging cleanup can then never strand an intent without backups.
    for path in (UPDATE_INTENT, UPDATE_BEFORE, UPDATE_TARGET,
                 UPDATE_PAYLOADS, UPDATE_RECOVERY):
        _safe_parents(path)
        path.unlink(missing_ok=True)


def _update_status(root: Path, *, allow_pending: bool = False) -> None:
    if UPDATE_INTENT.exists() and not allow_pending:
        raise ValueError("Interrupted full-stack update; recover before checking status")
    state, _, after, _ = _records(root)
    paths = _paths(root)
    installed = recovery.unique_json(after)["files"]
    for key, path in paths.items():
        if not recovery._matches(recovery.metadata(path), installed[key]):
            raise ValueError("Installed file drift: " + key)
    for unit in UNITS:
        if _run("systemctl", "is-active", unit).strip() != "active":
            raise ValueError("Independent service not active: " + unit)
    setup.status(root)
    _check_listeners(state["submission_bridge_ip"], attempts=1)
    _verify_effective_postfix(root, state["submission_bridge_ip"])
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "check", root=root)


def recover_update(root: Path, *, for_rollback: bool = False) -> bool:
    """Resume a pending update by reverting to the last working generation.

    Committed transactions with verified files/services only need finalization.
    The original Stage-A snapshot is never consulted as the upgrade backup.
    """
    if not UPDATE_INTENT.exists():
        return False
    txn = _update_intent()
    before = _protected(UPDATE_BEFORE)
    target = _protected(UPDATE_TARGET)
    if recovery.unique_json(before)["root"] != str(root):
        raise ValueError("Update recovery belongs to another Mailcow installation")
    old_inventory = _transaction_bytes(txn, "old_inventory")
    old_manifest = _transaction_bytes(txn, "old_manifest")
    next_manifest = _transaction_bytes(txn, "next_manifest")
    current_inventory = _protected(INSTALLED)
    current_manifest = _protected(MANIFEST)
    if (current_inventory not in (old_inventory, target)
            or current_manifest not in (old_manifest, next_manifest)):
        raise ValueError("Current inventory/manifest drift blocks update recovery")
    if txn["phase"] == "committed" and not for_rollback:
        try:
            if current_inventory != target or current_manifest != next_manifest:
                raise ValueError("Incomplete committed update")
            _update_status(root, allow_pending=True)
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
        else:
            _finish_update(txn, "committed")
            return True
    paths = _paths(root)
    # Confirm that every file is either the pre-update or target version
    # BEFORE touching any service. Unexpected edits remain protected.
    recovery.verify_restore(before, target, paths)
    recovery.restore(before, target, paths, UPDATE_RECOVERY)
    setup.atomic(INSTALLED, old_inventory, 0o600)
    setup.atomic(MANIFEST, old_manifest, 0o600)
    if not for_rollback:
        _run("systemctl", "daemon-reload")
        for unit in UNITS:
            _run("systemctl", "restart", unit)
        _run("docker", "compose", "exec", "-T", "rspamd-mailcow",
             "rspamadm", "configtest", root=root)
        _run("docker", "compose", "restart", "rspamd-mailcow", root=root)
        _run("docker", "compose", "exec", "-T", "postfix-mailcow",
             "postfix", "check", root=root)
        _run("docker", "compose", "exec", "-T", "postfix-mailcow",
             "postfix", "reload", root=root)
        _update_status(root, allow_pending=True)
    # A requested COMPLETE rollback must not depend on these independent
    # services becoming healthy just to restore pre-installation Postfix.
    _finish_update(txn, "recovered_previous")
    return True


def update(root: Path, source: Path, revision: str,
           expected_source_sha256: str) -> None:
    """Fail-closed, root-journaled in-place update with previous-version restore."""
    setup.root_only()
    _check_systemd()
    if UPDATE_INTENT.exists():
        recover_update(root)
        raise ValueError("Interrupted update recovered/finalized; inspect status and retry")
    # Orphaned staging from a crash BEFORE the write-ahead intent is harmless:
    # no managed files or recovery backend were changed.
    _update_status(root)
    for path in UPDATE_FILES:
        if path.exists() or path.is_symlink():
            _protected(path)
            # No intent means live writes were never started, or a previous
            # generation was durably finalized before staging cleanup.
            path.unlink()
    if JOURNAL.exists() or COMPLETE.exists():
        raise ValueError("Original rollback has started or completed; updates are blocked")
    state, before_original, prior_inventory, old_manifest = _records(root)
    if recovery.sha(before_original) != state["full_backup_sha256"]:
        raise ValueError("Original recovery snapshot changed")
    if UPDATE_HISTORY.exists():
        history = recovery.unique_json(_protected(UPDATE_HISTORY))
        if (history.get("format") != UPDATE_FORMAT
                or history.get("install_id") != state["full_install_id"]
                or not isinstance(history.get("entries"), list)):
            raise ValueError("Unsafe update history")
    _validate_bridge(root, state["submission_bridge_ip"])
    changed = _update_payloads(root, source, revision, expected_source_sha256, state)
    paths = _paths(root)
    previous = recovery.capture(paths, install_id=state["full_install_id"], root=root)
    expected = _expected(previous, paths, changed)
    manifest = entrypoint.unique_json(old_manifest)
    manifest["install_state_sha256"] = recovery.sha(changed["installer_state"][0])
    next_manifest = recovery.encode(manifest)
    transaction = {
        "format": UPDATE_FORMAT, "install_id": state["full_install_id"],
        "transaction_id": secrets.token_hex(16),
        "from_revision": state["revision"], "to_revision": revision,
        "before_sha256": recovery.sha(previous),
        "target_sha256": recovery.sha(expected),
        "old_inventory": base64.b64encode(prior_inventory).decode("ascii"),
        "old_manifest": base64.b64encode(old_manifest).decode("ascii"),
        "next_manifest": base64.b64encode(next_manifest).decode("ascii"),
        "phase": "working",
    }
    encoded = {name: {"data": base64.b64encode(value).decode("ascii"), "mode": mode}
               for name, (value, mode) in changed.items()}
    # Complete protected staging AND original-version backup before any
    # runtime file or service is changed.
    _write(UPDATE_BEFORE, previous)
    _write(UPDATE_TARGET, expected)
    _write(UPDATE_PAYLOADS, recovery.encode(encoded))
    _write(UPDATE_INTENT, recovery.encode(transaction))
    try:
        # The installed one-command launcher imports this pinned, root-owned
        # backend. Update its crash-recovery logic before the first live edit.
        # Its mailcow_setup.py entrypoint and manifest-bound SHA stay immutable.
        backend = RECOVERY_BIN / "mailcow_full_stack.py"
        _safe_parents(backend)
        backend_current = _protected(backend)
        if backend_current != changed["runtime_mailcow_full_stack.py"][0]:
            setup.atomic(backend, changed["runtime_mailcow_full_stack.py"][0], 0o600)
        # Upgrade the rollback launcher before any live file changes.
        launcher_bytes = changed["runtime_mailcow_rollback_entrypoint.py"][0]
        setup.atomic(RECOVERY_BIN / "mailcow_rollback_entrypoint.py",
                     launcher_bytes, 0o600)
        setup.atomic(LAUNCHER, launcher_bytes, 0o755)
        # Keep master.cf, both keys and rspamd.conf.local untouched throughout.
        for key, (payload, mode) in changed.items():
            setup.atomic(paths[key], payload, mode)
        for key, path in paths.items():
            if not recovery._matches(recovery.metadata(path),
                                     recovery.unique_json(expected)["files"][key]):
                raise ValueError("Staged update file integrity failed: " + key)
        _run("systemctl", "daemon-reload")
        for unit in UNITS:
            _run("systemctl", "restart", unit)
        _check_listeners(state["submission_bridge_ip"])
        _run("docker", "compose", "exec", "-T", "rspamd-mailcow",
             "rspamadm", "configtest", root=root)
        _run("docker", "compose", "restart", "rspamd-mailcow", root=root)
        _run("docker", "compose", "exec", "-T", "postfix-mailcow",
             "postfix", "check", root=root)
        _run("docker", "compose", "exec", "-T", "postfix-mailcow",
             "postfix", "reload", root=root)
        _verify_effective_postfix(root, state["submission_bridge_ip"])
        setup.atomic(INSTALLED, expected, 0o600)
        setup.atomic(MANIFEST, next_manifest, 0o600)
        _update_status(root, allow_pending=True)
        transaction["phase"] = "committed"
        setup.atomic(UPDATE_INTENT, recovery.encode(transaction), 0o600)
        _finish_update(transaction, "committed")
    except Exception as exc:
        try:
            recover_update(root)
        except Exception as restore_exc:
            raise ValueError(
                "Update failed and previous-version restoration is incomplete; "
                "Submission must remain fail-closed; use recover-full: "
                + str(restore_exc)) from exc
        raise ValueError("Update failed; last working full-stack version restored") from exc
    print("Verified full-stack update committed; original rollback snapshot preserved.")
    print("No real SMTP acceptance or client behavior has been proven.")


def prepare(root: Path, source: Path, bridge_ip: str) -> None:
    """Stage full-stack integration of an already verified Stage-A installation.

    No Postfix reload or service activation happens here. A protected recovery
    inventory is persisted before writing even the first managed file.
    """
    setup.root_only()
    _check_systemd()
    _private_directory()
    if (not source.is_dir() or source.is_symlink()
            or RECOVERY_BIN.exists() or RECOVERY_BIN.is_symlink()
            or any(p.exists() or p.is_symlink() for p in
                   (SNAPSHOT, INSTALLED, MANIFEST, JOURNAL, COMPLETE, LAUNCHER,
                    GATE_UNIT, MILTER_UNIT))):
        raise ValueError("Pre-existing independent integration/recovery artifacts require review")
    state = setup.load_state()
    if not state or state["root"] != str(root) or state.get("full_install_id"):
        raise ValueError("Prepare Stage-A first; full-stack upgrades require a matching legacy state")
    if state.get("failure_policy") != "enabled":
        raise ValueError("Independent strict Submission requires Failure Policy Enabled")
    setup.status(root)
    _validate_bridge(root, bridge_ip)
    changed_master = _postfix_configuration(root, bridge_ip)
    assets = {name: _file_bytes(source / "scripts" / name) for name in ASSETS}
    key = secrets.token_urlsafe(48)
    receipt_url = f"http://{bridge_ip}:10044/receipt"
    conf_path = root / "data/conf/rspamd/rspamd.conf.local"
    raw_conf = _file_bytes(conf_path).decode("utf-8")
    remaining, old = setup.split_config(raw_conf, state)
    if old is None:
        raise ValueError("Stage-A managed Rspamd block missing")
    block = setup.managed_block(state["engine_url"], setup._key(),
                                state.get("failure_policy", "enabled"),
                                state.get("adapter_settings"), receipt_url, key)
    changed_conf = ((remaining + "\n\n") if remaining else "") + block + "\n"
    install_id = secrets.token_hex(16)
    paths = _paths(root)
    before = recovery.capture(paths, install_id=install_id, root=root)
    state_new = dict(state, full_install_id=install_id,
                     full_backup_sha256=recovery.sha(before),
                     submission_bridge_ip=bridge_ip, submission_receipt_url=receipt_url)
    state_raw = (json.dumps(state_new, sort_keys=True) + "\n").encode()
    unit_text = service_units.units(bridge_ip, root)
    changed = {
        "postfix_submission": (changed_master.encode(), 0o644),
        "rspamd_config": (changed_conf.encode(), 0o600),
        "installer_state": (state_raw, 0o600),
        "receipt_secret": ((key + "\n").encode(), 0o600),
        "gate_unit": (unit_text[UNITS[0]].encode(), 0o644),
        "milter_unit": (unit_text[UNITS[1]].encode(), 0o644),
    }
    for filename, payload in assets.items():
        changed["runtime_" + filename] = (payload, 0o755)
    expected = _expected(before, paths, changed)
    manifest = {
        "format": entrypoint.FORMAT,
        "install_id": install_id,
        "mailcow_root": str(root),
        "install_state_sha256": recovery.sha(state_raw),
        "rollback_backend_sha256": recovery.sha(assets["mailcow_setup.py"]),
        "components": sorted(entrypoint.REQUIRED_COMPONENTS),
    }
    # Keep recovery records outside the touched-file inventory so retries are
    # never circular. Both are root-only, exact and persist before changes.
    _write(SNAPSHOT, before)
    _write(INSTALLED, expected)
    if RECOVERY_BIN.exists() or RECOVERY_BIN.is_symlink():
        raise ValueError("Existing recovery backend directory needs manual review")
    RECOVERY_BIN.mkdir(mode=0o700)
    for filename, payload in assets.items():
        _write(RECOVERY_BIN / filename, payload)
    _write(RECOVERY_BIN / "submission-master.cf", changed_master.encode())
    # Write a verified recovery backend, manifest and one-command launcher
    # BEFORE changing even Postfix's on-disk master.cf. A crash at any
    # subsequent write can be recovered with the single short command.
    _write(MANIFEST, recovery.encode(manifest))
    setup.atomic(LAUNCHER, _file_bytes(source / "scripts/mailcow_rollback_entrypoint.py"), 0o755)
    for name, (payload, mode) in changed.items():
        if name != "postfix_submission":
            setup.atomic(paths[name], payload, mode)
    _run("docker", "compose", "exec", "-T", "rspamd-mailcow",
         "rspamadm", "configtest", root=root)
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "check", root=root)
    print("Full-stack files staged with protected recovery; services NOT activated.")
    print("Run activate-full only on an isolated Mailcow test host.")


def activate(root: Path) -> None:
    """Start independent proof services before enabling Postfix enforcement."""
    setup.root_only()
    _check_systemd()
    state, _, _, _ = _records(root)
    _validate_bridge(root, state["submission_bridge_ip"])
    setup.status(root)
    _run("docker", "compose", "exec", "-T", "rspamd-mailcow",
         "rspamadm", "configtest", root=root)
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "check", root=root)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", "--now", UNITS[0])
    _run("systemctl", "enable", "--now", UNITS[1])
    for unit in UNITS:
        if _run("systemctl", "is-active", unit).strip() != "active":
            raise ValueError("Independent Submission service did not become active")
    _check_listeners(state["submission_bridge_ip"])
    # Postfix is altered only after BOTH proof daemons have started. A
    # container restart between prepare-full and activate-full cannot
    # prematurely enable the strict Submission override.
    _run("docker", "compose", "restart", "rspamd-mailcow", root=root)
    before_raw = _protected(SNAPSHOT)
    after_raw = _protected(INSTALLED)
    path = root / "data/conf/postfix/master.cf"
    before_master = recovery.unique_json(before_raw)["files"]["postfix_submission"]
    expected_master = recovery.unique_json(after_raw)["files"]["postfix_submission"]
    current = recovery.metadata(path)
    if not (recovery._matches(current, before_master)
            or recovery._matches(current, expected_master)):
        raise ValueError("Postfix master.cf drift; aborting activation before reload")
    if not recovery._matches(current, expected_master):
        desired = recovery.regular(RECOVERY_BIN / "submission-master.cf")
        if desired is None or recovery.sha(desired[0]) != expected_master["sha256"]:
            raise ValueError("Pending Postfix master.cf failed integrity check")
        setup.atomic(path, desired[0], expected_master["mode"])
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "check", root=root)
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "reload", root=root)
    _verify_effective_postfix(root, state["submission_bridge_ip"])
    print("Independent services active and Submission overrides loaded.")
    print("SMTP 451 and port-25 isolation are NOT proven until live acceptance.")


def status(root: Path) -> None:
    _update_status(root)
    print("Full-stack files and service liveness verified; live SMTP not proven.")


def rollback(root: Path) -> None:
    """Repeatable fail-stop restore. Never calls the partial legacy rollback."""
    setup.root_only()
    _private_directory()
    recover_update(root, for_rollback=True)
    before = _protected(SNAPSHOT)
    after = _protected(INSTALLED)
    manifest_raw = _protected(MANIFEST)
    manifest = entrypoint.unique_json(manifest_raw)
    original = recovery.unique_json(before)
    installed = recovery.unique_json(after)
    if (manifest.get("install_id") != original.get("install_id")
            or manifest.get("mailcow_root") != str(root)
            or installed.get("install_id") != original.get("install_id")
            or original.get("root") != str(root)):
        raise ValueError("Untrusted full-stack rollback identity")
    # Always validate manifest against expected installed state when present.
    state_raw = setup.protected_bytes(setup.STATE)
    if state_raw is not None:
        state = setup.load_state()
        if state and state.get("full_install_id"):
            if (state["full_install_id"] != original["install_id"]
                    or not hmac.compare_digest(state["full_backup_sha256"],
                                               recovery.sha(before))
                    or not hmac.compare_digest(recovery.sha(state_raw),
                                               manifest["install_state_sha256"])):
                raise ValueError("Untrusted recovery state or snapshot")
    paths = _paths(root)
    recovery.verify_restore(before, after, paths)
    # Disable future automatic starts while retaining running Milter processes
    # until Postfix has loaded the original master.cf again. This avoids a
    # fail-open interval; a crash can at worst cause Submission tempfails.
    for unit, file in ((UNITS[0], GATE_UNIT), (UNITS[1], MILTER_UNIT)):
        if file.exists():
            _run("systemctl", "disable", unit)
    recovery.restore(before, after, paths, JOURNAL)
    _run("docker", "compose", "exec", "-T", "rspamd-mailcow",
         "rspamadm", "configtest", root=root)
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "check", root=root)
    _run("docker", "compose", "exec", "-T", "postfix-mailcow",
         "postfix", "reload", root=root)
    _run("docker", "compose", "restart", "rspamd-mailcow", root=root)
    # Stop only after the Postfix reload. Unit files may already have been
    # restored/removed; systemctl stop is allowed to report not-found, but
    # any process still active is a hard rollback failure.
    for unit in reversed(UNITS):
        subprocess.run(["systemctl", "stop", unit], check=False,
                       capture_output=True, timeout=20)
    _run("systemctl", "daemon-reload")
    for unit in UNITS:
        result = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                                check=False, capture_output=True, timeout=10)
        if result.returncode == 0:
            raise ValueError("Independent Milter or gate still active")
    if not COMPLETE.exists():
        _write(COMPLETE, recovery.encode({
        "format": entrypoint.FORMAT, "install_id": original["install_id"],
            "manifest_sha256": recovery.sha(manifest_raw), "result": "completed",
        }))
    print("Full-stack original files restored; Postfix/Rspamd checked and reloaded.")
    print("Root-only recovery backend and short launcher retained for repeatable use.")


def _dispatch_unlocked(action: str, root: Path, *, source: Path | None = None,
                       bridge_ip: str = "", revision: str = "",
                       source_sha256: str = "") -> None:
    if action == "update-full":
        if source is None or not source_sha256:
            raise ValueError("update-full requires --source and trusted --source-sha256")
        update(root, source, revision, source_sha256)
    elif action == "recover-full":
        if not recover_update(root):
            raise ValueError("No interrupted full-stack update to recover")
    elif action == "prepare-full":
        if source is None or not bridge_ip:
            raise ValueError("prepare-full requires --source and --bridge-ip")
        prepare(root, source, bridge_ip)
    elif action == "activate-full":
        activate(root)
    elif action == "status-full":
        status(root)
    elif action == "rollback-all":
        rollback(root)
    else:
        raise ValueError("Unsupported full-stack action")


def dispatch(action: str, root: Path, *, source: Path | None = None,
             bridge_ip: str = "", revision: str = "",
             source_sha256: str = "") -> None:
    """Root-owned non-blocking host lock prevents parallel install/rollback."""
    setup.root_only()
    _private_directory()
    lock_path = BASE / "operation.lock"
    _safe_parents(lock_path)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or stat.S_IMODE(meta.st_mode) != 0o600):
            raise ValueError("Unsafe full-stack transaction lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("Another Mailcow integration operation is active") from exc
        _dispatch_unlocked(action, root, source=source, bridge_ip=bridge_ip,
                           revision=revision, source_sha256=source_sha256)
    finally:
        os.close(fd)
