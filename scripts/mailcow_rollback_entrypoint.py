#!/usr/bin/env python3
"""Future short, root-only entry point: sudo /opt/opensigweave/rollback.py.

This is a *guarded launcher*, NOT a complete Mailcow rollback implementation.
The supported installer must not deploy this launcher until a transactional
rollback-all backend, verified manifest and recovery journal are available.
It intentionally FAILS CLOSED against existing Rspamd-only managed installs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

STATE = Path("/etc/opensigweave-mailcow/install-state.json")
MANIFEST = Path("/etc/opensigweave-mailcow/full-rollback-manifest.json")
COMPLETE = Path("/etc/opensigweave-mailcow/full-rollback-completed.json")
BACKEND = Path("/etc/opensigweave-mailcow/recovery-bin/mailcow_setup.py")
FORMAT = "opensigweave-full-rollback-v1"
REQUIRED_COMPONENTS = frozenset({
    "postfix_submission",
    "rspamd",
    "receipt_gate",
    "submission_milter",
    "policy_sync",
    "systemd_units",
    "secrets",
})
MAX_FILE_BYTES = 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
INSTALL_ID = re.compile(r"[a-f0-9]{32}\Z")


class RollbackNotReady(Exception):
    """No mutation may happen when rollout or recovery metadata is incomplete."""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def protected_file(path: Path, *, executable: bool = False) -> bytes:
    """Read root-owned, non-symlinked local state without following symlinks."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or info.st_size > MAX_FILE_BYTES
                    or info.st_size < 1):
                raise RollbackNotReady("Unsafe or empty recovery metadata")
            if not executable and info.st_mode & 0o077:
                raise RollbackNotReady("Recovery metadata must be root-only")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                content = handle.read(MAX_FILE_BYTES + 1)
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        raise RollbackNotReady("Required trusted rollback component unavailable") from exc
    if len(content) > MAX_FILE_BYTES:
        raise RollbackNotReady("Recovery metadata exceeds size limit")
    return content


def unique_json(raw: bytes) -> dict:
    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RollbackNotReady("Duplicate recovery manifest field")
            result[key] = value
        return result

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError) as exc:
        raise RollbackNotReady("Invalid recovery manifest") from exc
    if not isinstance(data, dict):
        raise RollbackNotReady("Unexpected recovery manifest structure")
    return data


def verify_manifest(state_raw: bytes, manifest_raw: bytes, backend_raw: bytes) -> Path:
    state = unique_json(state_raw)
    manifest = unique_json(manifest_raw)
    expected = {"format", "install_id", "mailcow_root", "install_state_sha256",
                "rollback_backend_sha256", "components"}
    if set(manifest) != expected or manifest.get("format") != FORMAT:
        raise RollbackNotReady("Full-stack rollback manifest is not available")
    if (not isinstance(manifest.get("install_id"), str)
            or not INSTALL_ID.fullmatch(manifest["install_id"])):
        raise RollbackNotReady("Missing unique installation identity")
    if (not isinstance(manifest.get("components"), list)
            or len(manifest["components"]) != len(REQUIRED_COMPONENTS)
            or not all(isinstance(item, str) for item in manifest["components"])
            or set(manifest["components"]) != REQUIRED_COMPONENTS):
        raise RollbackNotReady("Full-stack recovery inventory incomplete")
    for key in ("install_state_sha256", "rollback_backend_sha256"):
        if not isinstance(manifest.get(key), str) or not DIGEST.fullmatch(manifest[key]):
            raise RollbackNotReady("Invalid recovery integrity digest")
    if (not hmac.compare_digest(_digest(state_raw), manifest["install_state_sha256"])
            or not hmac.compare_digest(_digest(backend_raw),
                                       manifest["rollback_backend_sha256"])):
        raise RollbackNotReady("Recovery inventory or rollback backend changed")
    root_value = state.get("root")
    if (not isinstance(root_value, str) or not root_value.startswith("/")
            or not isinstance(manifest.get("mailcow_root"), str)
            or manifest["mailcow_root"] != root_value):
        raise RollbackNotReady("Mailcow root is missing or does not match installation state")
    root = Path(root_value)
    try:
        # Never pass a relative or symlinked root into a privileged backend.
        if root.resolve(strict=True) != root:
            raise RollbackNotReady("Mailcow root is not the canonical installation path")
        if not ((root / "docker-compose.yml").is_file()
                or (root / "compose.yaml").is_file()):
            raise RollbackNotReady("Mailcow Compose installation not found")
    except (OSError, RuntimeError) as exc:
        raise RollbackNotReady("Mailcow installation cannot be verified") from exc
    return root


def run() -> int:
    if os.geteuid() != 0:
        raise RollbackNotReady("Run as root: sudo /opt/opensigweave/rollback.py")
    manifest_raw = protected_file(MANIFEST)
    manifest = unique_json(manifest_raw)
    if COMPLETE.exists():
        proof = unique_json(protected_file(COMPLETE))
        if (set(proof) != {"format", "install_id", "manifest_sha256", "result"}
                or proof.get("format") != FORMAT
                or proof.get("install_id") != manifest.get("install_id")
                or proof.get("result") != "completed"
                or proof.get("manifest_sha256") != _digest(manifest_raw)):
            raise RollbackNotReady("Invalid completed rollback evidence")
        print("OpenSigWeave Mailcow rollback previously completed; nothing to change.")
        return 0
    state_raw = protected_file(STATE)
    backend_raw = protected_file(BACKEND, executable=True)
    try:
        root = verify_manifest(state_raw, manifest_raw, backend_raw)
    except RollbackNotReady:
        # A mid-prepare crash or interrupted rollback can show the original
        # Stage-A state. Only the protected snapshot matching that exact state
        # permits continuing without a completed journal.
        from base64 import b64decode
        snapshot_path = Path("/etc/opensigweave-mailcow/full-rollback-before.json")
        journal_path = Path("/etc/opensigweave-mailcow/full-rollback-journal.json")
        original = unique_json(protected_file(snapshot_path))
        if journal_path.exists():
            journal = unique_json(protected_file(journal_path))
            if journal.get("install_id") != manifest.get("install_id"):
                raise RollbackNotReady("Interrupted recovery journal identity mismatch")
        if (original.get("install_id") != manifest.get("install_id")
                or original.get("root") != manifest.get("mailcow_root")
                or _digest(backend_raw) != manifest.get("rollback_backend_sha256")
                or not isinstance(original.get("files"), dict)
                or not isinstance(original["files"].get("installer_state"), dict)):
            raise RollbackNotReady("Interrupted rollback provenance could not be verified")
        try:
            previous_state = b64decode(original["files"]["installer_state"]["data"], validate=True)
        except (ValueError, KeyError) as exc:
            raise RollbackNotReady("Corrupt previous installer state") from exc
        if not hmac.compare_digest(previous_state, state_raw):
            raise RollbackNotReady("Unexpected installer state during interrupted recovery")
        root = Path(original["root"])
        if not root.is_absolute() or root.resolve(strict=True) != root:
            raise RollbackNotReady("Invalid Mailcow installation root")
    # This action intentionally does NOT exist in the old Rspamd-only
    # installer. Do not call its legacy 'rollback' (partial cleanup).
    result = subprocess.run(
        [sys.executable, str(BACKEND), "rollback-all",
         "--mailcow-root", str(root)],
        check=False,
    )
    if result.returncode:
        raise RollbackNotReady("Full-stack backend failed; recovery state retained")
    # The future transactional backend must write this root-only success
    # record ONLY after restoring all components and validating services.
    proof = unique_json(protected_file(COMPLETE))
    if (set(proof) != {"format", "install_id", "manifest_sha256", "result"}
            or proof["format"] != FORMAT
            or proof["install_id"] != unique_json(manifest_raw)["install_id"]
            or proof["result"] != "completed"
            or not isinstance(proof.get("manifest_sha256"), str)
            or not DIGEST.fullmatch(proof["manifest_sha256"])
            or not hmac.compare_digest(proof["manifest_sha256"],
                                       _digest(manifest_raw))):
        raise RollbackNotReady("Rollback did not produce verified completion evidence")
    print("OpenSigWeave Mailcow rollback completed and recorded.")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("Usage: sudo /opt/opensigweave/rollback.py", file=sys.stderr)
        return 2
    try:
        return run()
    except RollbackNotReady as exc:
        print(f"Rollback NOT completed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
