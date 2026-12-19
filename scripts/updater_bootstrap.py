"""Activate a verified updater toolchain before deployment admission.

New code is assembled beside the deployment, never over the installed Git
checkout or Stable bundle. Activation changes only a private code-root pointer
in the child process, preserving HEAD, release manifests and deployment data.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile

try:
    from scripts import deploy_common as host
except ImportError:
    import deploy_common as host

MARKER = "OSW_UPDATER_BOOTSTRAP_TARGET"
ACTIVE_NAME = "updater-bootstrap-active.json"
TOOLCHAINS = "updater-toolchains"
FILES = (
    "osw.sh", "update.sh", "install.sh", "generate_config.sh",
    "scripts/config_manager.py", "scripts/deploy_common.py",
    "scripts/install_manager.py", "scripts/native_ports.py",
    "scripts/lifecycle_metadata.py", "scripts/lifecycle_compose.py",
    "scripts/lifecycle_journal.py", "scripts/lifecycle_legacy.py",
    "scripts/lifecycle_cleanup.py", "scripts/osw_lifecycle.py",
    "scripts/update_manager.py", "scripts/release_bundle.py",
    "scripts/release_target.py", "scripts/updater_bootstrap.py",
)
SHA = re.compile(r"[a-f0-9]{40}")
HEX = re.compile(r"[a-f0-9]{64}")


def _state_dir(root: Path) -> Path:
    state = root / ".opensigweave"
    if state.is_symlink():
        raise host.DeploymentError("Unsafe updater bootstrap state directory", 4)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = state.stat()
    if info.st_mode & 0o077 or info.st_uid != os.geteuid():
        raise host.DeploymentError("Updater bootstrap state directory must be private and owner-controlled", 4)
    return state


def _safe_path(root: Path, rel: str, *, must_exist: bool = True) -> Path:
    parsed = PurePosixPath(rel)
    if parsed.is_absolute() or not parsed.parts or any(part in ("", ".", "..") for part in parsed.parts):
        raise host.DeploymentError("Unsafe updater path", 4)
    path = root
    for part in parsed.parts[:-1]:
        path = path / part
        if path.is_symlink():
            raise host.DeploymentError("Symlinked updater directory", 4)
    path = root.joinpath(*parsed.parts)
    if path.is_symlink() or (must_exist and not path.is_file()):
        raise host.DeploymentError("Missing or unsafe updater file: " + rel, 4)
    return path


def _atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
    fd, name = tempfile.mkstemp(prefix=".updater-", dir=path.parent)
    temporary = Path(name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink():
            raise host.DeploymentError("Unsafe updater activation destination", 4)
        os.replace(temporary, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        temporary.unlink(missing_ok=True)


def _git_bytes(root: Path, *args: str) -> bytes:
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    if result.returncode:
        raise host.DeploymentError("Cannot verify updater source from approved Git history", 4)
    return result.stdout


def _verified_git_file(root: Path, target: str, rel: str) -> bytes:
    raw = _git_bytes(root, "show", f"{target}:{rel}")
    blob = host.git("rev-parse", f"{target}:{rel}")
    actual = subprocess.run(["git", "hash-object", "--stdin"], cwd=root,
                            input=raw, capture_output=True, check=False)
    if actual.returncode or actual.stdout.decode("ascii", "ignore").strip() != blob:
        raise host.DeploymentError("Updater source blob differs from verified channel commit", 4)
    return raw


def _load_active(root: Path) -> dict | None:
    state = _state_dir(root)
    path = state / ACTIVE_NAME
    if path.is_symlink():
        raise host.DeploymentError("Updater activation record is unsafe; updates blocked", 8)
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise host.DeploymentError("Updater activation record is corrupt; updates blocked", 8) from exc
    if (not isinstance(record, dict) or record.get("format") != "osw-updater-active-v1"
            or record.get("channel") not in ("beta", "main")
            or not SHA.fullmatch(str(record.get("target", "")))
            or not SHA.fullmatch(str(record.get("base", "")))
            or not isinstance(record.get("files"), list)
            or any(not isinstance(item, str) or item not in FILES for item in record["files"])
            or len(record["files"]) != len(set(record["files"]))):
        raise host.DeploymentError("Updater activation record is invalid; updates blocked", 8)
    return record


def _verify_toolchain(root: Path, record: dict) -> Path:
    tool_root = _state_dir(root) / TOOLCHAINS / record["target"]
    manifest_path = tool_root / ".osw-updater-manifest.json"
    if tool_root.is_symlink() or manifest_path.is_symlink() or not manifest_path.is_file():
        raise host.DeploymentError("Verified updater toolchain is missing; updates blocked", 8)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise host.DeploymentError("Updater toolchain manifest is corrupt; updates blocked", 8) from exc
    if (not isinstance(manifest, dict) or manifest.get("format") != "osw-updater-toolchain-v1"
            or manifest.get("channel") != record["channel"]
            or manifest.get("target") != record["target"]
            or not isinstance(manifest.get("files"), dict)
            or set(manifest["files"]) != set(record["files"])):
        raise host.DeploymentError("Updater toolchain manifest does not match activation record", 8)
    for rel, expected in manifest["files"].items():
        if rel not in FILES or not isinstance(expected, str) or not HEX.fullmatch(expected):
            raise host.DeploymentError("Updater toolchain manifest entry is invalid", 8)
        path = _safe_path(tool_root, rel)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise host.DeploymentError("Verified updater toolchain changed after staging", 8)
    if not (tool_root / "scripts" / "osw_lifecycle.py").is_file():
        raise host.DeploymentError("Updater lifecycle entrypoint is missing", 8)
    return tool_root


def _remove_active(root: Path, tool_root: Path) -> None:
    state = root / ".opensigweave"
    path = state / ACTIVE_NAME
    if path.is_symlink():
        raise host.DeploymentError("Updater activation record is unsafe; updates blocked", 8)
    path.unlink(missing_ok=True)
    dfd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    shutil.rmtree(tool_root)


def _stage(root: Path, channel: str, base: str, target: str,
           staged: dict[str, bytes]) -> dict:
    """Prepare and verify a complete toolchain, then atomically activate it."""
    state = _state_dir(root)
    toolchains = state / TOOLCHAINS
    if toolchains.is_symlink():
        raise host.DeploymentError("Unsafe updater toolchain directory", 4)
    toolchains.mkdir(mode=0o700, exist_ok=True)
    if toolchains.stat().st_mode & 0o077 or toolchains.stat().st_uid != os.geteuid():
        raise host.DeploymentError("Updater toolchain directory must be private", 4)
    final = toolchains / target
    if final.exists() or final.is_symlink():
        if final.is_symlink() or not final.is_dir() or final.stat().st_uid != os.geteuid():
            raise host.DeploymentError("Unsafe orphaned updater staging path", 8)
        # A crash may occur after the directory rename but before the atomic
        # activation pointer. It is inert, so discard and reconstruct it from
        # the source that this invocation has just reverified.
        shutil.rmtree(final)
    for orphan in toolchains.glob(".staging-*"):
        if orphan.is_symlink() or not orphan.is_dir() or orphan.stat().st_uid != os.geteuid():
            raise host.DeploymentError("Unsafe interrupted updater staging directory", 8)
        shutil.rmtree(orphan)
    temporary = Path(tempfile.mkdtemp(prefix=".staging-", dir=toolchains))
    try:
        hashes = {}
        for rel, content in staged.items():
            if rel not in FILES or not isinstance(content, bytes):
                raise host.DeploymentError("Unapproved updater artifact", 4)
            path = _safe_path(temporary, rel, must_exist=False)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _atomic(path, content, 0o700 if rel.endswith(".sh") else 0o600)
            hashes[rel] = hashlib.sha256(content).hexdigest()
        if "scripts/osw_lifecycle.py" not in hashes or "scripts/deploy_common.py" not in hashes:
            raise host.DeploymentError("Updater toolchain is incomplete", 4)
        manifest = {"format": "osw-updater-toolchain-v1", "channel": channel,
                    "target": target, "files": hashes}
        manifest_path = temporary / ".osw-updater-manifest.json"
        _atomic(manifest_path, json.dumps(manifest, sort_keys=True).encode() + b"\n")
        record = {"format": "osw-updater-active-v1", "channel": channel,
                  "base": base, "target": target, "files": sorted(hashes)}
        # Verify the full staged payload before making it addressable as active.
        _verify = dict(record)
        os.replace(temporary, final)
        dfd = os.open(toolchains, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        _verify_toolchain(root, _verify)
        _atomic(state / ACTIVE_NAME, json.dumps(record, sort_keys=True).encode() + b"\n")
        return record
    except Exception:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)
        # A final toolchain is inert until the activation pointer is replaced.
        if final.exists() and not (state / ACTIVE_NAME).exists():
            shutil.rmtree(final, ignore_errors=True)
        raise


def bootstrap(root: Path, channel: str) -> str | None:
    """Stage current approved updater toolchain; return target for one restart."""
    root = root.resolve()
    marker = os.environ.get(MARKER)
    if marker:
        active = _load_active(root)
        if (not active or active["target"] != marker or active["channel"] != channel):
            raise host.DeploymentError("Updater restart marker has no matching verified activation", 8)
        _verify_toolchain(root, active)
        return None
    active = _load_active(root)
    replace_active = None
    if active:
        if active["channel"] != channel:
            raise host.DeploymentError("Active updater belongs to a different release channel", 8)
        tool_root = _verify_toolchain(root, active)
        # A completed regular update has installed this very revision. The
        # staged toolchain is no longer needed; never move HEAD here.
        completed = False
        if channel == "beta":
            installed = host.current_sha()
            completed = installed == active["target"]
            if not completed and host.git("merge-base", active["target"], installed) == active["target"]:
                # The normal update may have advanced past the bootstrap commit.
                # Retire its overlay only after confirming the installed HEAD
                # is itself on the currently authorized Beta history.
                try:
                    latest = host.remote_sha("beta")
                    completed = host.git("merge-base", installed, latest) == installed
                except host.DeploymentError:
                    completed = False
        else:
            manifest = host._bundle_manifest()
            completed = manifest["revision"] == active["target"]
            if not completed:
                from scripts.release_target import latest_release, release_tag_sha
                latest_tag = latest_release(stable_only=True)
                completed = manifest["revision"] == release_tag_sha(latest_tag)
        if completed:
            if channel == "beta":
                host.pristine()
            _remove_active(root, tool_root)
            active = None
        else:
            replace_active = active

    if channel == "main":
        # Stable authenticity is the published asset digest and immutable
        # release revision, never the moving main branch.
        from scripts.release_target import latest_release, release_tag_sha
        from scripts.release_bundle import fetch_verified_bundle, FILES as STABLE_FILES
        tag = latest_release(stable_only=True)
        target = release_tag_sha(tag)
        base = host._bundle_manifest()["revision"]
        if base == target:
            if replace_active:
                _remove_active(root, _verify_toolchain(root, replace_active))
            return None
        if replace_active and target == replace_active["target"]:
            return target
        state = _state_dir(root)
        with tempfile.TemporaryDirectory(prefix="osw-updater-bootstrap-", dir=state) as tmp:
            staging, manifest = fetch_verified_bundle(tag, Path(tmp))
            if manifest["revision"] != target:
                raise host.DeploymentError("Stable updater artifact provenance mismatch", 4)
            selected = [name for name in STABLE_FILES
                        if name == "osw.sh" or (name.startswith("scripts/") and name in FILES)]
            staged = {name: (staging / name).read_bytes() for name in selected}
    elif channel == "beta":
        host.pristine()
        base = host.current_sha()
        target = host.remote_sha("beta")
        if base == target:
            if replace_active:
                host.pristine()
                _remove_active(root, _verify_toolchain(root, replace_active))
            return None
        host.git("fetch", "--no-tags", "origin",
                 "refs/heads/beta:refs/remotes/origin/beta")
        if host.git("rev-parse", "refs/remotes/origin/beta") != target:
            raise host.DeploymentError("Beta channel head changed during updater verification", 4)
        host.git("cat-file", "-e", target + "^{commit}")
        if host.git("merge-base", base, target) != base:
            raise host.DeploymentError("Updater source is not a fast-forward on the installed Beta channel", 4)
        if replace_active and target == replace_active["target"]:
            return target
        staged = {rel: _verified_git_file(root, target, rel) for rel in FILES}
    else:
        raise host.DeploymentError("Updater bootstrap is limited to Stable bundles or Beta checkouts", 4)
    _stage(root, channel, base, target, staged)
    if replace_active and replace_active["target"] != target:
        stale = root / ".opensigweave" / TOOLCHAINS / replace_active["target"]
        shutil.rmtree(stale, ignore_errors=True)
    return target


def restart_for_bootstrap(target: str, root: Path, argv: list[str]) -> None:
    active = _load_active(root)
    if not active or active["target"] != target:
        raise host.DeploymentError("Verified updater activation is not available", 8)
    tool_root = _verify_toolchain(root, active)
    environment = os.environ.copy()
    environment[MARKER] = target
    environment["OSW_ROOT"] = str(root.resolve())
    environment["OSW_CODE_ROOT"] = str(tool_root)
    inherited = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = str(tool_root) + (os.pathsep + inherited if inherited else "")
    os.execve(sys.executable,
              [sys.executable, str(tool_root / "scripts" / "osw_lifecycle.py"), *argv],
              environment)


def main(argv: list[str] | None = None) -> int:
    """One-time entrypoint for old Beta updaters that cannot import this module."""
    import argparse
    parser = argparse.ArgumentParser(description="Safely bootstrap the channel updater without moving Git HEAD")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--channel", choices=("beta", "main"), required=True)
    parser.add_argument("--run-update", action="store_true",
                        help="Continue in the staged updater with the remaining lifecycle arguments")
    parser.add_argument("lifecycle_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    # In a one-time bootstrap invocation this module may have been extracted
    # into a temporary directory, distinct from the installed deployment.
    previous_root = host.ROOT
    host.ROOT = root
    try:
        with host.exclusive_lock():
            target = bootstrap(root, args.channel)
            if target and args.run_update:
                restart_for_bootstrap(target, root, args.lifecycle_args)
    finally:
        host.ROOT = previous_root
    if target:
        print("Verified updater toolchain staged from the authorized release channel.")
        print("Git HEAD, release files, configuration and application data were not changed.")
    else:
        print("Updater toolchain is already current for this channel.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
