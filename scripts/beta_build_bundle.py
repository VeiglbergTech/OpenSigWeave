"""Deterministic, minimal Beta Docker build context.

This is a release-engineering primitive, NOT a network installer. Archive
verification requires an independently approved immutable SHA-256 digest and
exact Git revision. No live deployment changes happen here.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

FORMAT = "opensigweave-beta-build-v1"
MANIFEST = ".opensigweave-beta-build.json"
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ROOT_FILES = frozenset({
    ".dockerignore", "deploy/.env.example", "Dockerfile", "LICENSE",
    "deploy/requirements.txt", "deploy/alembic.ini",
    "src/main.py", "src/models.py", "src/database.py", "src/auth_config.py",
})
DIRECTORIES = frozenset({
    "adapters", "branding", "core", "identity", "migrations",
    "scripts", "src", "static", "templates",
})
# The existing Dockerfile excludes these retired, host-only migration tools.
EXCLUDED = frozenset({
    "branding/banner.png", "branding/favicon.ico",
    "scripts/adapter_bootstrap.py", "scripts/adapter_distribution.py",
    "scripts/adapter_lock.py", "scripts/adapter_publisher.py",
    "scripts/adapter_trust.py", "scripts/mailcow_lifecycle.py",
    "scripts/mailcow_policy_mount.py", "scripts/mailcow_setup.py",
    "scripts/osw_adapter.py", "scripts/sync_domain_policy.py",
    "scripts/check_mailcow_modules.py", "scripts/mailcow_acl_trust.py",
    "scripts/mailcow_compose_snapshot.py", "scripts/mailcow_rspamd_runtime.py",
    "scripts/phase07_mailcow_preflight.py",
    "scripts/adapter_publisher.json", "core/adapter_bootstrap_settings.py",
    "scripts/adapter_bootstrap_command.py", "scripts/adapter_package.py",
    "adapters/mailcow/mailcow_acl_trust.py",
    "adapters/mailcow/mailcow_compose_snapshot.py",
    "adapters/mailcow/mailcow_lifecycle.py",
    "adapters/mailcow/mailcow_policy_mount.py",
    "adapters/mailcow/mailcow_rspamd_runtime.py",
    "adapters/mailcow/mailcow_setup.py",
    "adapters/mailcow/phase07_mailcow_preflight.py",
    "adapters/mailcow/check_mailcow_modules.py",
    "adapters/mailcow/sync_domain_policy.py",
})
# Payload is source only, not credentials, databases, Git history or test data.
MAX_FILES = 400
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 80 * 1024 * 1024
MAX_ARCHIVE_BYTES = 40 * 1024 * 1024


class BundleError(ValueError):
    pass


def _allowed(path: str) -> bool:
    if path == MANIFEST or path in EXCLUDED or not path or "\\" in path:
        return False
    if PurePosixPath(path).is_absolute() or any(
        part in ("", ".", "..") for part in path.split("/")
    ):
        return False
    if path in ROOT_FILES:
        return True
    parts = path.split("/")
    return len(parts) > 1 and parts[0] in DIRECTORIES and not any(
        part.startswith(".") or part in ("__pycache__", "node_modules") for part in parts[1:]
    ) and not path.endswith((".pyc", ".pyo", ".age", ".db", ".dump", ".tar.gz"))


def _source_bytes(root: Path, name: str) -> bytes:
    if not _allowed(name):
        raise BundleError("Unexpected Beta build-context file")
    path = root / name
    for parent in path.parents:
        if parent == root:
            break
        if parent.is_symlink():
            raise BundleError("Symlinked build-context parent")
    if path.is_symlink() or not path.is_file():
        raise BundleError("Missing or symlinked build-context file")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
        raise BundleError("Invalid source file type or size")
    # Open with O_NOFOLLOW; reject a concurrent symlink replacement.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise BundleError("Unsafe build-context source")
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES or len(data) != info.st_size:
        raise BundleError("Build-context source changed while reading")
    return data


def build(root: Path, revision: str, output: Path, tracked: list[str]) -> str:
    """Create reproducible gzip+tar for one exact, already verified Git checkout."""
    if not COMMIT.fullmatch(revision):
        raise BundleError("An exact 40-character commit SHA is mandatory")
    if output.exists() or output.is_symlink():
        raise BundleError("Refusing to overwrite an existing archive")
    if root.is_symlink() or not root.is_dir():
        raise BundleError("Unsafe source directory")
    names = sorted({path for path in tracked if _allowed(path)})
    if len(names) != len([p for p in tracked if _allowed(p)]):
        raise BundleError("Duplicate tracked build-context entry")
    if not ROOT_FILES.issubset(names) or not any(p.startswith("migrations/versions/") for p in names):
        raise BundleError("Missing mandatory runtime, Docker or Alembic inputs")
    if not any(p == "branding/logo.svg" for p in names):
        raise BundleError("Missing required branding/logo.svg Docker COPY source")
    if len(names) > MAX_FILES:
        raise BundleError("Unexpectedly large build-context inventory")
    contents: dict[str, bytes] = {}
    manifest = {"format": FORMAT, "revision": revision, "files": {}}
    total = 0
    for name in names:
        raw = _source_bytes(root, name)
        total += len(raw)
        if total > MAX_EXPANDED_BYTES:
            raise BundleError("Build context exceeds the expanded size limit")
        contents[name] = raw
        manifest["files"][name] = hashlib.sha256(raw).hexdigest()
    contents[MANIFEST] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with output.open("xb") as stream:
            with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for name, raw in sorted(contents.items()):
                        item = tarfile.TarInfo(name)
                        item.size, item.mtime = len(raw), 0
                        item.uid = item.gid = 0
                        item.uname = item.gname = ""
                        # Source inside the image must be readable by the runtime UID.
                        item.mode = 0o600 if name == MANIFEST else (
                            0o755 if name in ("scripts/osw-adapter.sh", "adapters/mailcow/osw-adapter.sh") else 0o644
                        )
                        archive.addfile(item, io.BytesIO(raw))
        if output.stat().st_size > MAX_ARCHIVE_BYTES:
            raise BundleError("Compressed build context exceeds the size limit")
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return hashlib.sha256(output.read_bytes()).hexdigest()


def tracked_checkout(root: Path, expected_sha: str) -> list[str]:
    """Inventory committed paths, never stage untracked host files or credentials."""
    if not COMMIT.fullmatch(expected_sha):
        raise BundleError("Invalid source commit")
    for args in (["rev-parse", "--verify", "HEAD"], ["diff", "--quiet", "HEAD", "--"]):
        result = subprocess.run(
            ["git", *args], cwd=root, capture_output=True, check=False, timeout=30
        )
        if result.returncode:
            raise BundleError("Beta source is not an immutable, clean Git checkout")
        if args[0] == "rev-parse" and result.stdout.decode().strip() != expected_sha:
            raise BundleError("Requested Beta commit differs from checked-out source")
    result = subprocess.run(
        ["git", "ls-files", "-z", "--cached"], cwd=root,
        capture_output=True, check=False, timeout=30
    )
    if result.returncode:
        raise BundleError("Cannot inventory committed build-context files")
    return [p.decode("utf-8", "strict") for p in result.stdout.split(b"\0") if p]


def verify_and_stage(archive_path: Path, digest: str, revision: str, destination: Path) -> dict:
    """Verify an externally approved digest and exact revision before staging.

    No Docker, Git, network or installation modification. The destination must
    not already exist. Extracted source is private and is *not* automatically
    trusted for running the production installer.
    """
    if not DIGEST.fullmatch(digest) or not COMMIT.fullmatch(revision):
        raise BundleError("Verified SHA-256 digest and exact source revision are required")
    if archive_path.is_symlink() or not archive_path.is_file():
        raise BundleError("Untrusted Beta build archive")
    size = archive_path.stat().st_size
    if not 0 < size <= MAX_ARCHIVE_BYTES:
        raise BundleError("Invalid Beta build archive size")
    raw_archive = archive_path.read_bytes()
    if hashlib.sha256(raw_archive).hexdigest() != digest:
        raise BundleError("Beta archive does not match the independently approved SHA-256")
    if destination.exists() or destination.is_symlink():
        raise BundleError("Refusing an existing Beta build destination")
    parent = destination.parent
    if parent.is_symlink() or not parent.is_dir() or stat.S_IMODE(parent.stat().st_mode) & 0o077:
        raise BundleError("Beta build staging parent must exist and be private (0700)")
    # Stream tar headers and payloads so even a validly checksummed,
    # attacker-controlled gzip bomb cannot force unbounded decompression
    # through tarfile.getmembers()/random-access seeking.
    entries: dict[str, bytes] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r|gz") as archive:
        for member in archive:
            name = member.name
            if (name in entries or not (name == MANIFEST or _allowed(name))
                    or not member.isfile() or not 0 <= member.size <= MAX_FILE_BYTES):
                raise BundleError("Unexpected, duplicate or unsafe Beta build archive entry")
            total += member.size
            if total > MAX_EXPANDED_BYTES or len(entries) >= MAX_FILES + 1:
                raise BundleError("Beta build archive exceeds extraction limits")
            if name == MANIFEST and member.size > 200 * 1024:
                raise BundleError("Oversized Beta build manifest")
            source = archive.extractfile(member)
            if source is None:
                raise BundleError("Missing Beta source content")
            payload = source.read(member.size + 1)
            if len(payload) != member.size:
                raise BundleError("Unexpected Beta source file length")
            entries[name] = payload
    if MANIFEST not in entries:
        raise BundleError("Missing Beta build manifest")
    try:
        manifest = json.loads(entries[MANIFEST])
    except (ValueError, UnicodeError) as exc:
        raise BundleError("Corrupt Beta build manifest") from exc
    hashes = manifest.get("files") if isinstance(manifest, dict) else None
    if (not isinstance(manifest, dict) or manifest.get("format") != FORMAT
            or manifest.get("revision") != revision or not isinstance(hashes, dict)
            or set(hashes) != set(entries) - {MANIFEST}
            or not ROOT_FILES.issubset(hashes)
            or "branding/logo.svg" not in hashes
            or not any(p.startswith("migrations/versions/") for p in hashes)
            or any(not isinstance(value, str) or not DIGEST.fullmatch(value)
                   for value in hashes.values())):
        raise BundleError("Unexpected Beta build manifest content or revision")
    for name in hashes:
        if hashlib.sha256(entries[name]).hexdigest() != hashes[name]:
            raise BundleError("Beta source file digest mismatch")
    staging = Path(tempfile.mkdtemp(prefix=".osw-beta-stage-", dir=parent))
    try:
        for name in sorted(hashes):
            dest = staging / name
            dest.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
            # The private staging root stays 0700. Docker copies child modes,
            # including intermediate directories created under a host umask.
            for directory in dest.parents:
                if directory == staging:
                    break
                directory.chmod(0o755)
            with dest.open("xb") as stream:
                stream.write(entries[name])
            dest.chmod(0o755 if name in ("scripts/osw-adapter.sh", "adapters/mailcow/osw-adapter.sh") else 0o644)
        manifest_dst = staging / MANIFEST
        with manifest_dst.open("xb") as stream:
            stream.write(json.dumps(manifest, sort_keys=True, indent=2).encode())
        manifest_dst.chmod(0o600)
        if destination.exists() or destination.is_symlink():
            raise BundleError("Beta staging destination became occupied")
        os.rename(staging, destination)
    except BaseException:
        shutil.rmtree(staging)
        raise
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify an exact Beta source package")
    sub = parser.add_subparsers(dest="action", required=True)
    build_cmd = sub.add_parser("build")
    build_cmd.add_argument("--revision", required=True)
    build_cmd.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    build_cmd.add_argument("--output", type=Path, required=True)
    verify = sub.add_parser("stage")
    verify.add_argument("--archive", required=True, type=Path)
    verify.add_argument("--sha256", required=True)
    verify.add_argument("--revision", required=True)
    verify.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.action == "build":
        approved = tracked_checkout(args.root, args.revision)
        digest = build(args.root, args.revision, args.output, approved)
        print("Verified build archive SHA-256: " + digest)
    else:
        verify_and_stage(args.archive, args.sha256, args.revision, args.destination)
        print("Verified exact-revision build source staged at " + str(args.destination))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
