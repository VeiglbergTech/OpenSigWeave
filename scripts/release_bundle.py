"""Small, verifiable Git-free installation bundle for published main releases.

The builder is run on an approved release commit. Normal installation receives
only the allowlisted host-side tooling and Compose configuration. Artifact
authenticity MUST be verified using the sha256 digest from the published GitHub
Release API before executing install.sh; internal manifest hashes protect the
already downloaded install directory from accidental edits.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO_API = "https://api.github.com/repos/VeiglbergTech/OpenSigWeave"
TAG = re.compile(r"20\d\d\.(?:0[1-9]|1[0-2])(?:\.[1-9]\d*)?(?:-sec[1-9]\d*)?$")  # Stable bundles only
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:([a-f0-9]{64})")
FORMAT = "opensigweave-release-bundle-v1"
MANIFEST = ".opensigweave-release.json"
FILES = (
    "osw.sh",
    "install.sh",
    "update.sh",
    "generate_config.sh",
    "compose.yaml",
    "compose.native-https.yaml",
    ".env.example",
    "auth_config.py",
    "scripts/config_manager.py",
    "scripts/deploy_common.py",
    "scripts/install_manager.py",
    "scripts/native_ports.py",
    "scripts/update_manager.py",
    "scripts/release_target.py",
    "scripts/release_bundle.py",
    "scripts/lifecycle_metadata.py",
    "scripts/lifecycle_compose.py",
    "scripts/lifecycle_cleanup.py",
    "scripts/lifecycle_journal.py",
    "scripts/lifecycle_legacy.py",
    "scripts/osw_lifecycle.py",
    "scripts/updater_bootstrap.py",
)
# The bootstrap can run before an installed bundle has been updated. Accept
# the immediately preceding manifest layout while still verifying every file
# and digest it claims; newly built/downloaded bundles use only FILES.
PREVIOUS_FILES = tuple(path for path in FILES if path != "scripts/updater_bootstrap.py")
# Preserve installed archive paths independently of checkout layout.
SOURCE_PATHS = {
    "install.sh": "deploy/legacy/install.sh",
    "update.sh": "deploy/legacy/update.sh",
    ".env.example": "deploy/.env.example",
    "auth_config.py": "src/auth_config.py",
}
MAX_ARCHIVE_BYTES = 3 * 1024 * 1024
MAX_CONTENT_BYTES = 2 * 1024 * 1024
HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}


def asset_name(tag: str) -> str:
    if not TAG.fullmatch(tag):
        raise ValueError("Invalid release bundle version")
    return "opensigweave-" + tag + "-install.tar.gz"


def _file_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parent_paths(path: str) -> tuple[Path, ...]:
    parts = Path(path).parts
    return tuple(Path(*parts[:index]) for index in range(1, len(parts)))


def read_manifest(root: Path) -> dict:
    file = root / MANIFEST
    if file.is_symlink() or not file.is_file():
        raise ValueError("Missing or symlinked release manifest")
    value = json.loads(file.read_text(encoding="utf-8"))
    if (not isinstance(value, dict) or set(value) != {"format", "tag", "revision", "files"}
        or value["format"] != FORMAT or not isinstance(value["tag"], str)
        or not TAG.fullmatch(value["tag"]) or not isinstance(value["revision"], str)
        or not COMMIT.fullmatch(value["revision"])
        or not isinstance(value["files"], dict)
        or set(value["files"]) not in (set(FILES), set(PREVIOUS_FILES))):
        raise ValueError("Invalid release manifest")
    for path, digest in value["files"].items():
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("Invalid release file digest")
        source = root / path
        if any((root / parent).is_symlink() for parent in _parent_paths(path)):
            raise ValueError("Symlinked release package parent: " + path)
        if source.is_symlink() or not source.is_file() or source.stat().st_size > MAX_CONTENT_BYTES:
            raise ValueError("Release file is missing, oversized or symlinked: " + path)
        if _file_hash(source.read_bytes()) != digest:
            raise ValueError("Release package file was modified: " + path)
    return value


def build(root: Path, tag: str, revision: str, output: Path) -> None:
    if not TAG.fullmatch(tag) or not COMMIT.fullmatch(revision):
        raise ValueError("Approved version and 40-character revision required")
    if output.exists():
        raise ValueError("Refusing to overwrite an existing release bundle")
    root = root.resolve()
    data = {}
    manifest = {"format": FORMAT, "tag": tag, "revision": revision, "files": {}}
    for path in FILES:
        relative = SOURCE_PATHS.get(path, path)
        source = root / relative
        if any((root / parent).is_symlink() for parent in _parent_paths(relative)):
            raise ValueError("Symlinked bundle source parent: " + path)
        if source.is_symlink() or not source.is_file():
            raise ValueError("Missing or symlinked bundle source: " + path)
        raw = source.read_bytes()
        if len(raw) > MAX_CONTENT_BYTES:
            raise ValueError("Oversized bundle source: " + path)
        data[path] = raw
        manifest["files"][path] = _file_hash(raw)
    data[MANIFEST] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    # A zero-timestamp gzip header and tar members make repeated builds
    # byte-for-byte identical for the same approved source revision.
    with output.open("wb") as stream:
        with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for path, raw in sorted(data.items()):
                    item = tarfile.TarInfo(path)
                    item.size = len(raw)
                    item.mtime = 0
                    item.uid = item.gid = 0
                    item.uname = item.gname = ""
                    item.mode = 0o700 if path in ("osw.sh", "install.sh", "update.sh", "generate_config.sh") else 0o600
                    archive.addfile(item, io.BytesIO(raw))
    if output.stat().st_size > MAX_ARCHIVE_BYTES:
        output.unlink()
        raise ValueError("Release bundle is unexpectedly large")


class CheckedRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, new_url):
        target = urlsplit(new_url)
        if target.scheme != "https" or target.hostname not in HOSTS or target.username or target.password:
            return None
        return super().redirect_request(request, fp, code, msg, headers, new_url)


_OPENER = build_opener(CheckedRedirects)


def _download(url: str, limit: int, *, accept: str = "application/vnd.github+json") -> bytes:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in HOSTS | {"api.github.com"}:
        raise ValueError("Untrusted package URL")
    response = _OPENER.open(Request(url, headers={
        "Accept": accept, "User-Agent": "OpenSigWeave-release-installer/1"
    }), timeout=20)
    with response:
        if response.status != 200:
            raise ValueError("Cannot fetch approved release data")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Oversized release metadata or archive")
    return raw


def _api(path: str) -> dict:
    data = json.loads(_download(REPO_API + path, 1024 * 1024))
    if not isinstance(data, dict):
        raise ValueError("Invalid GitHub release response")
    return data


def release_commit_sha(tag: str) -> str:
    """Verify the published Git tag and its ancestry on the approved main."""
    if not TAG.fullmatch(tag):
        raise ValueError("Invalid release tag")
    release = _api("/releases/tags/" + quote(tag, safe=""))
    if (release.get("draft") or release.get("prerelease") is not False
        or release.get("tag_name") != tag or release.get("published_at") is None):
        raise ValueError("Tag does not refer to an approved published stable release")
    ref = _api("/git/ref/tags/" + quote(tag, safe=""))
    obj = ref.get("object")
    if not isinstance(obj, dict):
        raise ValueError("Invalid Git tag reference")
    if obj.get("type") == "tag":
        tag_obj = _api("/git/tags/" + str(obj.get("sha", "")))
        obj = tag_obj.get("object")
    if not isinstance(obj, dict) or obj.get("type") != "commit":
        raise ValueError("Release tag does not point to a commit")
    sha = obj.get("sha")
    if not isinstance(sha, str) or not COMMIT.fullmatch(sha):
        raise ValueError("Invalid release commit")
    ancestry = _api("/compare/" + sha + "...main")
    if ancestry.get("status") not in ("ahead", "identical") or ancestry.get("behind_by") != 0:
        raise ValueError("Published release commit is not on approved main history")
    return sha


def fetch_verified_bundle(tag: str, directory: Path) -> tuple[Path, dict]:
    """Download only the release asset whose digest GitHub publishes."""
    expected_revision = release_commit_sha(tag)
    release = _api("/releases/tags/" + quote(tag, safe=""))
    if (release.get("draft") or release.get("prerelease") is not False
        or release.get("tag_name") != tag):
        raise ValueError("Release metadata changed or is not a published stable release")
    wanted = asset_name(tag)
    assets = [a for a in release.get("assets", []) if a.get("name") == wanted]
    if len(assets) != 1:
        raise ValueError("No unique published minimal installer asset for this release")
    asset = assets[0]
    digest = asset.get("digest")
    matched = DIGEST.fullmatch(digest) if isinstance(digest, str) else None
    if not matched:
        raise ValueError("Published release asset lacks a trusted SHA-256 digest")
    url = asset.get("browser_download_url")
    prefix = "https://github.com/VeiglbergTech/OpenSigWeave/releases/download/" + tag + "/"
    if not isinstance(url, str) or url != prefix + wanted:
        raise ValueError("Unexpected release asset location")
    archive_data = _download(url, MAX_ARCHIVE_BYTES, accept="application/octet-stream")
    if _file_hash(archive_data) != matched.group(1):
        raise ValueError("GitHub release asset SHA-256 mismatch")
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise ValueError("Unsafe release download directory")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(directory.stat().st_mode) & 0o077:
        raise ValueError("Release download directory must be private (0700)")
    staging = Path(tempfile.mkdtemp(prefix="release-", dir=directory))
    try:
        # Never use extractall(): archives cannot create links, devices, or
        # unexpected paths, and no data or secret paths are accepted.
        # Streaming validation rejects unsafe headers before decompression or
        # extraction of the next entry; getmembers() could expand a gzip bomb.
        permitted = set(FILES) | {MANIFEST}
        seen: set[str] = set()
        total = 0
        with tarfile.open(fileobj=io.BytesIO(archive_data), mode="r|gz") as archive:
            for member in archive:
                if member.name not in permitted or member.name in seen:
                    raise ValueError("Unexpected or duplicate release package entry")
                if not member.isfile() or member.size > MAX_CONTENT_BYTES:
                    raise ValueError("Unsafe release archive entry")
                seen.add(member.name)
                total += member.size
                if total > MAX_CONTENT_BYTES:
                    raise ValueError("Release package expanded size exceeded")
                payload = archive.extractfile(member)
                if payload is None:
                    raise ValueError("Corrupt release archive")
                raw = payload.read(MAX_CONTENT_BYTES + 1)
                if len(raw) != member.size:
                    raise ValueError("Corrupt release entry size")
                target = staging / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                target.chmod(0o700 if member.name.endswith(".sh") else 0o600)
        if seen != permitted:
            raise ValueError("Missing release package entries")
        manifest = read_manifest(staging)
        if manifest["revision"] != expected_revision or manifest["tag"] != tag:
            raise ValueError("Published package identity differs from approved release tag")
        return staging, manifest
    except BaseException:
        import shutil
        shutil.rmtree(staging)
        raise


def install_files(staging: Path, root: Path) -> None:
    """Replace only allowlisted release tooling; retain all local data and secrets.

    Caller must hold the exclusive deployment lock and journal source switching.
    Any interruption leaves a recovery journal; no automatic schema rollback.
    """
    read_manifest(staging)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Release installation root must be a real directory")
    # Validate *all* destination paths before changing any installed file.
    # An admin-managed scripts/ symlink must never redirect writes outside root.
    for path in (*FILES, MANIFEST):
        target = root / path
        for parent in _parent_paths(path):
            folder = root / parent
            if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
                raise ValueError("Refusing unsafe release destination directory: " + str(parent))
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise ValueError("Refusing unsafe release destination: " + path)
    for path in (*FILES, MANIFEST):
        source = staging / path
        target = root / path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".osw-update-", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(source.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o700 if path.endswith(".sh") else 0o600)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    read_manifest(root)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build a minimal release installer from approved source")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    build(Path(__file__).resolve().parents[1], args.tag, args.revision, args.output)
    print("Release bundle: " + str(args.output))
    print("SHA256: " + _file_hash(args.output.read_bytes()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
