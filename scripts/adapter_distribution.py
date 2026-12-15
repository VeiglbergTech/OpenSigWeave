"""Bounded public GitHub downloads and persistent adapter release ordering.

This module does not execute package contents or modify Mailcow. The caller
must supply a separately trusted public key and detected compatibility facts.
"""
from __future__ import annotations

from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from urllib.parse import quote, urljoin, urlsplit

if __package__:
    from . import adapter_package as pkg
    from . import osw_adapter as manager
else:
    import adapter_package as pkg
    import osw_adapter as manager

API = "https://api.github.com/repos/" + pkg.REPOSITORY
GITHUB = "https://github.com/" + pkg.REPOSITORY
REDIRECT_HOSTS = frozenset({"release-assets.githubusercontent.com", "objects.githubusercontent.com"})
MAX_API = 512 * 1024
TRUST_STATE = Path("/etc/opensigweave-adapter/trust/accepted-releases.json")
RELEASES = Path("/usr/local/lib/opensigweave-adapter/releases")


def _url(value: str, *, allowed: set[str] | frozenset[str]):
    try:
        p = urlsplit(value)
        if (p.scheme != "https" or p.hostname not in allowed or p.username is not None
                or p.password is not None or p.port not in (None, 443) or p.fragment
                or not p.path.startswith("/") or len(value) > 16384
                or any(ord(c) < 33 or ord(c) > 126 for c in value)):
            raise ValueError
        return p
    except (ValueError, TypeError):
        raise pkg.PackageError("UNAPPROVED_DOWNLOAD_ORIGIN") from None


def download(url: str, *, limit: int, asset: bool = False) -> bytes:
    """Fixed origins, no credentials/proxies, bounded redirect and byte counts."""
    initial = {"github.com"} if asset else {"api.github.com"}
    _url(url, allowed=initial)
    if not 1 <= limit <= pkg.MAX_ARCHIVE:
        raise pkg.PackageError("INVALID_DOWNLOAD_LIMIT")
    for hop in range(4):
        allowed = initial if hop == 0 else REDIRECT_HOSTS
        p = _url(url, allowed=allowed)
        connection = HTTPSConnection(p.hostname, timeout=20)
        try:
            path = p.path + ("?" + p.query if p.query else "")
            connection.request("GET", path, headers={
                "User-Agent": "OpenSigWeave-Adapter-Manager",
                "Accept": "application/octet-stream" if asset else "application/vnd.github+json",
                "Accept-Encoding": "identity",
            })
            response = connection.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not asset or not location or hop == 3:
                    raise pkg.PackageError("UNEXPECTED_DOWNLOAD_REDIRECT")
                url = urljoin(url, location)
                _url(url, allowed=REDIRECT_HOSTS)
                continue
            if response.status != 200:
                raise pkg.PackageError("GITHUB_DOWNLOAD_UNAVAILABLE")
            encoding = response.getheader("Content-Encoding")
            if encoding not in (None, "identity"):
                raise pkg.PackageError("UNEXPECTED_CONTENT_ENCODING")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) > limit):
                raise pkg.PackageError("DOWNLOAD_SIZE_LIMIT")
            data = response.read(limit + 1)
            if len(data) > limit or (length is not None and len(data) != int(length)):
                raise pkg.PackageError("DOWNLOAD_SIZE_MISMATCH")
            return data
        except (OSError, ValueError) as exc:
            if isinstance(exc, pkg.PackageError):
                raise
            raise pkg.PackageError("GITHUB_DOWNLOAD_UNAVAILABLE") from None
        finally:
            connection.close()
    raise pkg.PackageError("DOWNLOAD_REDIRECT_LIMIT")


def _api(path: str) -> dict:
    try:
        raw = download(API + path, limit=MAX_API)
        result = json.loads(raw, object_pairs_hook=pkg._unique)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (ValueError, UnicodeError, RecursionError):
        raise pkg.PackageError("INVALID_GITHUB_RESPONSE") from None


def _tag_commit(identity: str) -> str:
    row = _api("/git/ref/tags/" + quote(identity, safe="")) 
    obj = row.get("object")
    if row.get("ref") != "refs/tags/" + identity or not isinstance(obj, dict):
        raise pkg.PackageError("GITHUB_TAG_MISMATCH")
    if obj.get("type") == "tag":
        sha = obj.get("sha")
        if not pkg._match(pkg.COMMIT, sha):
            raise pkg.PackageError("INVALID_ANNOTATED_TAG")
        annotated = _api("/git/tags/" + sha)
        if annotated.get("sha") != sha or annotated.get("tag") != identity:
            raise pkg.PackageError("ANNOTATED_TAG_MISMATCH")
        obj = annotated.get("object")
    if not isinstance(obj, dict) or obj.get("type") != "commit" or not pkg._match(pkg.COMMIT, obj.get("sha")):
        raise pkg.PackageError("INVALID_RELEASE_COMMIT")
    return obj["sha"]


def fetch_release(version: str, channel: str, *, public_key: bytes, pinned_key_id: str,
                  detected: dict, now: int | None = None) -> pkg.VerifiedPackage:
    identity = pkg.release_id(version, channel)
    row = _api("/releases/tags/" + quote(identity, safe=""))
    if (row.get("tag_name") != identity or row.get("draft") is not False
            or row.get("prerelease") is not (channel == "beta") or not row.get("published_at")):
        raise pkg.PackageError("RELEASE_NOT_PUBLISHED_FOR_CHANNEL")
    revision = _tag_commit(identity)
    expected = {identity + ".manifest.json": pkg.MAX_MANIFEST,
                identity + ".manifest.sig": 64,
                identity + ".tar.gz": pkg.MAX_ARCHIVE}
    assets = row.get("assets")
    if not isinstance(assets, list) or len(assets) > 128:
        raise pkg.PackageError("INVALID_RELEASE_ASSET_LIST")
    selected = {}
    for entry in assets:
        if not isinstance(entry, dict):
            raise pkg.PackageError("INVALID_RELEASE_ASSET")
        name = entry.get("name")
        if not isinstance(name, str) or name not in expected:
            continue
        url = GITHUB + "/releases/download/" + identity + "/" + name
        size, digest = entry.get("size"), entry.get("digest")
        if (name in selected or entry.get("state") != "uploaded"
                or entry.get("browser_download_url") != url
                or not pkg._integer(size, 1, expected[name])
                or not isinstance(digest, str) or not digest.startswith("sha256:")
                or not pkg._match(pkg.SHA256, digest[7:])):
            raise pkg.PackageError("INVALID_RELEASE_ASSET_METADATA")
        selected[name] = (url, size, digest[7:])
    if set(selected) != set(expected):
        raise pkg.PackageError("REQUIRED_RELEASE_ASSET_MISSING")

    def get(suffix: str) -> bytes:
        url, size, sha = selected[identity + suffix]
        data = download(url, limit=size, asset=True)
        if len(data) != size or pkg.digest(data) != sha:
            raise pkg.PackageError("GITHUB_ASSET_DIGEST_MISMATCH")
        return data

    raw, signature = get(".manifest.json"), get(".manifest.sig")
    # Reject bad signature/identity/compatibility before the larger download.
    pkg.verify_signature(raw, signature, public_key, pinned_key_id)
    m = pkg.decode(raw)
    pkg.validate_manifest(m, now=now, expected_channel=channel, expected_release=identity)
    if m["source_commit"] != revision or m["key_id"] != pinned_key_id:
        raise pkg.PackageError("SIGNED_RELEASE_PROVENANCE_MISMATCH")
    pkg.require_compatible(m, detected)
    if selected[identity + ".tar.gz"][1:] != (m["archive"]["size"], m["archive"]["sha256"]):
        raise pkg.PackageError("SIGNED_ARCHIVE_METADATA_MISMATCH")
    archive = get(".tar.gz")
    # Recheck the tag after download; no execution from a moving ref.
    if _tag_commit(identity) != revision:
        raise pkg.PackageError("RELEASE_TAG_CHANGED")
    return pkg.verify(raw, signature, archive, public_key=public_key,
                      pinned_key_id=pinned_key_id, channel=channel,
                      release=identity, detected=detected, now=now)


def _version(version: str) -> tuple[int, ...]:
    if not pkg._match(pkg.SEMVER, version):
        raise pkg.PackageError("INVALID_STORED_VERSION")
    return tuple(map(int, version.split(".")))


def read_history() -> dict:
    raw = manager._read_private(TRUST_STATE, limit=pkg.MAX_MANIFEST)
    if raw is None:
        return {"schema_version": 1, "channels": {}}
    try:
        obj = json.loads(raw, object_pairs_hook=pkg._unique)
        if (not isinstance(obj, dict) or set(obj) != {"schema_version", "channels"}
                or type(obj["schema_version"]) is not int or obj["schema_version"] != 1
                or not isinstance(obj["channels"], dict) or set(obj["channels"]) - set(pkg.CHANNELS)):
            raise ValueError
        for row in obj["channels"].values():
            if (not isinstance(row, dict) or set(row) != {"sequence", "version", "manifest_sha256"}
                    or not pkg._integer(row["sequence"], 1)
                    or not pkg._match(pkg.SEMVER, row["version"])
                    or not pkg._match(pkg.SHA256, row["manifest_sha256"])):
                raise ValueError
        return obj
    except (ValueError, TypeError, UnicodeError):
        raise pkg.PackageError("INVALID_RELEASE_TRUST_HISTORY") from None


def check_order(package: pkg.VerifiedPackage, history: dict) -> bool:
    """True for a new identity, False for the exact previously accepted one."""
    m = package.manifest
    row = history["channels"].get(m["channel"])
    if row is None:
        return True
    if m["sequence"] == row["sequence"]:
        if m["adapter_version"] == row["version"] and package.manifest_sha256 == row["manifest_sha256"]:
            return False
        raise pkg.PackageError("RELEASE_SEQUENCE_REUSED")
    if m["sequence"] < row["sequence"] or _version(m["adapter_version"]) <= _version(row["version"]):
        raise pkg.PackageError("RELEASE_DOWNGRADE_OR_VERSION_REUSE")
    return True


def accept(package: pkg.VerifiedPackage) -> bool:
    """Persist trust high-water mark BEFORE apply, under the lifecycle lock.

    A failed installation may retry the exact package. Local rollback does
    not lower this mark, nor does switching to another channel.
    """
    with manager.lifecycle_lock():
        history = read_history()
        if not check_order(package, history):
            return False
        m = package.manifest
        history["channels"][m["channel"]] = {
            "sequence": m["sequence"], "version": m["adapter_version"],
            "manifest_sha256": package.manifest_sha256,
        }
        manager._write_private(TRUST_STATE, pkg.canonical(history))
        return True


def _check_staged(root: Path, expected: dict[str, bytes]) -> None:
    manager._secure_dir(root)
    seen = set()
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            if rel not in {"scripts", "rspamd"}:
                raise pkg.PackageError("UNEXPECTED_STAGED_DIRECTORY")
            manager._secure_dir(path)
        else:
            if rel not in expected or pkg._read_regular(path, pkg.MAX_FILE, protected=True) != expected[rel]:
                raise pkg.PackageError("STAGED_PACKAGE_DRIFT")
            seen.add(rel)
    if seen != set(expected):
        raise pkg.PackageError("INCOMPLETE_STAGED_PACKAGE")


def stage(package: pkg.VerifiedPackage) -> Path:
    """Publish immutable, versioned source directory, without running code."""
    m = package.manifest
    identity = m["release_id"] + "-" + package.manifest_sha256
    if not re.fullmatch(r"[a-z0-9.-]{1,160}", identity):
        raise pkg.PackageError("INVALID_STAGE_ID")
    if set(package.files) != set(pkg.ASSETS):
        raise pkg.PackageError("INVALID_STAGE_INVENTORY")
    expected = dict(package.files)
    expected[".opensigweave-mailcow-source.json"] = pkg.canonical({
        "revision": m["source_commit"], "files": {name: pkg.digest(data) for name, data in package.files.items()},
    })
    with manager.lifecycle_lock():
        manager._secure_dir(RELEASES, create=True)
        target = RELEASES / identity
        if os.path.lexists(target):
            _check_staged(target, expected)
            return target
        temp = Path(tempfile.mkdtemp(prefix=".osw-stage-", dir=RELEASES))
        try:
            for name, data in expected.items():
                dest = temp / name
                dest.parent.mkdir(mode=0o755, exist_ok=True)
                with dest.open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o644)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            for directory in (temp / "scripts", temp / "rspamd", temp):
                manager._fsync_dir(directory)
            # Same protected filesystem; serialized publishers. Never
            # replace an already existing release directory.
            if os.path.lexists(target):
                raise pkg.PackageError("STAGED_PACKAGE_ALREADY_EXISTS")
            os.rename(temp, target)
            manager._fsync_dir(RELEASES)
        finally:
            if temp.exists():
                shutil.rmtree(temp)
        _check_staged(target, expected)
        return target
