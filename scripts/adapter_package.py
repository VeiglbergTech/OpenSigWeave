#!/usr/bin/env python3
"""Independent, deterministic adapter package format and offline trust gate.

No package data is executable until signature, metadata, archive and every
allowlisted file have been checked. The public key fingerprint is supplied
by an independently trusted bootstrap, never by the downloaded manifest.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import gzip
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import time

REPOSITORY = "VeiglbergTech/OpenSigWeave"
ADAPTER = "mailcow_rspamd"
SCHEMA = 1
SEMVER = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
ENGINE = re.compile(r"20[0-9]{2}\.(0[1-9]|1[0-2])(?:\.[1-9][0-9]*)?(?:-beta(?:[1-9][0-9]*)?|-sec[1-9][0-9]*)?\Z")
CHANNELS = ("stable", "beta")
MAX_MANIFEST = 64 * 1024
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_UNPACKED = 16 * 1024 * 1024
MAX_FILE = 1024 * 1024
MAX_METADATA_LIFETIME = 90 * 86400
ASSETS = (
    "adapters/mailcow/mailcow_acl_trust.py",
    "adapters/mailcow/mailcow_compose_snapshot.py",
    "adapters/mailcow/mailcow_lifecycle.py",
    "adapters/mailcow/mailcow_policy_mount.py",
    "adapters/mailcow/mailcow_rspamd_runtime.py",
    "adapters/mailcow/mailcow_setup.py",
    "adapters/mailcow/rspamd/opensigweave.lua",
    "adapters/mailcow/rspamd/opensigweave_cid.lua",
    "adapters/mailcow/rspamd/opensigweave_domain_policy.lua",
    "adapters/mailcow/rspamd/opensigweave_mime.lua",
    "adapters/mailcow/sync_domain_policy.py",
    "scripts/adapter_distribution.py",
    "scripts/adapter_lock.py",
    "scripts/adapter_package.py",
    "scripts/adapter_trust.py",
    "scripts/osw_adapter.py",
)
RUNTIME_MODULES = tuple(name for name in ASSETS if name.endswith(".py"))
# Source paths from schema-1 releases published before the adapter layout
# refactor. These names are accepted only while recognizing existing staged
# release directories during full uninstall; current manifests cannot use them.
LEGACY_ASSETS = (
    "rspamd/opensigweave.lua",
    "rspamd/opensigweave_cid.lua",
    "rspamd/opensigweave_domain_policy.lua",
    "rspamd/opensigweave_mime.lua",
    "scripts/adapter_distribution.py",
    "scripts/adapter_lock.py",
    "scripts/adapter_package.py",
    "scripts/adapter_trust.py",
    "scripts/mailcow_acl_trust.py",
    "scripts/mailcow_compose_snapshot.py",
    "scripts/mailcow_lifecycle.py",
    "scripts/mailcow_policy_mount.py",
    "scripts/mailcow_rspamd_runtime.py",
    "scripts/mailcow_setup.py",
    "scripts/osw_adapter.py",
    "scripts/sync_domain_policy.py",
)
PROFILE_FIELDS = ("os_id", "os_version", "architecture", "python",
                  "systemd", "compose", "mailcow", "rspamd", "engine_version")
RSPAMD_REQUIRED_CAPABILITIES = frozenset({"rspamadm_configtest"})
RSPAMD_ALLOWED_CAPABILITIES = RSPAMD_REQUIRED_CAPABILITIES | {"opensigweave_module_loaded"}
MANIFEST_FIELDS = {
    "schema_version", "repository", "adapter_type", "adapter_version",
    "manager_version", "channel", "release_id", "source_commit", "sequence",
    "issued_at", "expires_at", "key_id", "archive", "files", "compatibility",
}


class PackageError(ValueError):
    """Bounded local trust error; no remote contents or secrets in diagnostics."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackageError("DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def decode(raw: bytes) -> dict:
    if len(raw) > MAX_MANIFEST:
        raise PackageError("MANIFEST_TOO_LARGE")
    try:
        result = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(result, dict) or canonical(result) != raw:
            raise PackageError("NONCANONICAL_MANIFEST")
        return result
    except (ValueError, UnicodeError, RecursionError, TypeError) as exc:
        if isinstance(exc, PackageError):
            raise
        raise PackageError("INVALID_MANIFEST") from None


def _match(pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _integer(value, low=0, high=2**53-1) -> bool:
    return type(value) is int and low <= value <= high


def release_id(version: str, channel: str) -> str:
    if not _match(SEMVER, version) or channel not in CHANNELS:
        raise PackageError("INVALID_RELEASE_IDENTITY")
    return "adapter-mailcow-rspamd-" + version + "-" + channel


def _profile(profile: object, *, evidence: bool) -> None:
    fields = set(PROFILE_FIELDS) | ({"evidence_commit", "evidence_run_id"} if evidence else set())
    if not isinstance(profile, dict) or set(profile) != fields:
        raise PackageError("INVALID_COMPATIBILITY_PROFILE")
    for field in PROFILE_FIELDS:
        if not _match(re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}\Z"), profile[field]):
            raise PackageError("INVALID_COMPATIBILITY_VALUE")
    if profile["architecture"] not in ("x86_64", "aarch64") or not _match(ENGINE, profile["engine_version"]):
        raise PackageError("UNSUPPORTED_COMPATIBILITY_VALUE")
    if evidence and (not _match(COMMIT, profile["evidence_commit"])
                     or not _integer(profile["evidence_run_id"], 1)):
        raise PackageError("COMPATIBILITY_EVIDENCE_REQUIRED")


def detected_profile(detected: dict) -> dict:
    """Validate host facts and the minimum local Rspamd runtime evidence."""
    if not isinstance(detected, dict):
        raise PackageError("INVALID_COMPATIBILITY_PROFILE")
    profile = {field: detected.get(field) for field in PROFILE_FIELDS}
    _profile(profile, evidence=False)
    capabilities = detected.get("rspamd_capabilities")
    if (not isinstance(capabilities, (list, tuple))
            or any(not isinstance(value, str) for value in capabilities)
            or not set(capabilities).issubset(RSPAMD_ALLOWED_CAPABILITIES)
            or not RSPAMD_REQUIRED_CAPABILITIES.issubset(capabilities)):
        raise PackageError("UNQUALIFIED_RSPAMD_RUNTIME")
    return profile


def validate_manifest(m: dict, *, now: int | None = None, expected_channel: str | None = None,
                      expected_release: str | None = None) -> None:
    if not isinstance(m, dict) or not MANIFEST_FIELDS <= set(m) or set(m) - MANIFEST_FIELDS - {"bootstrap"}:
        raise PackageError("MANIFEST_SCHEMA_MISMATCH")
    if (type(m["schema_version"]) is not int or m["schema_version"] != SCHEMA
            or m["repository"] != REPOSITORY or m["adapter_type"] != ADAPTER
            or not _match(SEMVER, m["manager_version"]) or not _match(COMMIT, m["source_commit"])
            or not _match(SHA256, m["key_id"]) or not _integer(m["sequence"], 1)):
        raise PackageError("INVALID_MANIFEST_IDENTITY")
    identity = release_id(m["adapter_version"], m["channel"])
    if m["release_id"] != identity or (expected_release is not None and expected_release != identity):
        raise PackageError("RELEASE_ID_MISMATCH")
    if expected_channel is not None and m["channel"] != expected_channel:
        raise PackageError("CHANNEL_MISMATCH")
    issued, expires = m["issued_at"], m["expires_at"]
    current = int(time.time()) if now is None else now
    if (not _integer(issued, 1) or not _integer(expires, 1)
            or not 0 < expires - issued <= MAX_METADATA_LIFETIME
            or issued > current + 300 or current >= expires):
        raise PackageError("RELEASE_METADATA_EXPIRED_OR_INVALID")
    a = m["archive"]
    if (not isinstance(a, dict) or set(a) != {"name", "size", "sha256"}
            or a["name"] != identity + ".tar.gz"
            or not _integer(a["size"], 1, MAX_ARCHIVE) or not _match(SHA256, a["sha256"])):
        raise PackageError("INVALID_ARCHIVE_METADATA")
    if "bootstrap" in m:
        boot = m["bootstrap"]
        if (not isinstance(boot, dict) or set(boot) != {"name", "size", "sha256"}
                or boot["name"] != identity + ".bootstrap.py"
                or not _integer(boot["size"], 1, 2 * 1024 * 1024)
                or not _match(SHA256, boot["sha256"])):
            raise PackageError("INVALID_BOOTSTRAP_METADATA")
    files = m["files"]
    if not isinstance(files, list) or len(files) != len(ASSETS):
        raise PackageError("INVALID_FILE_INVENTORY")
    for name, row in zip(ASSETS, files):
        if (not isinstance(row, dict) or set(row) != {"path", "size", "sha256", "mode"}
                or row["path"] != name or not _integer(row["size"], 1, MAX_FILE)
                or not _match(SHA256, row["sha256"]) or row["mode"] != 0o644):
            raise PackageError("INVALID_FILE_METADATA")
    c = m["compatibility"]
    if (not isinstance(c, dict) or (not {"engine_api", "policy_read", "policy_write", "profiles"} <= set(c)
                or set(c) - {"engine_api", "policy_read", "policy_write", "profiles", "live_acceptance_sha256"})
            or c["engine_api"] != "v1" or c["policy_read"] != ["v1", "v2"]
            or c["policy_write"] != "v2" or not isinstance(c["profiles"], list)
            or not 1 <= len(c["profiles"]) <= 64):
        raise PackageError("INVALID_COMPATIBILITY_CONTRACT")
    if "live_acceptance_sha256" in c and not _match(SHA256, c["live_acceptance_sha256"]):
        raise PackageError("INVALID_LIVE_ACCEPTANCE_DIGEST")
    seen = set()
    for profile in c["profiles"]:
        _profile(profile, evidence=True)
        if profile["evidence_commit"] != m["source_commit"]:
            raise PackageError("COMPATIBILITY_EVIDENCE_COMMIT_MISMATCH")
        key = tuple(profile[k] for k in PROFILE_FIELDS)
        if key in seen:
            raise PackageError("DUPLICATE_COMPATIBILITY_PROFILE")
        seen.add(key)


def require_compatible(manifest: dict, detected: dict) -> None:
    """Keep exact host/Engine profiles; qualify Rspamd from runtime evidence."""
    profile = detected_profile(detected)
    if not any(all(row[k] == profile[k] for k in PROFILE_FIELDS if k != "rspamd")
               for row in manifest["compatibility"]["profiles"]):
        raise PackageError("UNTESTED_HOST_OR_ENGINE_COMBINATION")


def _read_regular(path: Path, limit: int, *, protected: bool = False) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size > limit
                    or (protected and (meta.st_uid != 0 or meta.st_mode & 0o022))):
                raise PackageError("UNSAFE_LOCAL_FILE")
            result = stream.read(limit + 1)
        if len(result) > limit:
            raise PackageError("LOCAL_FILE_TOO_LARGE")
        return result
    except OSError:
        raise PackageError("LOCAL_FILE_UNAVAILABLE") from None


def _openssl(*args: str) -> bytes:
    # Absolute executable path and no user-supplied OpenSSL configuration.
    try:
        result = subprocess.run(
            ["/usr/bin/openssl", *args], stdin=subprocess.DEVNULL,
            capture_output=True, check=True, timeout=20,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"},
        )
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        raise PackageError("ED25519_OPERATION_FAILED") from None


def _key_id(public_key: bytes, temp: Path) -> str:
    key = temp / "publisher.pem"
    key.write_bytes(public_key)
    der = _openssl("pkey", "-pubin", "-in", str(key), "-outform", "DER")
    # RFC 8410 SubjectPublicKeyInfo for Ed25519: fixed OID, no parameters,
    # one 32-byte public key. Reject other algorithms before verification.
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise PackageError("PUBLISHER_KEY_NOT_ED25519")
    return digest(der)


def verify_signature(raw: bytes, signature: bytes, public_key: bytes, pinned_key_id: str) -> None:
    if len(raw) > MAX_MANIFEST or len(signature) != 64 or len(public_key) > 8192 or not _match(SHA256, pinned_key_id):
        raise PackageError("INVALID_SIGNATURE_INPUT")
    with tempfile.TemporaryDirectory(prefix="osw-signature-") as name:
        temp = Path(name)
        actual = _key_id(public_key, temp)
        if not hmac.compare_digest(actual, pinned_key_id):
            raise PackageError("UNTRUSTED_PUBLISHER_KEY")
        (temp / "manifest").write_bytes(raw)
        (temp / "signature").write_bytes(signature)
        _openssl("pkeyutl", "-verify", "-pubin", "-inkey", str(temp / "publisher.pem"),
                 "-rawin", "-in", str(temp / "manifest"), "-sigfile", str(temp / "signature"))


def sign_manifest(raw: bytes, private_key: Path) -> tuple[bytes, str]:
    """Release environment only; never include private key in an artifact."""
    if len(raw) > MAX_MANIFEST:
        raise PackageError("MANIFEST_TOO_LARGE")
    info = private_key.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
            or info.st_uid != os.geteuid() or info.st_size > 8192):
        raise PackageError("UNSAFE_SIGNING_KEY_FILE")
    with tempfile.TemporaryDirectory(prefix="osw-signing-") as name:
        temp = Path(name)
        public = _openssl("pkey", "-in", str(private_key), "-pubout")
        key_id = _key_id(public, temp)
        (temp / "manifest").write_bytes(raw)
        signature = _openssl("pkeyutl", "-sign", "-inkey", str(private_key),
                             "-rawin", "-in", str(temp / "manifest"))
        if len(signature) != 64:
            raise PackageError("INVALID_SIGNATURE_LENGTH")
        verify_signature(raw, signature, public, key_id)
        return signature, key_id


def archive_bytes(files: dict[str, bytes]) -> bytes:
    if tuple(sorted(files)) != ASSETS:
        raise PackageError("INVALID_BUILD_FILE_INVENTORY")
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", filename="", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name in ASSETS:
                content = files[name]
                if not 1 <= len(content) <= MAX_FILE:
                    raise PackageError("INVALID_BUILD_FILE_SIZE")
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                entry.mode = 0o644
                entry.uid = entry.gid = entry.mtime = 0
                entry.uname = entry.gname = ""
                tar.addfile(entry, io.BytesIO(content))
    result = out.getvalue()
    if len(result) > MAX_ARCHIVE:
        raise PackageError("ARCHIVE_TOO_LARGE")
    return result


def build(source: Path, *, adapter_version: str, manager_version: str, channel: str,
          revision: str, sequence: int, issued_at: int, expires_at: int,
          key_id: str, profiles: list[dict], acceptance_sha256: str | None = None) -> tuple[bytes, bytes]:
    files = {}
    for name in ASSETS:
        path = source / name
        if any(parent.is_symlink() for parent in (path.parent, *path.parent.parents)):
            raise PackageError("SYMLINKED_BUILD_SOURCE")
        files[name] = _read_regular(path, MAX_FILE)
    archive = archive_bytes(files)
    identity = release_id(adapter_version, channel)
    m = {
        "schema_version": SCHEMA, "repository": REPOSITORY, "adapter_type": ADAPTER,
        "adapter_version": adapter_version, "manager_version": manager_version,
        "channel": channel, "release_id": identity, "source_commit": revision,
        "sequence": sequence, "issued_at": issued_at, "expires_at": expires_at,
        "key_id": key_id,
        "archive": {"name": identity + ".tar.gz", "size": len(archive), "sha256": digest(archive)},
        "files": [{"path": name, "size": len(files[name]), "sha256": digest(files[name]), "mode": 0o644}
                  for name in ASSETS],
        "compatibility": {"engine_api": "v1", "policy_read": ["v1", "v2"],
                          "policy_write": "v2", "profiles": profiles},
    }
    if acceptance_sha256 is not None:
        m["compatibility"]["live_acceptance_sha256"] = acceptance_sha256
    validate_manifest(m, now=issued_at)
    raw = canonical(m)
    if len(raw) > MAX_MANIFEST:
        raise PackageError("MANIFEST_TOO_LARGE")
    return raw, archive


def verify_archive(manifest: dict, archive: bytes) -> dict[str, bytes]:
    record = manifest["archive"]
    if len(archive) > MAX_ARCHIVE or len(archive) != record["size"] or not hmac.compare_digest(digest(archive), record["sha256"]):
        raise PackageError("ARCHIVE_DIGEST_MISMATCH")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(archive)) as gz:
            plain = gz.read(MAX_UNPACKED + 1)
        if len(plain) > MAX_UNPACKED:
            raise PackageError("ARCHIVE_EXPANSION_LIMIT")
        files = {}
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
            for expected, member in zip(manifest["files"], tar, strict=True):
                if (member.name != expected["path"] or member.name in files
                        or member.type != tarfile.REGTYPE or member.pax_headers
                        or member.size != expected["size"] or member.mode != expected["mode"]
                        or member.uid != 0 or member.gid != 0 or member.mtime != 0):
                    raise PackageError("UNSAFE_ARCHIVE_MEMBER")
                stream = tar.extractfile(member)
                if stream is None:
                    raise PackageError("MISSING_ARCHIVE_MEMBER")
                content = stream.read(MAX_FILE + 1)
                if len(content) != expected["size"] or digest(content) != expected["sha256"]:
                    raise PackageError("MEMBER_DIGEST_MISMATCH")
                files[member.name] = content
        # Reject hidden/trailing members, alternate headers and extra gzip streams.
        # Compare uncompressed canonical tar bytes, not compressor implementation.
        with gzip.GzipFile(fileobj=io.BytesIO(archive_bytes(files))) as canonical_gzip:
            if canonical_gzip.read(MAX_UNPACKED + 1) != plain:
                raise PackageError("NONCANONICAL_ARCHIVE")
        return files
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:
        if isinstance(exc, PackageError):
            raise
        raise PackageError("INVALID_ARCHIVE") from None


@dataclass(frozen=True)
class VerifiedPackage:
    manifest: dict
    manifest_sha256: str
    files: dict[str, bytes]


def verify(raw: bytes, signature: bytes, archive: bytes, *, public_key: bytes,
           pinned_key_id: str, channel: str, release: str, detected: dict,
           now: int | None = None) -> VerifiedPackage:
    verify_signature(raw, signature, public_key, pinned_key_id)
    m = decode(raw)
    validate_manifest(m, now=now, expected_channel=channel, expected_release=release)
    if m["key_id"] != pinned_key_id:
        raise PackageError("MANIFEST_KEY_MISMATCH")
    require_compatible(m, detected)
    return VerifiedPackage(m, digest(raw), verify_archive(m, archive))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build and sign independent adapter release assets (release environment only)")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapter-version", required=True)
    parser.add_argument("--manager-version", required=True)
    parser.add_argument("--channel", choices=CHANNELS, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--sequence", required=True, type=int)
    parser.add_argument("--issued-at", required=True, type=int)
    parser.add_argument("--expires-at", required=True, type=int)
    parser.add_argument("--profiles", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--expected-key-id", required=True)
    args = parser.parse_args(argv)
    try:
        profiles = json.loads(_read_regular(args.profiles, MAX_MANIFEST), object_pairs_hook=_unique)
        raw, archive = build(args.source, adapter_version=args.adapter_version,
                             manager_version=args.manager_version, channel=args.channel,
                             revision=args.revision, sequence=args.sequence,
                             issued_at=args.issued_at, expires_at=args.expires_at,
                             key_id=args.expected_key_id, profiles=profiles)
        signature, actual_id = sign_manifest(raw, args.signing_key)
        if actual_id != args.expected_key_id:
            raise PackageError("SIGNING_KEY_ID_MISMATCH")
        validate_manifest(decode(raw))
        identity = release_id(args.adapter_version, args.channel)
        # New output directory only: no replacement of previous release assets.
        args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
        for suffix, payload in ((".manifest.json", raw), (".manifest.sig", signature), (".tar.gz", archive)):
            with (args.output / (identity + suffix)).open("xb") as stream:
                stream.write(payload)
        print(identity + " manifest_sha256=" + digest(raw))
        return 0
    except (PackageError, OSError, ValueError, UnicodeError) as exc:
        print("Adapter package build refused: " + (str(exc) if isinstance(exc, PackageError) else type(exc).__name__))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
