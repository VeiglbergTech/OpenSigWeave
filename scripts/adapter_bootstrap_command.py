"""Generate a copy/paste bootstrap command with an independently approved pin.

The command never contains the Engine API key, runs only the pinned bytes,
and refuses redirects outside the official GitHub asset hosts. No shell is
used for remote content and no user-controlled Python source is interpolated.
"""
from __future__ import annotations

import re
import shlex
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from scripts import adapter_package as pkg

MAX_BOOTSTRAP = 2 * 1024 * 1024
REPOSITORY = "https://github.com/" + pkg.REPOSITORY

DOWNLOADER = r'''import hashlib, http.client, os, stat, subprocess, sys, tempfile
from urllib.parse import urljoin, urlsplit
url, pin, *args = sys.argv[1:]
if os.geteuid() != 0:
    raise SystemExit("Run as root")
for hop in range(4):
    p = urlsplit(url)
    allowed = {"github.com"} if hop == 0 else {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
    if (p.scheme != "https" or p.hostname not in allowed or p.username or p.password
            or p.port not in (None, 443) or p.fragment or len(url) > 16384
            or any(ord(c) < 33 or ord(c) > 126 for c in url)):
        raise SystemExit("Unapproved bootstrap download origin")
    c = http.client.HTTPSConnection(p.hostname, timeout=20)
    try:
        c.request("GET", p.path + ("?" + p.query if p.query else ""),
                  headers={"User-Agent": "OpenSigWeave-Bootstrap", "Accept-Encoding": "identity"})
        r = c.getresponse()
        if r.status in (301, 302, 303, 307, 308):
            location = r.getheader("Location")
            if not location or hop == 3:
                raise SystemExit("Bootstrap redirect refused")
            url = urljoin(url, location)
            continue
        if r.status != 200 or r.getheader("Content-Encoding") not in (None, "identity"):
            raise SystemExit("Bootstrap download refused")
        length = r.getheader("Content-Length")
        if length is not None and (not length.isdecimal() or not 1 <= int(length) <= 2097152):
            raise SystemExit("Bootstrap size refused")
        data = r.read(2097153)
        if not 1 <= len(data) <= 2097152 or (length is not None and len(data) != int(length)):
            raise SystemExit("Bootstrap size refused")
        break
    finally:
        c.close()
else:
    raise SystemExit("Bootstrap redirect limit")
if hashlib.sha256(data).hexdigest() != pin:
    raise SystemExit("Bootstrap SHA-256 mismatch; nothing executed")
# Private root-owned staging beneath the normal sticky system temp directory.
meta = os.lstat("/tmp")
if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or not meta.st_mode & stat.S_ISVTX:
    raise SystemExit("Unsafe system temporary directory")
with tempfile.TemporaryDirectory(prefix="osw-bootstrap-", dir="/tmp") as name:
    path = os.path.join(name, "bootstrap.py")
    with open(path, "xb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    # stdin remains the invoking terminal, allowing masked key entry.
    raise SystemExit(subprocess.run(["/usr/bin/python3", "-IB", path, *args]).returncode)
'''


def command(*, version: str, channel: str, bootstrap_sha256: str,
            publisher_key_id: str, engine_url: str, root: str,
            action: str = "auto", failure_policy: str | None = None,
            adopt_unmanaged: bool = False, switch_channel: bool = False) -> str:
    identity = pkg.release_id(version, channel)
    if not pkg._match(pkg.SHA256, bootstrap_sha256) or not pkg._match(pkg.SHA256, publisher_key_id):
        raise pkg.PackageError("INDEPENDENT_BOOTSTRAP_AND_PUBLISHER_PINS_REQUIRED")
    if (not isinstance(root, str) or not root.startswith("/") or root.startswith("//")
            or ".." in PurePosixPath(root).parts or len(root) > 1024
            or any(ord(c) < 32 or ord(c) == 127 for c in root)):
        raise pkg.PackageError("INVALID_MAILSERVER_ROOT")
    try:
        parsed = urlsplit(engine_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path != "/api/v1/engine/signatures/"
                or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parsed.netloc)
                or (parsed.port is not None and not 1 <= parsed.port <= 65535)):
            raise ValueError
    except (ValueError, TypeError):
        raise pkg.PackageError("INVALID_ENGINE_ENDPOINT") from None
    if action not in ("auto", "install", "update") or failure_policy not in (None, "enabled", "disabled"):
        raise pkg.PackageError("INVALID_BOOTSTRAP_ACTION")
    url = REPOSITORY + "/releases/download/" + identity + "/" + identity + ".bootstrap.py"
    args = ["sudo", "/usr/bin/python3", "-IB", "-c", DOWNLOADER, url, bootstrap_sha256,
            "--publisher-key-id", publisher_key_id, "--adapter", pkg.ADAPTER,
            "--channel", channel, "--mailserver-root", root, "--engine-url", engine_url,
            "--action", action]
    if failure_policy is not None:
        args += ["--failure-policy", failure_policy]
    if adopt_unmanaged:
        args.append("--adopt-unmanaged")
    if switch_channel:
        args.append("--switch-channel")
    return shlex.join(args)
