"""Remove package installation frontends from a disposable runtime filesystem.

Preserve package databases, shared libraries and shell compatibility for scanners
and existing integration tests. This is not a security sandbox or a distroless OS.
"""
import json
import os
from pathlib import Path
import shutil
import sys
import sysconfig

COMMANDS = ("apk", "apt", "apt-get", "apt-cache", "apt-mark", "dpkg", "dpkg-deb",
            "dnf", "dnf5", "microdnf", "yum", "zypper", "rpm", "rpm2cpio",
            "pip", "pip3", "pip3.15", "gcc", "g++", "cc", "cargo", "rustc", "npm", "node")
def main():
    assert os.geteuid() == 0
    removed = []
    for directory in set(os.environ["PATH"].split(os.pathsep)) | {"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin"}:
        if not directory.startswith("/"):
            continue
        for cmd in COMMANDS:
            p = Path(directory) / cmd
            if p.is_file() or p.is_symlink():
                p.unlink()
                removed.append(str(p))
    bootstrap = Path(sysconfig.get_path("stdlib")) / "ensurepip"
    if bootstrap.is_dir() and not bootstrap.is_symlink():
        shutil.rmtree(bootstrap)
        removed.append(str(bootstrap))
    assert not any(shutil.which(x) for x in COMMANDS)
    print(json.dumps({"removed": sorted(removed), "package_metadata_retained": True}))
if __name__ == "__main__":
    main()
