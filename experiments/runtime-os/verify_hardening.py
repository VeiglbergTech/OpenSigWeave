"""Verify effective runtime permissions, not just Dockerfile/Compose declarations."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

def verify(mode):
    assert (os.getuid(), os.getgid()) == (10001, 10001)
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    for field in ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"):
        assert int(status[field], 16) == 0, field
    assert status["NoNewPrivs"].strip() == "1"
    assert status["Seccomp"].strip() == "2"
    root = Path("/app")
    protected = [root, root / "scripts", root / "src", root / "static",
                 root / "experiments/runtime-os/entrypoint.py",
                 root / "alembic.ini", Path("/usr/local/share/opensigweave")]
    writable = [root / ".idp", root / "backups", Path("/data/signatures")]
    if mode == "image":
        writable.append(root / "tls")
    for path in protected:
        assert path.exists(), str(path)
        assert path.stat().st_uid == 0, str(path)
        assert not path.stat().st_mode & 0o022, str(path)
        assert not os.access(path, os.W_OK), str(path)
    for path in writable:
        st = path.stat()
        assert (st.st_uid, st.st_gid) == (10001, 10001), str(path)
        assert stat.S_IMODE(st.st_mode) == 0o700, str(path)
        with tempfile.NamedTemporaryFile(dir=path) as handle:
            assert stat.S_IMODE(os.fstat(handle.fileno()).st_mode) == 0o600
    if mode == "compose":
        assert os.statvfs("/").f_flag & os.ST_RDONLY, "Root filesystem not read-only"
        flags = os.statvfs("/tmp").f_flag
        assert flags & os.ST_NOEXEC and flags & os.ST_NOSUID, "Unsafe tmpfs flags"
    elif mode != "image":
        raise ValueError(mode)
    print(json.dumps({"mode": mode, "uid": os.getuid(), "gid": os.getgid(),
                      "capabilities": 0, "seccomp": 2, "no_new_privs": True,
                      "protected": [str(p) for p in protected],
                      "writable": [str(p) for p in writable],
                      "root_read_only": bool(os.statvfs("/").f_flag & os.ST_RDONLY)}))

if __name__ == "__main__":
    verify(sys.argv[1])
