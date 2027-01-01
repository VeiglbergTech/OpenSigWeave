"""Create the immutable runtime identity at build time without shadow tools.

Do not overwrite existing identities, add supplementary groups or enable login.
Used by the production multi-stage container build.
"""
import grp
import os
from pathlib import Path
import pwd

name = "opensigweave"
uid = gid = 10001
if os.geteuid() != 0:
    raise SystemExit("Service identity must be created during the root build stage")
for lookup, value in ((pwd.getpwnam, name), (pwd.getpwuid, uid),
                      (grp.getgrnam, name), (grp.getgrgid, gid)):
    try:
        lookup(value)
    except KeyError:
        pass
    else:
        raise SystemExit("Service account name or numeric identity already in use")
# The account has a locked password and cannot start a login shell.
for path, line in ((Path("/etc/group"), f"{name}:x:{gid}:"),
                   (Path("/etc/passwd"), f"{name}:!:{uid}:{gid}:OpenSigWeave:/nonexistent:/usr/sbin/nologin")):
    with path.open("a+", encoding="utf-8") as file:
        file.seek(0)
        existing = file.read()
        if existing and not existing.endswith("\n"):
            file.write("\n")
        file.write(line + "\n")
account = pwd.getpwnam(name)
assert (account.pw_uid, account.pw_gid, account.pw_passwd) == (uid, gid, "!")
assert grp.getgrnam(name).gr_gid == gid
