"""Independent component and vendor-package evidence.

The upstream floor is a conservative readiness check, not a claim that older
vendor builds are necessarily vulnerable. No automatic CVE exemptions.
"""
import datetime
import json
import platform
import re
import ssl
import subprocess
import sys
import shutil
import importlib.metadata

from cryptography.hazmat.backends.openssl.backend import backend
from psycopg import pq

candidate = sys.argv[1]
def query(argv, timeout=60):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return {"ok":p.returncode == 0, "returncode":p.returncode,
                "stdout":p.stdout[:350000], "stderr":p.stderr[-4000:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok":False,"error":type(exc).__name__}

tools = {tool:query([tool,"--version"]) for tool in ("age","pg_dump","pg_restore","psql","openssl")}
# OpenSSL uses the version subcommand.
tools["openssl"] = query(["openssl","version","-a"])
report = {
    "observed_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "candidate":candidate,"architecture":platform.machine(),
    "python":sys.version,"python_ssl":ssl.OPENSSL_VERSION,
    "cryptography_openssl":backend.openssl_version_text(),
    "psycopg_pq_version":pq.version(),"psycopg_pq_impl":pq.__impl__,
    "tool_versions":tools,
    "openssl_kem":query(["openssl","list","-kem-algorithms"]),
    "openssl_signatures":query(["openssl","list","-signature-algorithms"]),
    "openssl_providers":query(["openssl","list","-providers"]),
}
if candidate == "alpine":
    report["inventory"] = query(["apk","info","-vv"])
    report["package_details"] = query(["apk","info","-a","postgresql17-client","openssl","age"])
elif candidate in ("fedora-minimal","tumbleweed"):
    report["inventory"] = query(["rpm","-qa","--qf","%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n".replace("\\\\n","\\n")])
    names = report["inventory"].get("stdout","").splitlines()
    relevant = sorted({line.split()[0] for line in names if line.split() and
                       line.split()[0].startswith(("postgresql17","openssl","libopenssl","age","libpq"))})
    report["changelogs"] = {name:query(["rpm","-q","--changelog",name]) for name in relevant}
else:
    report["inventory"] = query(["dpkg-query","-W"])
    report["package_policy"] = query(["apt-cache","policy","postgresql-client-17","libpq5","openssl","age"])
    from pathlib import Path
    import gzip
    report["changelogs"] = {}
    for name in ("postgresql-client-17","libpq5","openssl","age"):
        folder = Path("/usr/share/doc") / name
        for p in sorted(folder.glob("changelog*")):
            if p.is_file():
                try:
                    with (gzip.open(p,"rt",errors="replace") if p.suffix==".gz" else p.open(errors="replace")) as stream:
                        report["changelogs"][str(p)] = stream.read(180000)
                except OSError:
                    pass

# Reference from the PostgreSQL 17 upstream release on 2026-11-12.
# CVE-2026-116314 and CVE-2026-116330 affect restore/dump client tools.
# Older vendor versions require a documented, independently reviewed backport.
checks = []
for name in ("pg_dump","pg_restore","psql"):
    m = re.search(r"\b(17)\.(\d+)\b", tools[name].get("stdout",""))
    if not m or int(m.group(2)) < 12:
        checks.append({"component":name,"status":"blocked_pending_verified_backport",
                       "observed":tools[name].get("stdout","").strip(),"required_upstream":"17.12",
                       "advisory":"https://www.postgresql.org/support/security/17/"})
if pq.version() < 170012 and pq.version() >= 170000:
    checks.append({"component":"psycopg libpq","status":"needs_review","version":pq.version()})
if candidate == "fedora-minimal":
    checks.append({"component":"age Go module","status":"needs_symbol_applicability_review",
                   "advisory":"https://pkg.go.dev/vuln/GO-2026-5932"})
if candidate == "tumbleweed":
    checks.append({"component":"OpenSSL","status":"needs_vendor_backport_review"})
if candidate == "ubuntu-preflight":
    checks.append({"component":"PGDG","status":"needs_independent_advisory_coverage"})
report["release_review"] = checks
report["release_ready"] = False  # an experiment never grants release approval
print(json.dumps(report,indent=2))
