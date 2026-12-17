"""Require scan coverage and reject critical or fixable high findings.

Fedora uses Syft/Grype for RPM coverage because Trivy lacks Fedora advisories.
Trivy remains mandatory for Python and all other candidates. Raw reports retained.
"""
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
candidate = sys.argv[2] if len(sys.argv) > 2 else ""
report = json.loads(path.read_text())
results = report.get("Results", [])
classes = {r.get("Class") for r in results}
required = {"lang-pkgs"} if candidate == "fedora-minimal" else {"os-pkgs", "lang-pkgs"}
assert required <= classes, f"Missing Trivy scanner coverage: {classes}"
if candidate == "ubuntu-preflight":
    os_info = (report.get("Metadata") or {}).get("OS") or {}
    assert os_info.get("Family") == "ubuntu" and os_info.get("Name") == "26.10", f"Wrong Ubuntu advisory distribution: {os_info}"
    facts = json.loads((path.parent / "runtime.json").read_text())
    assert 'ID=ubuntu' in facts["os_release"].splitlines() and 'VERSION_ID="26.10"' in facts["os_release"].splitlines(), "Unexpected actual Ubuntu release"
findings = [v for result in results for v in result.get("Vulnerabilities") or []]
blocked = []
for v in findings:
    if v.get("Severity") == "CRITICAL" or (v.get("Severity") == "HIGH" and v.get("FixedVersion")):
        blocked.append(("trivy", v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"), v.get("FixedVersion")))

if candidate == "fedora-minimal":
    sbom = json.loads((path.parent / "syft.json").read_text())
    grype = json.loads((path.parent / "grype.json").read_text())
    distro = sbom.get("distro") or {}
    assert distro.get("id") == "fedora" and str(distro.get("versionID")) == "45", f"Unexpected Syft distribution: {distro}"
    installed = set((path.parent / "rpm-names.txt").read_text().splitlines())
    cataloged = {p["name"] for p in sbom.get("artifacts", []) if p.get("type") == "rpm"}
    assert installed and cataloged, "Missing RPM inventory"
    assert installed <= cataloged, f"RPMs missing from Syft: {sorted(installed - cataloged)}"
    scanned = grype.get("distro") or {}
    assert scanned.get("name") == "fedora" and str(scanned.get("version")) == "45", f"Unexpected Grype distribution: {scanned}"
    assert isinstance(grype.get("matches"), list), "Missing Grype results"
    db = (grype.get("descriptor") or {}).get("db") or {}
    assert db, "Missing Grype vulnerability database metadata"
    assert not db.get("error") and (db.get("status") or {}).get("valid") is True, "Invalid Grype database"
    assert "fedora" in (db.get("providers") or {}), "Missing Fedora advisory provider"
    for m in grype["matches"]:
        v = m["vulnerability"]
        p = m["artifact"]
        severity = str(v.get("severity", "")).upper()
        fix = v.get("fix") or {}
        if severity == "CRITICAL" or (severity == "HIGH" and (fix.get("state") == "fixed" or fix.get("versions"))):
            blocked.append(("grype", v.get("id"), p.get("name"), p.get("version"), fix.get("versions")))
    print(f"Fedora scan: {len(installed)} installed RPM names, all cataloged; {len(grype['matches'])} Grype findings")

for finding in blocked:
    print(*finding)
print(f"Security gate: {len(blocked)} blocking scanner findings")
if blocked:
    raise SystemExit(1)
