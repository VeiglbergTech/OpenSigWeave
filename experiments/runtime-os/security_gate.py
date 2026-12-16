"""Require scan coverage and reject critical or fixable high findings.

Keep every raw finding and SBOM in CI; this gate is experimental only.
"""
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
results = report.get("Results", [])
classes = {r.get("Class") for r in results}
assert {"os-pkgs", "lang-pkgs"} <= classes, f"Missing scanner coverage: {classes}"
findings = [v for result in results for v in result.get("Vulnerabilities") or []]
blocked = [v for v in findings if v.get("Severity") == "CRITICAL" or
           (v.get("Severity") == "HIGH" and v.get("FixedVersion"))]
for v in blocked:
    print(v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"), v.get("FixedVersion"))
print(f"Security gate: {len(blocked)} blocking package findings / {len(findings)} total")
if blocked:
    raise SystemExit(1)
