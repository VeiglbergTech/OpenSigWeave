"""Report comparable scanner counts, with fixed/unfixed split; retain raw report."""
import collections
import json
import os
import sys
from pathlib import Path
p = Path(sys.argv[1])
r = json.loads((p / "trivy.json").read_text())
if not r.get("Results"):
    raise RuntimeError("Missing scanner results; not a clean scan")
counts = collections.Counter()
unique = set()
for result in r["Results"]:
    for v in result.get("Vulnerabilities") or []:
        key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"), result.get("Class"))
        if key in unique:
            continue
        unique.add(key)
        counts[(result.get("Class", "unknown"), v.get("Severity", "UNKNOWN"), "fix-available" if v.get("FixedVersion") else "no-fix-listed")] += 1
data = [{"class": c, "severity": s, "fix": f, "count": n} for (c,s,f),n in sorted(counts.items())]
(p / "vulnerability-summary.json").write_text(json.dumps(data, indent=2))
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
    out.write("### Runtime vulnerability comparison (raw, not risk-adjusted)\n\n")
    out.write("| Class | Severity | Fix | Count |\n|---|---|---|---:|\n")
    for row in data:
        out.write("| {class} | {severity} | {fix} | {count} |\n".format(**row))
    out.write(f"\nUnique CVE/package/version/class findings: {len(unique)}. No VEX adjustment; not a release approval.\n")
