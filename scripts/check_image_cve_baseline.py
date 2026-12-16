#!/usr/bin/env python3
"""Block *new* HIGH/CRITICAL CVEs while retaining all unfixed Trivy findings.

Reviewed CVEs are NOT ignored, declared fixed, or automatically accepted.
The baseline is only valid for the default PostgreSQL Compose deployment under
the isolation constraints tested by verify_runtime_hardening.py.
"""
import json
import sys
from pathlib import Path

# Every entry is individually assessed in docs/ISSUE_35_CVE_ASSESSMENT.md.
REVIEWED_CVE_SOURCE = frozenset({
    ("CVE-2026-54369", "acl"),
    ("CVE-2025-69720", "ncurses"),
    ("CVE-2026-107494", "openssl"),
    ("CVE-2026-124709", "openssl"),
    ("CVE-2026-9538", "perl"),
    ("CVE-2026-91094", "dpkg"),
    ("CVE-2026-119586", "sqlite3"),
    ("CVE-2026-119373", "sqlite3"),
    ("CVE-2026-119374", "sqlite3"),
    ("CVE-2026-119379", "sqlite3"),
    ("CVE-2026-16742", "systemd"),
    ("CVE-2026-76642", "util-linux"),
    ("CVE-2026-78408", "util-linux"),
    ("CVE-2026-78409", "util-linux"),
    ("CVE-2026-78410", "util-linux"),
})


def check(data: dict) -> dict:
    if data.get("schema_version") != 1 or not isinstance(data.get("findings"), list):
        raise ValueError("Missing or incompatible Trivy triage evidence")
    findings = data["findings"]
    if data.get("unique_cve_source_pairs") != len(findings):
        raise ValueError("Incomplete CVE grouping; cannot verify baseline")
    seen = set()
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Invalid finding")
        pair = (item.get("vulnerability_id"), item.get("source_package"))
        if not all(isinstance(s, str) and s for s in pair):
            raise ValueError("Missing CVE or source package")
        if pair in seen:
            raise ValueError("Duplicate CVE/source entry")
        seen.add(pair)
        if item.get("severity") not in {"HIGH", "CRITICAL"}:
            raise ValueError("Unexpected severity")
        if item.get("risk_accepted") is not False:
            raise ValueError("Triage data must not grant automatic risk acceptance")
        # Every previously reviewed vulnerability was HIGH, not CRITICAL.
        # A severity escalation changes risk and requires renewed triage even
        # when its CVE/source identity is unchanged.
        if pair in REVIEWED_CVE_SOURCE and item["severity"] == "CRITICAL":
            raise ValueError("Reviewed CVE severity escalated to CRITICAL: " + pair[0])
        if item.get("fix_available") is True:
            raise ValueError("A fix is available; rebuild and re-scan: " + pair[0])
        if type(item.get("fix_available")) is not bool:
            raise ValueError("Missing or invalid fix availability evidence")
    unknown = seen - REVIEWED_CVE_SOURCE
    if unknown:
        raise ValueError("New unreviewed HIGH/CRITICAL image CVEs: " +
                         ", ".join(sorted(f"{cve} ({source})" for cve, source in unknown)))
    return {"reviewed_present": len(seen), "reviewed_absent": len(REVIEWED_CVE_SOURCE - seen)}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: check_image_cve_baseline.py triage.json")
    result = check(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    print(f"Known reviewed CVE/source pairs still present: {result['reviewed_present']}. "
          f"Reviewed pairs absent from image: {result['reviewed_absent']}. "
          "All findings remain in Trivy JSON; no CVE was suppressed.")
