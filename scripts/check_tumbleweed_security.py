#!/usr/bin/env python3
"""Fail-closed openSUSE security evidence gate; no CVE allowlist or waivers.

Trivy findings, a complete RPM inventory and the SBOM must all refer to
the same exact local image ID, as checked by the calling CI job.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys


class RuntimeSecurityError(ValueError):
    pass


def rpm_inventory(content: str) -> dict[str, tuple[str, str, str]]:
    result = {}
    for line in content.splitlines():
        fields = line.split("\t")
        if len(fields) != 4 or any(not item for item in fields):
            raise RuntimeSecurityError("Malformed RPM inventory")
        name, version, arch, source = fields
        if name in result:
            raise RuntimeSecurityError(f"Duplicate RPM {name}")
        result[name] = (version, arch, source)
    if len(result) < 30:
        raise RuntimeSecurityError("Missing or incomplete RPM inventory")
    return result


def numeric_version(value: str) -> tuple[int, int, int]:
    matched = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-|$)", value)
    if matched is None:
        raise RuntimeSecurityError(f"Unverifiable package version: {value}")
    return int(matched[1]), int(matched[2]), int(matched[3] or 0)


def verify(trivy: dict, inventory: dict, sbom: dict) -> dict:
    operating_system = (trivy.get("Metadata") or {}).get("OS") or {}
    if operating_system.get("Family") != "opensuse-tumbleweed":
        raise RuntimeSecurityError(f"Missing Tumbleweed OS scan identity: {operating_system}")
    results = trivy.get("Results")
    if not isinstance(results, list):
        raise RuntimeSecurityError("Missing full scanner report")
    classes = {item.get("Class") for item in results}
    if not {"os-pkgs", "lang-pkgs"} <= classes:
        raise RuntimeSecurityError(f"OS or Python scanner coverage missing: {classes}")
    for package in ("krb5", "age", "postgresql17", "python315"):
        if package not in inventory:
            raise RuntimeSecurityError(f"Missing native package: {package}")
    if numeric_version(inventory["python315"][0]) < (3, 15, 3):
        raise RuntimeSecurityError("Python runtime below tested secure baseline")
    if numeric_version(inventory["postgresql17"][0]) < (17, 12, 0):
        raise RuntimeSecurityError("PostgreSQL 17 client below verified security baseline")
    version = inventory["krb5"][0]
    if numeric_version(version) < (1, 22, 4):
        raise RuntimeSecurityError(
            f"CVE-2026-137717: krb5 {version} predates upstream 1.22.4; "
            "no independently verified backport. Release is blocked."
        )
    components = sbom.get("components")
    if sbom.get("bomFormat") != "CycloneDX" or not isinstance(components, list) or not components:
        raise RuntimeSecurityError("Missing exact-image CycloneDX SBOM")
    listed = {element.get("name") for element in components}
    if not {"krb5", "age", "postgresql17", "python315"} <= listed:
        raise RuntimeSecurityError("Missing core RPM packages from SBOM")
    vulnerabilities = [(v.get("VulnerabilityID"), v.get("PkgName"), v.get("Severity"))
                       for r in results for v in (r.get("Vulnerabilities") or [])
                       if v.get("Severity") in {"HIGH", "CRITICAL"}]
    if vulnerabilities:
        raise RuntimeSecurityError(f"Unaccepted HIGH/CRITICAL CVEs: {vulnerabilities}")
    return {"os": operating_system, "rpm_packages": len(inventory),
            "sbom_components": len(components), "krb5": version}


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("Usage: check_tumbleweed_security.py trivy.json rpm.tsv sbom.cdx.json")
    report = json.loads(Path(sys.argv[1]).read_text())
    inventory = rpm_inventory(Path(sys.argv[2]).read_text())
    sbom = json.loads(Path(sys.argv[3]).read_text())
    print(json.dumps(verify(report, inventory, sbom), sort_keys=True))


if __name__ == "__main__":
    main()
