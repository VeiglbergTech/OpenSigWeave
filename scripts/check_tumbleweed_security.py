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
        # RPM can retain multiple installed gpg-pubkey records with
        # different key IDs. Those are valid and must stay in the inventory.
        key = name
        if key in result:
            if name == "gpg-pubkey":
                key = f"{name}@{version}"
            if key in result:
                raise RuntimeSecurityError(f"Ambiguous duplicate RPM {name}")
        result[key] = (version, arch, source)
    if len(result) < 30:
        raise RuntimeSecurityError("Missing or incomplete RPM inventory")
    return result


def numeric_version(value: str) -> tuple[int, int, int]:
    matched = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-|$)", value)
    if matched is None:
        raise RuntimeSecurityError(f"Unverifiable package version: {value}")
    return int(matched[1]), int(matched[2]), int(matched[3] or 0)


def verify(trivy: dict, inventory: dict, sbom: dict, kdc_surface: dict) -> dict:
    """Require verifiable absence of server-side KDC code for CVE-2026-137717.

    MIT's issue is in KDC handling of AS-REQ padata elements; openSUSE splits
    the server into krb5-server. Client libraries alone are not exploitable
    through this KDC-specific attack vector. This is a per-image applicability
    determination, not an ignore rule; all full scan findings remain visible.
    """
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
    kdc_status = "fixed_upstream_version"
    if numeric_version(version) < (1, 22, 4):
        checked_paths = {
            "/usr/sbin/krb5kdc",
            "/usr/lib/mit/krb5kdc",
            "/usr/local/sbin/krb5kdc",
        }
        # The evidence is generated inside the exact scanned, read-only,
        # non-root image. An absent package alone is not sufficient proof.
        if (not isinstance(kdc_surface, dict)
                or set(kdc_surface.get("checked_paths") or ()) != checked_paths
                or kdc_surface.get("server_binaries_found") != []
                or kdc_surface.get("path_krb5kdc") is not None
                or any(name in inventory for name in ("krb5-server", "krb5-mini"))
                or any(name in inventory for name in ("heimdal-server",))):
            raise RuntimeSecurityError(
                f"CVE-2026-137717: krb5 {version} is unpatched; "
                "KDC server component absence has not been proven."
            )
        kdc_status = "not_affected_vulnerable_kdc_server_code_not_present"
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
            "sbom_components": len(components), "krb5": version,
            "cve_2026_137717": kdc_status}


def main() -> None:
    if len(sys.argv) != 5:
        raise SystemExit("Usage: check_tumbleweed_security.py trivy.json rpm.tsv sbom.cdx.json kdc-surface.json")
    report = json.loads(Path(sys.argv[1]).read_text())
    inventory = rpm_inventory(Path(sys.argv[2]).read_text())
    sbom = json.loads(Path(sys.argv[3]).read_text())
    kdc_surface = json.loads(Path(sys.argv[4]).read_text())
    print(json.dumps(verify(report, inventory, sbom, kdc_surface), sort_keys=True))


if __name__ == "__main__":
    main()
