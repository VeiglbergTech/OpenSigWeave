#!/usr/bin/env python3
"""Turn a full Trivy image report into auditable, de-duplicated CVE/source triage.

This does not declare any finding non-exploitable or accepted: reachability and
risk acceptance require evidence from a maintainer.
"""
import argparse
import json
from collections import Counter
from pathlib import Path


def parse_debian_sources(text: str) -> dict[str, str]:
    """Parse dpkg-query's binary-package to Debian source-package mapping."""
    mapping = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 2 or not all(fields):
            raise ValueError("Invalid dpkg-query source package record")
        binary, source = fields
        binary = binary.split(":")[0]
        if binary in mapping and mapping[binary] != source:
            raise ValueError("Conflicting source package mapping")
        mapping[binary] = source
    if not mapping:
        raise ValueError("Empty dpkg-query source package mapping")
    return mapping


def summarize(report: dict, *, source_sha: str, image_id: str,
              debian_sources: dict[str, str] | None = None) -> dict:
    if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
        raise ValueError("Expected a complete Trivy report with Results")
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise ValueError("Expected a SHA-256 Docker image configuration ID")
    groups = {}
    totals = Counter()
    for result in report["Results"]:
        if not isinstance(result, dict):
            raise ValueError("Invalid Trivy result")
        target = result.get("Target") or "unknown"
        for finding in result.get("Vulnerabilities") or []:
            severity = str(finding.get("Severity") or "").upper()
            if severity not in ("HIGH", "CRITICAL"):
                continue
            cve = finding.get("VulnerabilityID")
            if not isinstance(cve, str) or not cve:
                raise ValueError("Missing vulnerability identifier")
            package_name = finding.get("PkgName")
            if result.get("Type") == "debian":
                if not package_name or not debian_sources or package_name not in debian_sources:
                    raise ValueError(f"Missing Debian source mapping for binary package {package_name!r}")
                source = debian_sources[package_name]
            else:
                source = finding.get("SrcName") or package_name or "unknown"
            key = (cve, source)
            totals[severity] += 1
            g = groups.setdefault(key, {
                "vulnerability_id": cve, "source_package": source,
                "severity": severity, "advisory_url": finding.get("PrimaryURL"),
                "affected_packages": [],
                "fix_available": False,
                "reachability": "not_assessed",
                "mitigation": "not_assessed",
                "risk_accepted": False,
            })
            if severity == "CRITICAL":
                g["severity"] = "CRITICAL"
            fixed = finding.get("FixedVersion") or ""
            g["fix_available"] = g["fix_available"] or bool(fixed)
            package = {
                "target": target,
                "package": finding.get("PkgName"),
                "installed_version": finding.get("InstalledVersion"),
                "fixed_version": fixed or None,
                "status": finding.get("Status") or "unknown",
            }
            if package not in g["affected_packages"]:
                g["affected_packages"].append(package)
    entries = sorted(groups.values(), key=lambda x: (x["severity"] != "CRITICAL", x["source_package"], x["vulnerability_id"]))
    return {
        "schema_version": 1,
        "source_commit": source_sha,
        "local_image_config_digest": image_id,
        "image_reference": report.get("ArtifactName"),
        "report_metadata": report.get("Metadata", {}).get("OS"),
        "finding_occurrences": dict(sorted(totals.items())),
        "unique_cve_source_pairs": len(entries),
        "unique_cve_count": len({x["vulnerability_id"] for x in entries}),
        "unfixed_cve_source_pairs": sum(not x["fix_available"] for x in entries),
        "findings": entries,
        "release_risk_acceptance": "not_granted",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--image-id-file", type=Path, required=True)
    parser.add_argument("--debian-sources", type=Path, required=False)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    image_id = args.image_id_file.read_text(encoding="utf-8").strip()
    debian_sources = (parse_debian_sources(args.debian_sources.read_text(encoding="utf-8"))
                      if args.debian_sources else None)
    result = summarize(report, source_sha=args.source_sha, image_id=image_id,
                       debian_sources=debian_sources)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    top = Counter(x["source_package"] for x in result["findings"])
    with args.summary.open("a", encoding="utf-8") as out:
        out.write("\n### Trivy full image findings (not suppressed)\n")
        out.write(f"Commit: `{args.source_sha}`; locally built image config digest: `{image_id}`.\n\n")
        out.write(f"Occurrences: {sum(result['finding_occurrences'].values())}; distinct CVE/source pairs: {result['unique_cve_source_pairs']}; "
                  f"distinct CVEs: {result['unique_cve_count']}; pairs with no reported fix: {result['unfixed_cve_source_pairs']}.\n\n")
        out.write("Top source packages: " + (", ".join(f"`{name}` ({count})" for name, count in top.most_common(12)) or "none") + ".\n\n")
        out.write("Reachability and acceptance are **not assessed** by this scan. Refer to issue #35.\n")
    print(f"Trivy: {len(result['findings'])} distinct CVE/source pairs; "
          f"{result['unfixed_cve_source_pairs']} without a reported fix")


if __name__ == "__main__":
    main()
