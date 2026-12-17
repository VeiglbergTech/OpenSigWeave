"""Regression checks for the Tumbleweed security gate."""
import unittest
from scripts.check_tumbleweed_security import RuntimeSecurityError, rpm_inventory, verify


def evidence():
    packages = {"krb5": "1.22.4-1.1", "age": "1.4.0-1.1",
                "python315": "3.15.3-1.1", "postgresql17": "17.12-1.3"}
    packages.update({f"lib-{i}": "1.0.0-1" for i in range(35)})
    inventory = {name: (version, "x86_64", name + ".src.rpm")
                 for name, version in packages.items()}
    report = {"Metadata": {"OS": {"Family": "opensuse-tumbleweed", "Name": "20261215"}},
              "Results": [{"Class": "os-pkgs", "Vulnerabilities": []},
                          {"Class": "lang-pkgs", "Vulnerabilities": []}]}
    sbom = {"bomFormat": "CycloneDX",
            "components": [{"name": name} for name in packages]}
    return report, inventory, sbom


class TumbleweedSecurityTests(unittest.TestCase):
    def test_patched_version_with_scans_and_inventory(self):
        self.assertEqual(verify(*evidence())["krb5"], "1.22.4-1.1")

    def test_experimental_vulnerable_kerberos_fails_even_with_empty_scan(self):
        report, inventory, sbom = evidence()
        inventory["krb5"] = ("1.22.3-2.1", "x86_64", "krb5.src.rpm")
        with self.assertRaisesRegex(RuntimeSecurityError, "CVE-2026-137717"):
            verify(report, inventory, sbom)

    def test_no_hidden_scanner_coverage_gap(self):
        report, inventory, sbom = evidence()
        report["Results"].pop()
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, sbom)

    def test_no_unknown_distro(self):
        report, inventory, sbom = evidence()
        report["Metadata"]["OS"]["Family"] = "debian"
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, sbom)

    def test_high_unfixed_finding_fails(self):
        report, inventory, sbom = evidence()
        report["Results"][0]["Vulnerabilities"] = [{
            "VulnerabilityID": "CVE-2026-TEST", "Severity": "HIGH",
            "PkgName": "krb5", "FixedVersion": ""}]
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, sbom)

    def test_invalid_sbom_and_inventory_fail(self):
        report, inventory, sbom = evidence()
        with self.assertRaises(RuntimeSecurityError):
            verify(report, {}, sbom)
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, {})

    def test_rpm_inventory_parsing(self):
        with self.assertRaises(RuntimeSecurityError):
            rpm_inventory("broken inventory")
        rows = [f"lib-{i}\t1.0.0-1\tx86_64\tlib.src.rpm" for i in range(35)]
        self.assertEqual(len(rpm_inventory("\n".join(rows))), 35)


if __name__ == "__main__":
    unittest.main()
