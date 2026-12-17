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
    kdc_surface = {"checked_paths": [
        "/usr/sbin/krb5kdc", "/usr/lib/mit/krb5kdc",
        "/usr/local/sbin/krb5kdc"],
        "server_binaries_found": [], "path_krb5kdc": None}
    return report, inventory, sbom, kdc_surface


class TumbleweedSecurityTests(unittest.TestCase):
    def test_patched_version_with_scans_and_inventory(self):
        self.assertEqual(verify(*evidence())["krb5"], "1.22.4-1.1")

    def test_unpatched_client_without_kdc_is_not_applicable(self):
        report, inventory, sbom, surface = evidence()
        inventory["krb5"] = ("1.22.3-2.1", "x86_64", "krb5.src.rpm")
        result = verify(report, inventory, sbom, surface)
        self.assertEqual(result["cve_2026_137717"],
                         "not_affected_vulnerable_kdc_server_code_not_present")

    def test_unpatched_kerberos_missing_proof_is_blocked(self):
        report, inventory, sbom, surface = evidence()
        inventory["krb5"] = ("1.22.3-2.1", "x86_64", "krb5.src.rpm")
        for bad in ({}, {"checked_paths": []},
                    {**surface, "server_binaries_found": ["/usr/sbin/krb5kdc"]},
                    {**surface, "path_krb5kdc": "/usr/sbin/krb5kdc"}):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(RuntimeSecurityError, "CVE-2026-137717"):
                    verify(report, inventory, sbom, bad)

    def test_installed_server_package_rejects_non_applicability(self):
        report, inventory, sbom, surface = evidence()
        inventory["krb5"] = ("1.22.3-2.1", "x86_64", "krb5.src.rpm")
        inventory["krb5-server"] = ("1.22.3-2.1", "x86_64", "krb5.src.rpm")
        with self.assertRaisesRegex(RuntimeSecurityError, "CVE-2026-137717"):
            verify(report, inventory, sbom, surface)

    def test_no_hidden_scanner_coverage_gap(self):
        report, inventory, sbom, surface = evidence()
        report["Results"].pop()
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, sbom, surface)

    def test_no_unknown_distro(self):
        report, inventory, sbom, surface = evidence()
        report["Metadata"]["OS"]["Family"] = "debian"
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, sbom, surface)

    def test_high_unfixed_finding_fails(self):
        report, inventory, sbom, surface = evidence()
        report["Results"][0]["Vulnerabilities"] = [{
            "VulnerabilityID": "CVE-2026-TEST", "Severity": "HIGH",
            "PkgName": "krb5", "FixedVersion": ""}]
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, sbom, surface)

    def test_invalid_sbom_and_inventory_fail(self):
        report, inventory, sbom, surface = evidence()
        with self.assertRaises(RuntimeSecurityError):
            verify(report, {}, sbom, surface)
        with self.assertRaises(RuntimeSecurityError):
            verify(report, inventory, {}, surface)

    def test_multiple_signing_key_records_remain_inventory_visible(self):
        rows = [f"lib-{i}\t1.0.0-1\tx86_64\tlib.src.rpm" for i in range(35)]
        rows += ["gpg-pubkey\t1.1-1\tnoarch\t(none)",
                 "gpg-pubkey\t2.2-1\tnoarch\t(none)"]
        packages = rpm_inventory("\n".join(rows))
        self.assertIn("gpg-pubkey", packages)
        self.assertIn("gpg-pubkey@2.2-1", packages)

    def test_rpm_inventory_parsing(self):
        with self.assertRaises(RuntimeSecurityError):
            rpm_inventory("broken inventory")
        rows = [f"lib-{i}\t1.0.0-1\tx86_64\tlib.src.rpm" for i in range(35)]
        self.assertEqual(len(rpm_inventory("\n".join(rows))), 35)


if __name__ == "__main__":
    unittest.main()
