"""Regression tests for exact GHCR manifest digest verification and atomic alias gates."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.verify_release_manifest import (
    verify_alias_parity,
    verify_local_evidence,
    verify_multiarch_index,
    verify_pushed_arch_manifest,
)

ROOT = Path(__file__).resolve().parents[1]


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class VerifyReleaseManifestTests(unittest.TestCase):
    def test_verify_local_evidence_requires_exact_digest_and_no_fixable_cves(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            revision = "a" * 40
            image_id = "sha256:" + "b" * 64
            (work / "image-id.txt").write_text(image_id + "\n", encoding="utf-8")
            trivy = {
                "Metadata": {"OS": {"Family": "opensuse-tumbleweed", "Name": "20261215"}},
                "Results": [
                    {"Class": "os-pkgs", "Vulnerabilities": []},
                    {"Class": "lang-pkgs", "Vulnerabilities": []},
                ],
            }
            packages = {
                "krb5": "1.22.3-2.1",
                "age": "1.4.0-1.1",
                "python315": "3.15.3-1.1",
                "postgresql17": "17.12-1.3",
            }
            packages.update({f"lib-{i}": "1.0.0-1" for i in range(32)})
            rows = [f"{n}\t{v}\tx86_64\t{n}.src.rpm" for n, v in packages.items()]
            rows.append("gpg-pubkey\t1.1-1\tnoarch\t(none)")
            sbom = {"bomFormat": "CycloneDX", "components": [{"name": n} for n in packages]}
            kdc = {
                "checked_paths": ["/usr/sbin/krb5kdc", "/usr/lib/mit/krb5kdc", "/usr/local/sbin/krb5kdc"],
                "server_binaries_found": [],
                "path_krb64": None,
                "path_krb5kdc": None,
            }
            triage = {
                "schema_version": 1,
                "source_commit": revision,
                "local_image_config_digest": image_id,
                "findings": [],
                "release_risk_acceptance": "not_granted",
            }
            (work / "trivy.json").write_text(json.dumps(trivy), encoding="utf-8")
            (work / "triage.json").write_text(json.dumps(triage), encoding="utf-8")
            (work / "rpm.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
            (work / "sbom.cdx.json").write_text(json.dumps(sbom), encoding="utf-8")
            (work / "kdc.json").write_text(json.dumps(kdc), encoding="utf-8")

            res = verify_local_evidence(
                arch="amd64",
                version="2026.11-sec1",
                revision=revision,
                image_id_file=work / "image-id.txt",
                trivy_report=work / "trivy.json",
                triage_report=work / "triage.json",
                rpm_inventory_path=work / "rpm.tsv",
                sbom_path=work / "sbom.cdx.json",
                kdc_surface_path=work / "kdc.json",
                dockerfile_path=ROOT / "Dockerfile",
            )
            self.assertEqual(res["image_config_digest"], image_id)

            # Triage digest mismatch must fail closed.
            triage["local_image_config_digest"] = "sha256:" + "c" * 64
            (work / "triage.json").write_text(json.dumps(triage), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "image digest"):
                verify_local_evidence(
                    arch="amd64",
                    version="2026.11-sec1",
                    revision=revision,
                    image_id_file=work / "image-id.txt",
                    trivy_report=work / "trivy.json",
                    triage_report=work / "triage.json",
                    rpm_inventory_path=work / "rpm.tsv",
                    sbom_path=work / "sbom.cdx.json",
                    kdc_surface_path=work / "kdc.json",
                    dockerfile_path=ROOT / "Dockerfile",
                )

    def test_pushed_arch_multiarch_index_and_alias_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            amd64_cfg = "sha256:" + "1" * 64
            arm64_cfg = "sha256:" + "2" * 64
            amd64_raw = json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": amd64_cfg, "size": 100},
                "layers": [{"digest": "sha256:" + "3" * 64, "size": 200}],
            }).encode("utf-8")
            arm64_raw = json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": arm64_cfg, "size": 100},
                "layers": [{"digest": "sha256:" + "4" * 64, "size": 200}],
            }).encode("utf-8")
            amd64_path = work / "amd64.json"
            arm64_path = work / "arm64.json"
            amd64_path.write_bytes(amd64_raw)
            arm64_path.write_bytes(arm64_raw)

            amd64_res = verify_pushed_arch_manifest(
                arch="amd64", manifest_file=amd64_path, expected_config_digest=amd64_cfg
            )
            arm64_res = verify_pushed_arch_manifest(
                arch="arm64", manifest_file=arm64_path, expected_config_digest=arm64_cfg
            )
            self.assertEqual(amd64_res["manifest_digest"], _digest(amd64_raw))
            self.assertEqual(arm64_res["manifest_digest"], _digest(arm64_raw))

            with self.assertRaisesRegex(ValueError, "config digest"):
                verify_pushed_arch_manifest(
                    arch="amd64", manifest_file=amd64_path, expected_config_digest="sha256:" + "f" * 64
                )

            index_raw = json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "digest": amd64_res["manifest_digest"],
                        "platform": {"os": "linux", "architecture": "amd64"},
                    },
                    {
                        "digest": arm64_res["manifest_digest"],
                        "platform": {"os": "linux", "architecture": "arm64"},
                    },
                ],
            }).encode("utf-8")
            index_path = work / "index.json"
            index_path.write_bytes(index_raw)

            idx_res = verify_multiarch_index(
                index_file=index_path,
                expected_amd64_digest=amd64_res["manifest_digest"],
                expected_arm64_digest=arm64_res["manifest_digest"],
            )
            self.assertEqual(idx_res["index_digest"], _digest(index_raw))

            alias_ok = verify_alias_parity(
                alias_index_file=index_path,
                expected_index_digest=str(idx_res["index_digest"]),
                expected_amd64_digest=amd64_res["manifest_digest"],
                expected_arm64_digest=arm64_res["manifest_digest"],
            )
            self.assertTrue(alias_ok["verified"])

            # Single-arch or mismatched alias fails closed.
            bad_index = work / "bad_index.json"
            bad_index.write_bytes(json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "digest": amd64_res["manifest_digest"],
                        "platform": {"os": "linux", "architecture": "amd64"},
                    },
                ],
            }).encode("utf-8"))
            with self.assertRaisesRegex(ValueError, "exactly two"):
                verify_multiarch_index(
                    index_file=bad_index,
                    expected_amd64_digest=amd64_res["manifest_digest"],
                    expected_arm64_digest=arm64_res["manifest_digest"],
                )
            with self.assertRaisesRegex(ValueError, "exactly two"):
                verify_alias_parity(
                    alias_index_file=bad_index,
                    expected_index_digest=str(idx_res["index_digest"]),
                )
            stale_index = work / "stale_index.json"
            stale_index.write_bytes(json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "digest": "sha256:" + "9" * 64,
                        "platform": {"os": "linux", "architecture": "amd64"},
                    },
                    {
                        "digest": "sha256:" + "8" * 64,
                        "platform": {"os": "linux", "architecture": "arm64"},
                    },
                ],
            }).encode("utf-8"))
            with self.assertRaisesRegex(ValueError, "Moving alias index digest"):
                verify_alias_parity(
                    alias_index_file=stale_index,
                    expected_index_digest=str(idx_res["index_digest"]),
                )

    def test_verify_pushed_arch_enforces_expected_manifest_digest_and_writes_outputs(self):
        from scripts.verify_release_manifest import main as manifest_main
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            cfg_digest = "sha256:" + "a" * 64
            manifest_raw = json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": cfg_digest},
                "layers": [{"digest": "sha256:" + "b" * 64}],
            }).encode("utf-8")
            manifest_path = work / "amd64.json"
            manifest_path.write_bytes(manifest_raw)
            expected_manifest = _digest(manifest_raw)

            gh_out = work / "gh_output.txt"
            rc = manifest_main([
                "verify-pushed-arch",
                "--arch", "amd64",
                "--manifest-file", str(manifest_path),
                "--expected-config-digest", cfg_digest,
                "--expected-manifest-digest", expected_manifest,
                "--github-output", str(gh_out),
            ])
            self.assertEqual(rc, 0)
            output_text = gh_out.read_text(encoding="utf-8")
            self.assertIn(f"manifest_digest={expected_manifest}\n", output_text)
            self.assertIn(f"config_digest={cfg_digest}\n", output_text)

            with self.assertRaisesRegex(ValueError, "manifest digest"):
                verify_pushed_arch_manifest(
                    arch="amd64",
                    manifest_file=manifest_path,
                    expected_config_digest=cfg_digest,
                    expected_manifest_digest="sha256:" + "f" * 64,
                )


if __name__ == "__main__":
    unittest.main()
