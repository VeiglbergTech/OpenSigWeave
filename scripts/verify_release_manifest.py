#!/usr/bin/env python3
"""Verify exact scanned image digests against pushed GHCR manifests and aliases.

Enforces Issue #36 and #82 release-manifest invariants:
- Per-architecture scanned local image config digest must match the exact pushed
  GHCR manifest config digest before multi-architecture index assembly.
- Multi-architecture OCI index must contain strictly linux/amd64 and linux/arm64
  matching the verified child manifest digests.
- Moving channel aliases (:latest, :beta, :alpha, :rehearsal) are updated only
  after index verification and must match the exact verified index digest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(1, str(ROOT / "src"))

from scripts.check_tumbleweed_security import rpm_inventory, verify as verify_tumbleweed_security
from scripts.release_tags import classify_release_tag
from scripts.security_release_train import (
    DIGEST_RE,
    SHA40_RE,
    extract_verified_packages,
    verify_dockerfile_pin_and_mirror_policy,
)

MAX_MANIFEST_BYTES = 4 * 1024 * 1024
SINGLE_ARCH_MANIFEST_TYPES = frozenset({
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
})
INDEX_MANIFEST_TYPES = frozenset({
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
})


def _read_bounded_bytes(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Manifest or evidence path must be a real file: {path}")
    raw = path.read_bytes()
    if not raw or len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"Manifest file empty or oversized: {path}")
    return raw


def _sha256_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def verify_local_evidence(
    *,
    arch: str,
    version: str,
    revision: str,
    image_id_file: Path,
    trivy_report: Path,
    triage_report: Path,
    rpm_inventory_path: Path,
    sbom_path: Path,
    kdc_surface_path: Path,
    dockerfile_path: Path,
) -> dict[str, object]:
    """Validate local image security evidence, triage alignment, and Dockerfile policy."""
    if arch not in {"amd64", "arm64"}:
        raise ValueError(f"Unsupported architecture: {arch}")
    classify_release_tag(version)
    if not SHA40_RE.fullmatch(revision):
        raise ValueError("Invalid source commit SHA")

    image_id = _read_bounded_bytes(image_id_file).decode("utf-8").strip()
    if not DIGEST_RE.fullmatch(image_id):
        raise ValueError(f"Invalid local image config digest: {image_id!r}")

    verify_dockerfile_pin_and_mirror_policy(_read_bounded_bytes(dockerfile_path).decode("utf-8"))

    trivy = json.loads(_read_bounded_bytes(trivy_report).decode("utf-8"))
    triage = json.loads(_read_bounded_bytes(triage_report).decode("utf-8"))
    inventory = rpm_inventory(_read_bounded_bytes(rpm_inventory_path).decode("utf-8"))
    sbom = json.loads(_read_bounded_bytes(sbom_path).decode("utf-8"))
    kdc_surface = json.loads(_read_bounded_bytes(kdc_surface_path).decode("utf-8"))

    security_summary = verify_tumbleweed_security(trivy, inventory, sbom, kdc_surface)
    packages = extract_verified_packages(inventory)

    if triage.get("schema_version") != 1:
        raise ValueError("Incompatible Trivy triage schema version")
    if triage.get("source_commit") != revision:
        raise ValueError("Trivy triage source commit does not match release revision")
    if triage.get("local_image_config_digest") != image_id:
        raise ValueError("Trivy triage image digest does not match built image ID")
    if triage.get("release_risk_acceptance") != "not_granted":
        raise ValueError("Triage evidence must not pre-authorize risk acceptance")
    findings = triage.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Malformed Trivy triage findings list")
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Malformed Trivy triage entry")
        if item.get("fix_available") is not False:
            raise ValueError(f"Fixable vulnerability present in triage report: {item.get('vulnerability_id')}")
        if item.get("risk_accepted") is not False:
            raise ValueError("Triage entry cannot mark risk_accepted")

    return {
        "arch": arch,
        "version": version,
        "revision": revision,
        "image_config_digest": image_id,
        "packages": packages,
        "cve_2026_137717": security_summary["cve_2026_137717"],
    }


def verify_pushed_arch_manifest(
    *,
    arch: str,
    manifest_file: Path,
    expected_config_digest: str,
    expected_manifest_digest: str | None = None,
) -> dict[str, str]:
    """Verify pushed GHCR single-arch manifest references the scanned image config and manifest digests."""
    if arch not in {"amd64", "arm64"}:
        raise ValueError(f"Unsupported architecture: {arch}")
    if not DIGEST_RE.fullmatch(expected_config_digest):
        raise ValueError("Invalid expected config digest")
    if expected_manifest_digest is not None and not DIGEST_RE.fullmatch(expected_manifest_digest):
        raise ValueError("Invalid expected manifest digest")
    raw = _read_bounded_bytes(manifest_file)
    manifest_digest = _sha256_digest(raw)
    if expected_manifest_digest is not None and manifest_digest != expected_manifest_digest:
        raise ValueError(
            f"Pushed {arch} manifest digest {manifest_digest} != verified {expected_manifest_digest}"
        )
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schemaVersion") != 2:
        raise ValueError("Pushed manifest must be schemaVersion 2")
    media_type = data.get("mediaType")
    if media_type is not None and media_type not in SINGLE_ARCH_MANIFEST_TYPES:
        raise ValueError(f"Unexpected pushed single-arch mediaType: {media_type!r}")
    config = data.get("config")
    if not isinstance(config, dict) or not DIGEST_RE.fullmatch(str(config.get("digest") or "")):
        raise ValueError("Pushed manifest lacks valid config digest")
    actual_config = str(config["digest"])
    if actual_config != expected_config_digest:
        raise ValueError(
            f"Pushed {arch} manifest config digest {actual_config} != scanned {expected_config_digest}"
        )
    layers = data.get("layers")
    if not isinstance(layers, list) or not layers:
        raise ValueError("Pushed manifest has no filesystem layers")
    return {
        "arch": arch,
        "manifest_digest": manifest_digest,
        "config_digest": actual_config,
    }


def _parse_index_platforms(raw: bytes) -> tuple[str, dict[tuple[str, str], str]]:
    index_digest = _sha256_digest(raw)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schemaVersion") != 2:
        raise ValueError("Multi-arch index must be schemaVersion 2")
    media_type = data.get("mediaType")
    if media_type not in INDEX_MANIFEST_TYPES:
        raise ValueError(f"Unexpected multi-arch index mediaType: {media_type!r}")
    manifests = data.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 2:
        raise ValueError("Multi-arch index must contain exactly two platform manifests")
    platform_digests: dict[tuple[str, str], str] = {}
    for entry in manifests:
        if not isinstance(entry, dict):
            raise ValueError("Malformed manifest entry in multi-arch index")
        digest = str(entry.get("digest") or "")
        platform = entry.get("platform")
        if not DIGEST_RE.fullmatch(digest) or not isinstance(platform, dict):
            raise ValueError("Invalid platform digest entry in multi-arch index")
        key = (str(platform.get("os") or ""), str(platform.get("architecture") or ""))
        if key in platform_digests:
            raise ValueError(f"Duplicate platform in multi-arch index: {key}")
        platform_digests[key] = digest
    return index_digest, platform_digests


def verify_multiarch_index(
    *,
    index_file: Path,
    expected_amd64_digest: str,
    expected_arm64_digest: str,
) -> dict[str, object]:
    """Verify multi-arch OCI index references strictly the verified amd64 and arm64 digests."""
    for digest in (expected_amd64_digest, expected_arm64_digest):
        if not DIGEST_RE.fullmatch(digest):
            raise ValueError(f"Invalid expected child digest: {digest!r}")
    if expected_amd64_digest == expected_arm64_digest:
        raise ValueError("AMD64 and ARM64 manifest digests cannot be identical")
    raw = _read_bounded_bytes(index_file)
    index_digest, platform_digests = _parse_index_platforms(raw)
    expected = {
        ("linux", "amd64"): expected_amd64_digest,
        ("linux", "arm64"): expected_arm64_digest,
    }
    if platform_digests != expected:
        raise ValueError(
            f"Multi-arch index platforms {platform_digests} do not match expected {expected}"
        )
    return {
        "index_digest": index_digest,
        "amd64_digest": expected_amd64_digest,
        "arm64_digest": expected_arm64_digest,
    }


def verify_alias_parity(
    *,
    alias_index_file: Path,
    expected_index_digest: str,
    expected_amd64_digest: str | None = None,
    expected_arm64_digest: str | None = None,
) -> dict[str, object]:
    """Verify moving alias tag resolves identically to the verified multi-arch index."""
    if not DIGEST_RE.fullmatch(expected_index_digest):
        raise ValueError("Invalid expected index digest")
    raw = _read_bounded_bytes(alias_index_file)
    actual_digest, platform_digests = _parse_index_platforms(raw)
    if actual_digest != expected_index_digest:
        raise ValueError(
            f"Moving alias index digest {actual_digest} != verified index {expected_index_digest}"
        )
    if expected_amd64_digest and platform_digests.get(("linux", "amd64")) != expected_amd64_digest:
        raise ValueError("Moving alias linux/amd64 digest mismatch")
    if expected_arm64_digest and platform_digests.get(("linux", "arm64")) != expected_arm64_digest:
        raise ValueError("Moving alias linux/arm64 digest mismatch")
    return {"verified": True, "index_digest": actual_digest}


def _write_github_output(path: Path | None, values: dict[str, str]) -> None:
    if path is None:
        return
    with path.open("a", encoding="utf-8") as stream:
        for key, value in values.items():
            if not re.fullmatch(r"[a-z0-9_]+", key) or "\n" in value:
                raise ValueError("Invalid GITHUB_OUTPUT entry")
            stream.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_local = subparsers.add_parser("verify-local-evidence")
    p_local.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    p_local.add_argument("--version", required=True)
    p_local.add_argument("--revision", required=True)
    p_local.add_argument("--image-id-file", type=Path, required=True)
    p_local.add_argument("--trivy-report", type=Path, required=True)
    p_local.add_argument("--triage-report", type=Path, required=True)
    p_local.add_argument("--rpm-inventory", type=Path, required=True)
    p_local.add_argument("--sbom", type=Path, required=True)
    p_local.add_argument("--kdc-surface", type=Path, required=True)
    p_local.add_argument("--dockerfile", type=Path, default=ROOT / "Dockerfile")

    p_arch = subparsers.add_parser("verify-pushed-arch")
    p_arch.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    p_arch.add_argument("--manifest-file", type=Path, required=True)
    p_arch.add_argument("--expected-config-digest", required=True)
    p_arch.add_argument("--expected-manifest-digest")
    p_arch.add_argument("--github-output", type=Path)

    p_idx = subparsers.add_parser("verify-multiarch-index")
    p_idx.add_argument("--index-file", type=Path, required=True)
    p_idx.add_argument("--expected-amd64-digest", required=True)
    p_idx.add_argument("--expected-arm64-digest", required=True)
    p_idx.add_argument("--github-output", type=Path)

    p_alias = subparsers.add_parser("verify-alias-parity")
    p_alias.add_argument("--alias-index-file", type=Path, required=True)
    p_alias.add_argument("--expected-index-digest", required=True)
    p_alias.add_argument("--expected-amd64-digest")
    p_alias.add_argument("--expected-arm64-digest")

    args = parser.parse_args(argv)
    try:
        if args.command == "verify-local-evidence":
            result = verify_local_evidence(
                arch=args.arch,
                version=args.version,
                revision=args.revision,
                image_id_file=args.image_id_file,
                trivy_report=args.trivy_report,
                triage_report=args.triage_report,
                rpm_inventory_path=args.rpm_inventory,
                sbom_path=args.sbom,
                kdc_surface_path=args.kdc_surface,
                dockerfile_path=args.dockerfile,
            )
        elif args.command == "verify-pushed-arch":
            result = verify_pushed_arch_manifest(
                arch=args.arch,
                manifest_file=args.manifest_file,
                expected_config_digest=args.expected_config_digest,
                expected_manifest_digest=args.expected_manifest_digest,
            )
            _write_github_output(
                args.github_output,
                {
                    "manifest_digest": result["manifest_digest"],
                    "config_digest": result["config_digest"],
                },
            )
        elif args.command == "verify-multiarch-index":
            result = verify_multiarch_index(
                index_file=args.index_file,
                expected_amd64_digest=args.expected_amd64_digest,
                expected_arm64_digest=args.expected_arm64_digest,
            )
            _write_github_output(args.github_output, {"index_digest": str(result["index_digest"])})
        else:
            result = verify_alias_parity(
                alias_index_file=args.alias_index_file,
                expected_index_digest=args.expected_index_digest,
                expected_amd64_digest=args.expected_amd64_digest,
                expected_arm64_digest=args.expected_arm64_digest,
            )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, KeyError, OSError, RuntimeError, Exception) as exc:
        print(f"RELEASE MANIFEST VERIFICATION FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
