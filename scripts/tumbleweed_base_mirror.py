#!/usr/bin/env python3
"""Verify and safely refresh the retained openSUSE Tumbleweed OCI mirror."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCK = ROOT / "security" / "tumbleweed-base-image.json"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PLATFORMS = frozenset({"linux/amd64", "linux/arm64"})
PREDICATE_TYPE = "https://opensigweave.dev/attestation/tumbleweed-base/v1"
UPSTREAM_IMAGE = "registry.opensuse.org/opensuse/tumbleweed"
MIRROR_IMAGE = "ghcr.io/veiglbergtech/opensigweave-tumbleweed-base"


class MirrorError(RuntimeError):
    """A mirror state or operation failed closed."""


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and DIGEST_RE.fullmatch(value) is not None


def load_lock(path: Path = DEFAULT_LOCK) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise MirrorError("Tumbleweed mirror lock is missing or unsafe")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MirrorError(f"Tumbleweed mirror lock cannot be read: {exc}") from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise MirrorError("Unsupported Tumbleweed mirror lock schema")
    if value.get("upstream_image") != UPSTREAM_IMAGE or value.get("mirror_image") != MIRROR_IMAGE:
        raise MirrorError("Tumbleweed source or mirror is outside the approved registry policy")
    current = value.get("current_digest")
    retained = value.get("retained_digests")
    manifests = value.get("manifests")
    if not _is_digest(current) or not isinstance(retained, list) or not retained:
        raise MirrorError("Tumbleweed mirror lock has invalid current or retained digest data")
    if any(not _is_digest(digest) for digest in retained):
        raise MirrorError("Tumbleweed mirror lock has an invalid retained digest")
    if current not in retained or len(retained) != len(set(retained)):
        raise MirrorError("Current digest must occur exactly once in the retained digest catalog")
    if not isinstance(manifests, dict) or set(retained) != set(manifests):
        raise MirrorError("Retained digest catalog and manifest records do not match")
    for digest in retained:
        record = manifests.get(digest)
        if not _is_digest(digest) or not isinstance(record, dict):
            raise MirrorError("Retained digest record is malformed")
        children = record.get("platforms")
        if not isinstance(children, dict) or set(children) != PLATFORMS:
            raise MirrorError(f"Retained manifest {digest} must cover linux/amd64 and linux/arm64")
        if any(not _is_digest(child) for child in children.values()):
            raise MirrorError(f"Retained manifest {digest} has an invalid platform digest")
    attestation = value.get("attestation")
    if not isinstance(attestation, dict) or attestation.get("predicate_type") != PREDICATE_TYPE:
        raise MirrorError("Tumbleweed provenance attestation policy is missing or invalid")
    if attestation.get("signer_workflow") != ".github/workflows/security.yml":
        raise MirrorError("Tumbleweed provenance signer workflow is not the trusted workflow")
    if attestation.get("signer_ref") != "refs/heads/dev":
        raise MirrorError("Tumbleweed provenance signer ref is not protected dev")
    if attestation.get("oidc_issuer") != "https://token.actions.githubusercontent.com":
        raise MirrorError("Tumbleweed provenance OIDC issuer is not GitHub Actions")
    retention = value.get("retention_policy")
    if (
        not isinstance(retention, dict)
        or retention.get("mode") != "append_only_digest_catalog"
        or retention.get("require_private_package") is not True
        or retention.get("require_repository_reader") != "VeiglbergTech/OpenSigWeave"
        or retention.get("require_no_automatic_cleanup") is not True
        or retention.get("require_delete_permission_restricted") is not True
        or retention.get("manual_refresh_environment") != "tumbleweed-base-mirror"
    ):
        raise MirrorError("Private mirror append-only and retention policy is missing or unsafe")
    return value


def manifest_digest(raw: bytes) -> str:
    if not raw:
        raise MirrorError("Registry returned an empty OCI manifest")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def platform_children(raw: bytes, expected_digest: str) -> dict[str, str]:
    if manifest_digest(raw) != expected_digest:
        raise MirrorError(f"Manifest body does not match expected index digest {expected_digest}")
    try:
        index = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise MirrorError("OCI manifest index is not valid JSON") from exc
    descriptors = index.get("manifests") if isinstance(index, dict) else None
    media_type = index.get("mediaType") if isinstance(index, dict) else None
    if (
        not isinstance(descriptors, list)
        or index.get("schemaVersion") != 2
        or media_type not in {
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        }
    ):
        raise MirrorError("Tumbleweed source must be a multi-architecture OCI index")
    children: dict[str, str] = {}
    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            raise MirrorError("OCI index contains an invalid descriptor")
        platform = descriptor.get("platform") or {}
        if platform.get("os") != "linux":
            continue
        arch = platform.get("architecture")
        key = f"linux/{arch}" if arch in {"amd64", "arm64"} else None
        if key is None:
            continue
        digest = descriptor.get("digest")
        if key in children or not _is_digest(digest):
            raise MirrorError(f"OCI index has a duplicate or invalid {key} descriptor")
        children[key] = digest
    if set(children) != PLATFORMS:
        raise MirrorError(
            "Tumbleweed OCI index must provide exactly the required linux/amd64 and linux/arm64 manifests"
        )
    return children


def verify_lock_and_dockerfile(dockerfile_text: str, lock: dict[str, Any]) -> dict[str, str]:
    current = lock["current_digest"]
    escaped = re.escape(MIRROR_IMAGE)
    from_matches = re.findall(
        rf"(?m)^FROM\s+{escaped}@({DIGEST_RE.pattern[1:-1]})\s+AS\s+osw-builder\b",
        dockerfile_text,
    )
    base_name = re.search(
        r'(?m)^LABEL\s+org\.opencontainers\.image\.base\.name="([^"]+)"', dockerfile_text
    )
    base_digest = re.search(
        r'org\.opencontainers\.image\.base\.digest="(sha256:[0-9a-f]{64})"', dockerfile_text
    )
    mirror_label = re.search(
        r'org\.opencontainers\.image\.base\.mirror="([^"]+)"', dockerfile_text
    )
    if len(from_matches) != 1 or not base_name or not base_digest or not mirror_label:
        raise MirrorError("Dockerfile must have one digest-pinned mirror FROM and official-origin labels")
    if from_matches[0] != current or base_digest.group(1) != current:
        raise MirrorError("Dockerfile base digest does not match the retained mirror lock")
    if base_name.group(1) != UPSTREAM_IMAGE:
        raise MirrorError("Dockerfile must identify the official openSUSE Tumbleweed origin")
    if mirror_label.group(1) != MIRROR_IMAGE:
        raise MirrorError("Dockerfile mirror label does not match the approved registry")
    return {"upstream_image": UPSTREAM_IMAGE, "mirror_image": MIRROR_IMAGE, "digest": current}


def verify_attestation_document(
    raw: bytes,
    lock: dict[str, Any],
    *,
    expected_digest: str | None = None,
    expected_platforms: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate the signed payload emitted by ``cosign verify-attestation``.

    Signature and certificate validation is performed by cosign before this
    parser runs. This function checks the decoded in-toto subject and predicate.
    """
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise MirrorError("Verified cosign output is not valid JSON") from exc
    entries = document if isinstance(document, list) else [document]
    expected_digest = expected_digest or lock["current_digest"]
    expected_platforms = expected_platforms or lock["manifests"][expected_digest]["platforms"]
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("payload"), str):
            continue
        try:
            statement = json.loads(base64.b64decode(entry["payload"], validate=True).decode("utf-8"))
        except (ValueError, UnicodeError, json.JSONDecodeError):
            continue
        if not isinstance(statement, dict) or statement.get("predicateType") != PREDICATE_TYPE:
            continue
        subjects = statement.get("subject")
        if not isinstance(subjects, list):
            continue
        matching = any(
            isinstance(subject, dict)
            and subject.get("name") == MIRROR_IMAGE
            and isinstance(subject.get("digest"), dict)
            and subject["digest"].get("sha256") == expected_digest.removeprefix("sha256:")
            for subject in subjects
        )
        predicate = statement.get("predicate")
        source = predicate.get("source") if isinstance(predicate, dict) else None
        mirror = predicate.get("mirror") if isinstance(predicate, dict) else None
        if (
            matching
            and isinstance(predicate, dict)
            and isinstance(source, dict)
            and isinstance(mirror, dict)
            and source.get("image") == UPSTREAM_IMAGE
            and source.get("digest") == expected_digest
            and mirror.get("image") == MIRROR_IMAGE
            and mirror.get("digest") == expected_digest
            and predicate.get("platforms") == expected_platforms
        ):
            return statement
    raise MirrorError("No verified provenance statement matches the retained digest and platform catalog")


def _skopeo_raw(image_ref: str) -> bytes:
    completed = subprocess.run(
        ["skopeo", "inspect", "--raw", f"docker://{image_ref}"],
        capture_output=True,
        check=False,
        timeout=120,
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip().splitlines()
        safe_detail = detail[-1][:240] if detail else "registry request failed"
        raise MirrorError(f"Cannot inspect required manifest {image_ref}: {safe_detail}")
    return completed.stdout


def verify_retained_mirror(lock: dict[str, Any]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for digest in lock["retained_digests"]:
        record = lock["manifests"][digest]
        raw = _skopeo_raw(f"{MIRROR_IMAGE}@{digest}")
        children = platform_children(raw, digest)
        if children != record["platforms"]:
            raise MirrorError(f"Mirror child manifests for retained digest {digest} differ from verified source")
        retention_tag = _skopeo_raw(f"{MIRROR_IMAGE}:{_tag_for_digest(digest)}")
        if manifest_digest(retention_tag) != digest:
            raise MirrorError(f"Retention tag for retained digest {digest} is missing or points to other content")
        results.append({"digest": digest, "platforms": children, "retained": True})
    return {"mirror": MIRROR_IMAGE, "retained_manifest_count": len(results), "manifests": results}


def _tag_for_digest(digest: str) -> str:
    return "upstream-" + digest.removeprefix("sha256:")


def refresh_mirror(source_digest: str, lock: dict[str, Any]) -> dict[str, Any]:
    """Copy one current official multi-arch digest into a new write-once mirror tag."""
    if not _is_digest(source_digest):
        raise MirrorError("Refresh requires an explicit sha256 source digest")
    latest_raw = _skopeo_raw(f"{UPSTREAM_IMAGE}:latest")
    latest_digest = manifest_digest(latest_raw)
    if latest_digest != source_digest:
        raise MirrorError("Requested source digest is no longer the official latest manifest; refresh must be reviewed again")
    source_raw = _skopeo_raw(f"{UPSTREAM_IMAGE}@{source_digest}")
    children = platform_children(source_raw, source_digest)
    target_tag = f"{MIRROR_IMAGE}:{_tag_for_digest(source_digest)}"
    try:
        existing_raw = _skopeo_raw(target_tag)
    except MirrorError as exc:
        if "manifest unknown" not in str(exc).lower() and "status code 404" not in str(exc).lower():
            raise
        completed = subprocess.run(
            [
                "skopeo", "copy", "--all", "--preserve-digests",
                f"docker://{UPSTREAM_IMAGE}@{source_digest}",
                f"docker://{target_tag}",
            ],
            capture_output=True,
            check=False,
            timeout=900,
        )
        if completed.returncode != 0:
            lines = completed.stderr.decode("utf-8", errors="replace").strip().splitlines()
            detail = lines[-1][:240] if lines else "skopeo copy failed"
            raise MirrorError(f"Digest-preserving mirror copy failed: {detail}")
    else:
        if manifest_digest(existing_raw) != source_digest:
            raise MirrorError("Digest-derived mirror tag already exists with different content; refusing overwrite")
    mirrored_raw = _skopeo_raw(target_tag)
    if manifest_digest(mirrored_raw) != source_digest:
        raise MirrorError("Mirrored OCI index digest differs from the verified official source")
    mirrored_children = platform_children(mirrored_raw, source_digest)
    if mirrored_children != children:
        raise MirrorError("Mirrored architecture manifests differ from the official source")
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {
        "schema_version": 1,
        "source": {"image": UPSTREAM_IMAGE, "discovery_tag": "latest", "digest": source_digest},
        "mirror": {"image": MIRROR_IMAGE, "tag": _tag_for_digest(source_digest), "digest": source_digest},
        "platforms": children,
        "copy": {"tool": "skopeo copy --all --preserve-digests", "verified_at": timestamp},
        "retention": {
            "append_only_tag": True,
            "existing_tag_overwrite": False,
            "preexisting_catalog_count": len(lock["retained_digests"]),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    verify = subparsers.add_parser("verify", help="Check the full retained digest catalog against the mirror")
    verify.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    verify.add_argument("--attestation-json", type=Path)
    refresh = subparsers.add_parser("refresh", help="Copy an explicit official digest into a new mirror tag")
    refresh.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    refresh.add_argument("--source-digest", required=True)
    refresh.add_argument("--receipt", type=Path, required=True)
    attestation = subparsers.add_parser("verify-attestation", help="Validate a cosign-verified mirror provenance statement")
    attestation.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    attestation.add_argument("--attestation-json", type=Path, required=True)
    attestation.add_argument("--source-digest", required=True)
    attestation.add_argument("--platforms-json", required=True)
    args = parser.parse_args(argv)
    try:
        lock = load_lock(args.lock)
        if args.command == "verify":
            result = verify_retained_mirror(lock)
            if args.attestation_json is not None:
                if args.attestation_json.is_symlink() or not args.attestation_json.is_file():
                    raise MirrorError("Verified cosign attestation output is missing or unsafe")
                verify_attestation_document(args.attestation_json.read_bytes(), lock)
                result["current_attestation"] = "verified"
            print(json.dumps(result, sort_keys=True))
        elif args.command == "refresh":
            result = refresh_mirror(args.source_digest, lock)
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps({"status": "verified_and_copied", "digest": args.source_digest,
                              "architectures": sorted(result["platforms"]), "receipt": str(args.receipt)}))
        else:
            if not _is_digest(args.source_digest):
                raise MirrorError("Attestation verification requires an explicit sha256 source digest")
            platforms = json.loads(args.platforms_json)
            if not isinstance(platforms, dict) or set(platforms) != PLATFORMS:
                raise MirrorError("Attestation verification requires exact linux/amd64 and linux/arm64 digests")
            if any(not _is_digest(digest) for digest in platforms.values()):
                raise MirrorError("Attestation verification received an invalid platform digest")
            if args.attestation_json.is_symlink() or not args.attestation_json.is_file():
                raise MirrorError("Verified cosign attestation output is missing or unsafe")
            verify_attestation_document(
                args.attestation_json.read_bytes(), lock,
                expected_digest=args.source_digest, expected_platforms=platforms,
            )
            print(json.dumps({"attestation": "verified", "digest": args.source_digest,
                              "platforms": sorted(platforms)}))
        return 0
    except (MirrorError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Tumbleweed mirror check failed closed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
