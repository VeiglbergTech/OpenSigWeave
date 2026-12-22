"""Fail-closed tests for immutable Tumbleweed mirror verification and refresh."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from scripts.tumbleweed_base_mirror import (
    DEFAULT_LOCK,
    MIRROR_IMAGE,
    PREDICATE_TYPE,
    UPSTREAM_IMAGE,
    MirrorError,
    load_lock,
    manifest_digest,
    platform_children,
    refresh_mirror,
    verify_attestation_document,
    verify_lock_and_dockerfile,
    verify_retained_mirror,
)


def _index() -> bytes:
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "digest": "sha256:" + "a" * 64,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "platform": {"architecture": "amd64", "os": "linux"},
                },
                {
                    "digest": "sha256:" + "b" * 64,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "platform": {"architecture": "arm64", "os": "linux", "variant": "v8"},
                },
            ],
        },
        separators=(",", ":"),
    ).encode()


class TumbleweedBaseMirrorTests(unittest.TestCase):
    def test_lock_and_dockerfile_require_the_current_retained_private_mirror_digest(self):
        lock = load_lock(DEFAULT_LOCK)
        dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
        result = verify_lock_and_dockerfile(dockerfile, lock)
        self.assertEqual(result["upstream_image"], UPSTREAM_IMAGE)
        self.assertEqual(result["mirror_image"], MIRROR_IMAGE)
        self.assertEqual(result["digest"], lock["current_digest"])

        with self.assertRaisesRegex(MirrorError, "retained mirror lock"):
            verify_lock_and_dockerfile(dockerfile.replace(lock["current_digest"], "sha256:" + "0" * 64), lock)
        with self.assertRaisesRegex(MirrorError, "official openSUSE Tumbleweed origin"):
            verify_lock_and_dockerfile(
                dockerfile.replace(UPSTREAM_IMAGE, "registry.untrusted.example.invalid/opensuse/tumbleweed"), lock
            )

    def test_lock_rejects_missing_platform_or_unretained_current_digest(self):
        lock_text = DEFAULT_LOCK.read_text(encoding="utf-8")
        bad_platforms = json.loads(lock_text)
        current = bad_platforms["current_digest"]
        bad_platforms["manifests"][current]["platforms"].pop("linux/arm64")
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "lock.json"
            path.write_text(json.dumps(bad_platforms), encoding="utf-8")
            with self.assertRaisesRegex(MirrorError, "must cover linux/amd64 and linux/arm64"):
                load_lock(path)

            no_current = json.loads(lock_text)
            no_current["retained_digests"] = []
            path.write_text(json.dumps(no_current), encoding="utf-8")
            with self.assertRaisesRegex(MirrorError, "invalid current or retained"):
                load_lock(path)

    def test_index_digest_and_both_architecture_children_are_checked(self):
        raw = _index()
        digest = manifest_digest(raw)
        children = platform_children(raw, digest)
        self.assertEqual(set(children), {"linux/amd64", "linux/arm64"})
        with self.assertRaisesRegex(MirrorError, "does not match expected index digest"):
            platform_children(raw, "sha256:" + "f" * 64)
        single_arch = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
            "manifests": [{
                "digest": "sha256:" + "a" * 64,
                "platform": {"architecture": "amd64", "os": "linux"},
            }],
        }).encode()
        with self.assertRaisesRegex(MirrorError, "must provide exactly"):
            platform_children(single_arch, manifest_digest(single_arch))

    def test_signed_provenance_must_bind_official_source_and_mirror_digest(self):
        lock = load_lock(DEFAULT_LOCK)
        digest = lock["current_digest"]
        platforms = lock["manifests"][digest]["platforms"]
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": MIRROR_IMAGE, "digest": {"sha256": digest.removeprefix("sha256:")}}],
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "source": {"image": UPSTREAM_IMAGE, "digest": digest},
                "mirror": {"image": MIRROR_IMAGE, "digest": digest},
                "platforms": platforms,
            },
        }
        result = [{"payload": base64.b64encode(json.dumps(statement).encode()).decode()}]
        raw = json.dumps(result).encode()
        self.assertEqual(verify_attestation_document(raw, lock)["predicateType"], PREDICATE_TYPE)
        statement["predicate"]["source"]["image"] = "registry.untrusted.example.invalid/image"
        tampered = [{"payload": base64.b64encode(json.dumps(statement).encode()).decode()}]
        with self.assertRaisesRegex(MirrorError, "No verified provenance statement"):
            verify_attestation_document(json.dumps(tampered).encode(), lock)

    def test_retention_check_requires_digest_and_append_only_retention_tag(self):
        raw = _index()
        digest = manifest_digest(raw)
        children = platform_children(raw, digest)
        lock = {
            "current_digest": digest,
            "retained_digests": [digest],
            "manifests": {digest: {"platforms": children}},
        }
        seen: list[str] = []

        def fake_raw(image_ref):
            seen.append(image_ref)
            return raw

        with patch("scripts.tumbleweed_base_mirror._skopeo_raw", side_effect=fake_raw):
            report = verify_retained_mirror(lock)
        self.assertEqual(report["retained_manifest_count"], 1)
        self.assertEqual(len(seen), 2)
        self.assertTrue(seen[0].endswith("@" + digest))
        self.assertTrue(seen[1].endswith(":upstream-" + digest.removeprefix("sha256:")))

        def missing_tag(image_ref):
            if "@" in image_ref:
                return raw
            raise MirrorError("missing retention tag")

        with patch("scripts.tumbleweed_base_mirror._skopeo_raw", side_effect=missing_tag):
            with self.assertRaisesRegex(MirrorError, "missing retention tag"):
                verify_retained_mirror(lock)

    def test_refresh_copies_all_architectures_preserving_digest_and_never_overwrites(self):
        lock = load_lock(DEFAULT_LOCK)
        raw = _index()
        digest = manifest_digest(raw)
        calls: list[list[str]] = []

        def fake_run(command, **_kwargs):
            calls.append(command)
            ref = command[-1]
            if command[:3] == ["skopeo", "inspect", "--raw"]:
                if ref.endswith(":latest") or ref.endswith("@" + digest):
                    return subprocess.CompletedProcess(command, 0, stdout=raw, stderr=b"")
                if ref.endswith(":upstream-" + digest.removeprefix("sha256:")):
                    if sum(1 for item in calls if item[:3] == ["skopeo", "inspect", "--raw"] and item[-1] == ref) == 1:
                        return subprocess.CompletedProcess(command, 1, stdout=b"", stderr=b"manifest unknown: status code 404")
                    return subprocess.CompletedProcess(command, 0, stdout=raw, stderr=b"")
            if command[:3] == ["skopeo", "copy", "--all"]:
                return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected command: {command}")

        with patch("scripts.tumbleweed_base_mirror.subprocess.run", side_effect=fake_run):
            receipt = refresh_mirror(digest, lock)
        self.assertEqual(receipt["source"]["digest"], digest)
        self.assertEqual(receipt["mirror"]["digest"], digest)
        self.assertEqual(set(receipt["platforms"]), {"linux/amd64", "linux/arm64"})
        copy_call = next(command for command in calls if command[:3] == ["skopeo", "copy", "--all"])
        self.assertIn("--preserve-digests", copy_call)
        self.assertIn(f"docker://{UPSTREAM_IMAGE}@{digest}", copy_call)

    def test_refresh_fails_if_official_latest_or_existing_tag_does_not_match(self):
        lock = load_lock(DEFAULT_LOCK)
        raw = _index()
        digest = manifest_digest(raw)
        wrong = json.dumps({"schemaVersion": 2, "manifests": []}).encode()

        def latest_moved(command, **_kwargs):
            if command[:3] == ["skopeo", "inspect", "--raw"]:
                return subprocess.CompletedProcess(command, 0, stdout=wrong, stderr=b"")
            raise AssertionError(command)

        with patch("scripts.tumbleweed_base_mirror.subprocess.run", side_effect=latest_moved):
            with self.assertRaisesRegex(MirrorError, "no longer the official latest"):
                refresh_mirror(digest, lock)

        def tag_conflict(command, **_kwargs):
            if command[:3] == ["skopeo", "inspect", "--raw"]:
                if command[-1].endswith(":latest") or command[-1].endswith("@" + digest):
                    return subprocess.CompletedProcess(command, 0, stdout=raw, stderr=b"")
                return subprocess.CompletedProcess(command, 0, stdout=wrong, stderr=b"")
            raise AssertionError(command)

        with patch("scripts.tumbleweed_base_mirror.subprocess.run", side_effect=tag_conflict):
            with self.assertRaisesRegex(MirrorError, "refusing overwrite"):
                refresh_mirror(digest, lock)


if __name__ == "__main__":
    unittest.main()
