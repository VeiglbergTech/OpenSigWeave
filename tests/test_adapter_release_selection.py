"""Offline automatic selection through real signed release metadata."""
import base64
import os
from pathlib import Path
import tempfile
import time
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from tests import legacy_adapter_release_selection as resolver
from scripts import adapter_distribution as dist, adapter_package as pkg


class ReleaseSelectionTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.source = self.root / "source"
        for name in pkg.ASSETS:
            p = self.source / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(("fixture: " + name).encode())
        self.private = self.root / "ephemeral.pem"
        self.private.write_bytes(pkg._openssl("genpkey", "-algorithm", "Ed25519"))
        self.private.chmod(0o600)
        self.public = pkg._openssl("pkey", "-in", str(self.private), "-pubout")
        self.pin = pkg._key_id(self.public, self.root)
        self.env = {"OSW_RELEASE_TAG": "2026.12-beta", "OSW_RELEASE_SHA": "a"*40,
                    "OSW_ADAPTER_PUBLISHER_PUBLIC_KEY_B64": base64.b64encode(self.public).decode(),
                    "OSW_ADAPTER_PUBLISHER_KEY_ID": self.pin}
        stack.enter_context(patch.dict(os.environ, self.env))
        stack.enter_context(patch.object(resolver, "_cache", None))
        self.now = int(time.time())
        self.facts = dict(zip(pkg.PROFILE_FIELDS, ("ubuntu", "24.04", "x86_64", "3.12.3",
                     "255", "2.40.0", "b"*40, "4.2.3", "2026.12-beta")))
        self.facts["rspamd_capabilities"] = ["rspamadm_configtest"]
        self.rows = {}
        self.assets = {}
        self.real_page = dist._release_page
        self.fetch = stack.enter_context(patch.object(dist, "download", side_effect=self.download))
        stack.enter_context(patch.object(dist, "_release_page",
                            side_effect=lambda page: list(self.rows.values()) if page == 1 else []))
        stack.enter_context(patch.object(dist, "_api", side_effect=self.api))
        stack.enter_context(patch.object(dist, "_tag_commit", return_value="b"*40))

    def publish(self, version, *, facts=None, channel="beta", corrupt=False, expired=False):
        facts = facts or self.facts
        identity = pkg.release_id(version, channel)
        issued = self.now - 7200 if expired else self.now - 1
        profile = {key: facts[key] for key in pkg.PROFILE_FIELDS}
        raw, archive = pkg.build(self.source, adapter_version=version, manager_version="0.1.0",
            channel=channel, revision="b"*40, sequence=int(version.split(".")[1])+1,
            issued_at=issued, expires_at=issued+3600, key_id=self.pin,
            profiles=[dict(profile, evidence_commit="b"*40, evidence_run_id=123)],
            acceptance_sha256="c"*64)
        bootstrap = b"fixture not executable"
        manifest = pkg.decode(raw)
        manifest["bootstrap"] = {"name": identity+".bootstrap.py", "size": len(bootstrap),
                                 "sha256": pkg.digest(bootstrap)}
        raw = pkg.canonical(manifest)
        signature, _ = pkg.sign_manifest(raw, self.private)
        if corrupt:
            signature = bytes([signature[0]^1])+signature[1:]
        entries = []
        for suffix, data in ((".manifest.json", raw), (".manifest.sig", signature),
                             (".bootstrap.py", bootstrap), (".tar.gz", archive)):
            name = identity+suffix
            url = dist.GITHUB+"/releases/download/"+identity+"/"+name
            self.assets[url] = data
            entries.append({"name": name, "state": "uploaded", "size": len(data),
                            "digest": "sha256:"+pkg.digest(data), "browser_download_url": url})
        self.rows[identity] = {"tag_name": identity, "draft": False,
                               "prerelease": channel=="beta", "published_at": "fixture",
                               "assets": entries}
        return manifest

    def api(self, path):
        return self.rows[path.rsplit("/", 1)[-1]]

    def download(self, url, *, limit, asset=False):
        self.assertTrue(asset)
        data = self.assets[url]
        self.assertLessEqual(len(data), limit)
        return data

    def test_transport_failure_is_distinct_from_invalid_signature_and_cached(self):
        # Exercise the actual JSON pagination error boundary.
        with patch.object(dist, "_release_page", self.real_page):
            self.fetch.side_effect = pkg.PackageError("GITHUB_DOWNLOAD_UNAVAILABLE")
            for _ in range(2):
                self.assertEqual(resolver.resolve_release().status, "discovery_unavailable")
            self.fetch.assert_called_once()

    def test_bundled_key_requires_canonical_public_bytes_and_matching_pin(self):
        from scripts import adapter_publisher
        path = self.root / "publisher.json"
        with patch.object(adapter_publisher, "PUBLISHER_FILE", path), patch.dict(os.environ,
                {"OSW_ADAPTER_PUBLISHER_KEY_ID": "", "OSW_ADAPTER_PUBLISHER_PUBLIC_KEY_B64": ""}):
            self.assertEqual(resolver.resolve_release().status, "publisher_unconfigured")
            def write(data, pin):
                path.write_bytes(pkg.canonical({"public_key_pem_b64": base64.b64encode(data).decode(),
                                                "key_id": pin}))
            write(self.public, "e"*64)
            self.assertEqual(resolver.resolve_release().status, "publisher_invalid")
            write(self.public + b"extra", self.pin)
            self.assertEqual(resolver.resolve_release().status, "publisher_invalid")
            write(self.public, self.pin)
            self.publish("0.1.0")
            self.assertTrue(resolver.resolve_release().verified)

    def test_select_latest_compatible_without_downloading_archive_or_bootstrap(self):
        self.publish("0.3.0", facts=dict(self.facts, engine_version="2027.01-beta"))
        compatible_future = self.publish("0.2.0", facts=dict(self.facts, rspamd="4.3.0"))
        self.publish("0.1.0")
        self.publish("0.9.0", channel="stable", facts=dict(self.facts, engine_version="2026.12"))
        selected = resolver.resolve_release()
        self.assertTrue(selected.verified)
        self.assertEqual(selected.version, "0.2.0")
        matched = resolver.resolve_release(detected=self.facts)
        self.assertTrue(matched.verified)
        self.assertEqual(matched.version, "0.2.0")
        self.assertEqual(matched.bootstrap_sha256, compatible_future["bootstrap"]["sha256"])
        self.assertEqual(matched.compatibility_scope, "host_reported_profile")
        self.assertEqual(matched.channel, "beta")
        self.assertTrue(all(call.args[0].endswith((".manifest.json", ".manifest.sig"))
                            for call in self.fetch.call_args_list))
        count = self.fetch.call_count
        self.assertEqual(resolver.resolve_release(detected=self.facts, allow_network=False), matched)
        self.assertEqual(self.fetch.call_count, count)
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "2026.12"}):
            self.assertEqual(resolver.resolve_release().version, "0.9.0")
            self.assertEqual(resolver.resolve_release().channel, "stable")

    def test_missing_trust_wrong_key_unknown_build_and_no_release_block(self):
        with patch.dict(os.environ, {"OSW_ADAPTER_PUBLISHER_PUBLIC_KEY_B64": ""}):
            self.assertEqual(resolver.resolve_release().status, "publisher_unconfigured")
        with patch.dict(os.environ, {"OSW_ADAPTER_PUBLISHER_KEY_ID": "f"*64}):
            self.assertEqual(resolver.resolve_release().status, "publisher_invalid")
        with patch.dict(os.environ, {"OSW_RELEASE_TAG": "beta"}):
            self.assertEqual(resolver.resolve_release().status, "engine_identity_unavailable")
        self.assertEqual(resolver.resolve_release(allow_network=False).status, "not_checked")
        self.assertEqual(resolver.resolve_release().status, "no_published_release")
        self.fetch.assert_not_called()

    def test_invalid_newer_signature_or_expiry_does_not_fall_back(self):
        self.publish("0.1.0")
        self.publish("0.2.0", corrupt=True)
        result = resolver.resolve_release()
        self.assertEqual(result.status, "verification_failed")
        self.assertFalse(result.verified)
        self.assertTrue(all("0.1.0" not in call.args[0] for call in self.fetch.call_args_list))
        self.publish("0.2.0", expired=True)
        with patch.object(resolver, "_cache", None):
            self.assertEqual(resolver.resolve_release().status, "verification_failed")

    def test_rspamd_version_is_not_a_release_match_and_expired_cache_fails_closed(self):
        self.publish("0.1.0")
        self.assertTrue(resolver.resolve_release().verified)
        qualified_unknown = resolver.resolve_release(detected=dict(self.facts, rspamd="9.9.9"))
        self.assertTrue(qualified_unknown.verified)
        self.assertEqual(qualified_unknown.version, "0.1.0")
        with patch.object(resolver.time, "time", return_value=self.now+3601):
            self.assertFalse(resolver.resolve_release(allow_network=False).verified)


if __name__ == "__main__":
    unittest.main()
