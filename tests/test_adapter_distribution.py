"""Distribution checks with fake GitHub responses; no online publication."""
from contextlib import nullcontext
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import adapter_distribution as dist
from scripts import adapter_package as pkg


def package(version="0.1.0", sequence=1, channel="beta", fingerprint="a"):
    return pkg.VerifiedPackage({
        "adapter_version": version, "sequence": sequence, "channel": channel,
        "release_id": pkg.release_id(version, channel), "source_commit": "b"*40,
    }, fingerprint*64, {name: name.encode() for name in pkg.ASSETS})


class DistributionTests(unittest.TestCase):
    @staticmethod
    def release_row(version, channel="beta", **changes):
        return dict({"tag_name": pkg.release_id(version, channel), "draft": False,
                     "prerelease": channel == "beta", "published_at": "fixture"}, **changes)

    def test_latest_uses_semver_and_channel_not_engine_release_order(self):
        rows = [self.release_row("0.9.0"), self.release_row("0.10.0"),
                self.release_row("9.0.0", "stable"),
                self.release_row("10.0.0", draft=True),
                {"tag_name": "2026.12-beta"}]
        with patch.object(dist, "_release_page", return_value=rows):
            self.assertEqual(dist.latest_version("beta"), "0.10.0")
            self.assertEqual(dist.latest_version("stable"), "9.0.0")

    def test_latest_does_not_fall_back_if_selected_release_verification_fails(self):
        facts = dict(zip(pkg.PROFILE_FIELDS, ("ubuntu", "24.04", "x86_64", "3.12.3",
                     "255", "2.40.0", "fixture-mailcow", "4.2.3", "2026.12-beta")))
        facts["rspamd_capabilities"] = ["rspamadm_configtest"]
        with patch.object(dist, "published_versions", return_value=["0.10.0", "0.9.0"]), \
             patch.object(dist, "fetch_release_metadata", side_effect=pkg.PackageError("INVALID_SIGNATURE")) as fetch:
            with self.assertRaisesRegex(pkg.PackageError, "INVALID_SIGNATURE"):
                dist.fetch_latest("beta", public_key=b"", pinned_key_id="a"*64, detected=facts)
            fetch.assert_called_once_with("0.10.0", "beta", public_key=b"", pinned_key_id="a"*64, now=None)

    def test_select_latest_authentic_engine_and_host_compatible_release(self):
        facts = dict(zip(pkg.PROFILE_FIELDS, ("ubuntu", "24.04", "x86_64", "3.12.3",
                     "255", "2.40.0", "fixture-mailcow", "4.2.3", "2026.12-beta")))
        facts["rspamd_capabilities"] = ["rspamadm_configtest"]
        def metadata(version, channel, **kwargs):
            row = {key: facts[key] for key in pkg.PROFILE_FIELDS}
            if version == "0.3.0":
                row["engine_version"] = "2027.01-beta"
            if version == "0.2.0":
                row["rspamd"] = "4.3.0"
            return dist.VerifiedReleaseMetadata({"adapter_version": version,
                       "compatibility": {"profiles": [row]}}, b"", b"", ("", 1, ""))
        options = dict(public_key=b"", pinned_key_id="a"*64, engine_version=facts["engine_version"])
        with patch.object(dist, "published_versions", return_value=["0.3.0", "0.2.0", "0.1.0"]), \
             patch.object(dist, "fetch_release_metadata", side_effect=metadata):
            self.assertEqual(dist.select_compatible_manifest("beta", **options).manifest["adapter_version"], "0.2.0")
            self.assertEqual(dist.select_compatible_manifest("beta", detected=facts, **options).manifest["adapter_version"], "0.2.0")
            with self.assertRaisesRegex(pkg.PackageError, "NO_COMPATIBLE"):
                dist.select_compatible_manifest("beta", **dict(options, engine_version="2025.01-beta"))

    def test_invalid_or_duplicate_channel_rows_block_discovery(self):
        for rows in ([self.release_row("0.1.0", prerelease=False)],
                     [self.release_row("0.1.0"), self.release_row("0.1.0")]):
            with patch.object(dist, "_release_page", return_value=rows):
                with self.assertRaises(pkg.PackageError):
                    dist.latest_version("beta")

    def test_installed_receipt_is_not_acceptance_history_and_requires_matching_state(self):
        from scripts.osw_adapter import Context, Discovery
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "receipt.json"
            ctx = Context("mailcow_rspamd", Path("/opt/mailcow"), "beta")
            state = Discovery("managed", "b"*40, integrity="verified")
            with patch.object(dist, "INSTALLED_RELEASE", path), \
                 patch.object(dist.manager, "_read_private", side_effect=lambda p, **kw: p.read_bytes() if p.exists() else None), \
                 patch.object(dist.manager, "_write_private", side_effect=lambda p, data, **kw: p.write_bytes(data)), \
                 patch.object(dist.manager, "_fsync_dir"):
                self.assertIsNone(dist.update_status(package(), ctx, state)["update_available"])
                dist.record_installed(package(), ctx, state)
                self.assertFalse(dist.update_status(package(), ctx, state)["update_available"])
                self.assertTrue(dist.update_status(package("0.2.0", 2), ctx, state)["update_available"])
                self.assertIsNone(dist.installed_receipt(ctx, Discovery("managed", "a"*40, integrity="verified")))
                self.assertIsNone(dist.installed_receipt(ctx, Discovery("damaged", "b"*40, integrity="failed")))
                dist.forget_installed_receipt()
                self.assertFalse(path.exists())

    def test_release_order_and_channel_independence(self):
        history = {"schema_version": 1, "channels": {
            "beta": {"sequence": 3, "version": "0.3.0", "manifest_sha256": "a"*64},
        }}
        self.assertFalse(dist.check_order(package("0.3.0", 3), history))
        self.assertTrue(dist.check_order(package("0.4.0", 4), history))
        self.assertTrue(dist.check_order(package(channel="stable"), history))
        for candidate in (package("0.2.0", 2), package("0.3.0", 4),
                          package("0.4.0", 3), package("0.3.0", 3, fingerprint="b"),
                          package("0.2.0", 5)):
            with self.subTest(candidate=candidate.manifest):
                with self.assertRaises(pkg.PackageError):
                    dist.check_order(candidate, history)

    def test_high_water_is_persisted_before_apply_and_exact_retry_allowed(self):
        history = {"schema_version": 1, "channels": {}}
        with patch.object(dist.manager, "lifecycle_lock", nullcontext), \
             patch.object(dist, "read_history", side_effect=lambda: history), \
             patch.object(dist.manager, "_write_private") as write:
            self.assertTrue(dist.accept(package()))
            self.assertEqual(json.loads(write.call_args.args[1])["channels"]["beta"]["sequence"], 1)
            self.assertFalse(dist.accept(package()))
            self.assertEqual(write.call_count, 1)

    def test_unapproved_origins_rejected_before_connection(self):
        for url in ("http://github.com/example", "https://github.com.evil.test/example",
                    "https://user@github.com/example", "https://github.com:444/example",
                    "https://github.com/example#fragment"):
            with patch.object(dist, "HTTPSConnection") as conn:
                with self.assertRaises(pkg.PackageError):
                    dist.download(url, limit=64, asset=True)
                conn.assert_not_called()

    def test_redirect_to_foreign_host_rejected(self):
        with patch.object(dist, "HTTPSConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 302
            response.getheader.return_value = "https://evil.example/asset"
            with self.assertRaisesRegex(pkg.PackageError, "ORIGIN"):
                dist.download("https://github.com/example", limit=64, asset=True)
            self.assertEqual(conn.call_count, 1)

    def test_size_bound_and_no_credentials(self):
        with patch.object(dist, "HTTPSConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.getheader.side_effect = lambda name: "65" if name == "Content-Length" else None
            with self.assertRaisesRegex(pkg.PackageError, "SIZE"):
                dist.download("https://api.github.com/example", limit=64)
            response.read.assert_not_called()
            headers = conn.return_value.request.call_args.kwargs["headers"]
            self.assertNotIn("Authorization", headers)

    def test_tag_commit_and_annotated_tag_validation(self):
        identity = pkg.release_id("0.1.0", "beta")
        with patch.object(dist, "_api", side_effect=[
            {"ref": "refs/tags/"+identity, "object": {"type": "tag", "sha": "a"*40}},
            {"sha": "a"*40, "tag": identity, "object": {"type": "commit", "sha": "b"*40}},
        ]):
            self.assertEqual(dist._tag_commit(identity), "b"*40)
        with patch.object(dist, "_api", return_value={"ref": "refs/tags/wrong"}):
            with self.assertRaises(pkg.PackageError):
                dist._tag_commit(identity)

    def test_draft_wrong_channel_and_missing_assets_are_refused(self):
        identity = pkg.release_id("0.1.0", "beta")
        base = {"tag_name": identity, "draft": False, "prerelease": True,
                "published_at": "fixture", "assets": []}
        for change in ({"draft": True}, {"prerelease": False}, {}):
            with patch.object(dist, "_api", return_value=dict(base, **change)), \
                 patch.object(dist, "_tag_commit", return_value="b"*40), \
                 patch.object(dist, "download") as download:
                with self.assertRaises(pkg.PackageError):
                    dist.fetch_release("0.1.0", "beta", public_key=b"", pinned_key_id="a"*64,
                                       detected={})
                download.assert_not_called()

    def test_stage_inventory_and_idempotent_reuse_with_drift_refusal(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            with patch.object(dist, "RELEASES", root), \
                 patch.object(dist.manager, "lifecycle_lock", nullcontext), \
                 patch.object(dist.manager, "_secure_dir"), \
                 patch.object(pkg, "_read_regular", side_effect=lambda path, limit, **kw: path.read_bytes()):
                first = dist.stage(package())
                self.assertEqual(dist.stage(package()), first)
                manifest = json.loads((first / ".opensigweave-mailcow-source.json").read_bytes())
                self.assertEqual(set(manifest["files"]), set(pkg.ASSETS))
                (first / pkg.ASSETS[0]).write_bytes(b"modified")
                with self.assertRaisesRegex(pkg.PackageError, "DRIFT"):
                    dist.stage(package())


if __name__ == "__main__":
    unittest.main()
