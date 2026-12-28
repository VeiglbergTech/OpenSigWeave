"""Regression tests for protected Rspamd runtime isolation and container-state reconciliation."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from scripts import mailcow_compose_snapshot as snap
from scripts import mailcow_rspamd_runtime as rt


class RspamdRuntimeIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "mailcow"
        self.root.mkdir(mode=0o755)
        self.runtime_dir = base / "adapter" / "rspamd-runtime"
        self.private_dir = base / "adapter" / "private"
        self.policy_dir = base / "adapter" / "policy"
        self.key_dir = self.private_dir / "engine-key"
        self.runtime_dir.parent.mkdir(mode=0o755)
        self.policy_dir.mkdir(mode=0o755)
        self.private_dir.mkdir(mode=0o700)
        self.key_dir.mkdir(mode=0o700)

        for target, val in (
            ("RUNTIME_DIR", self.runtime_dir),
            ("PRIVATE_DIR", self.private_dir),
        ):
            p = patch.object(rt, target, val)
            p.start()
            self.addCleanup(p.stop)

        for target, val in (
            ("POLICY_DIRECTORY", self.policy_dir),
            ("KEY_DIRECTORY", self.key_dir),
        ):
            p = patch.object(rt.mount, target, val)
            p.start()
            self.addCleanup(p.stop)

        for target, func in (
            ("_trusted_directory", lambda path, create=False: None),
            ("_protected_regular", lambda path, limit=1024 * 1024:
             path.read_bytes() if path.exists() else None),
        ):
            p = patch.object(rt.mount, target, side_effect=func)
            p.start()
            self.addCleanup(p.stop)

    def _sample_modules(self) -> dict[str, bytes]:
        return {
            "opensigweave.lua": b"-- entry\nreturn true\n",
            "opensigweave_mime.lua": b"-- mime\nreturn {}\n",
        }

    def _valid_compose(self, *, include_key: bool = True) -> dict:
        vols = [
            {"type": "bind", "source": str(self.runtime_dir),
             "target": rt.RUNTIME_TARGET, "read_only": True},
            {"type": "bind", "source": str(self.policy_dir),
             "target": rt.mount.POLICY_TARGET, "read_only": True},
        ]
        if include_key:
            vols.append({
                "type": "bind", "source": str(self.key_dir),
                "target": rt.mount.KEY_TARGET, "read_only": True,
            })
        return {
            "name": "mailcow",
            "services": {
                "rspamd-mailcow": {"image": "rspamd:test", "volumes": vols},
                "postfix-mailcow": {"image": "postfix:test", "volumes": []},
            },
        }

    def test_stage_verify_and_uninstall_preserve_mailcow_permissions(self):
        root_mode = self.root.stat().st_mode
        manifest = rt.stage_runtime(self._sample_modules(), root=self.root)
        self.assertEqual(len(manifest["modules"]), 2)
        status = rt.runtime_status(root=self.root)
        self.assertTrue(status["staged"])
        self.assertTrue(status["verified"])
        self.assertTrue(status["same_process_acl_boundary_open"])

        rt.remove_runtime(purge_all=True)
        self.assertFalse(self.runtime_dir.exists())
        self.assertEqual(self.root.stat().st_mode, root_mode)

    def test_tampered_lua_module_and_unexpected_files_rejected(self):
        rt.stage_runtime(self._sample_modules(), root=self.root)
        # Tamper module content
        (self.runtime_dir / "opensigweave.lua").write_bytes(b"-- tampered\n")
        with self.assertRaisesRegex(ValueError, "OSW-RSP-001.*RSPAMD_RUNTIME_MODULE_TAMPERED"):
            rt.verify_runtime(root=self.root)

        # Restage clean, then drop rogue file
        rt.stage_runtime(self._sample_modules(), root=self.root)
        (self.runtime_dir / "evil.lua").write_bytes(b"-- rogue\n")
        with self.assertRaisesRegex(ValueError, "OSW-RSP-001.*RSPAMD_RUNTIME_UNEXPECTED_FILES"):
            rt.verify_runtime(root=self.root)

    def test_symlink_attack_on_staged_module_rejected(self):
        rt.stage_runtime(self._sample_modules(), root=self.root)
        outside = self.root / "outside.lua"
        outside.write_bytes(b"-- outside\n")
        mod = self.runtime_dir / "opensigweave.lua"
        mod.unlink()
        mod.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "OSW-RSP-001.*RSPAMD_RUNTIME_SYMLINK_REJECTED"):
            rt.verify_runtime(root=self.root)

    def test_inherited_acl_failure_propagates_osw_bst_002(self):
        with patch.object(
            rt.mount,
            "_trusted_directory",
            side_effect=ValueError("OSW-BST-002 path=/var/lib/opensigweave-adapter reason=ACL_WRITER"),
        ):
            with self.assertRaisesRegex(ValueError, "OSW-BST-002.*ACL_WRITER"):
                rt.stage_runtime(self._sample_modules(), root=self.root)

    def test_mount_aliasing_overlap_and_cross_service_key_exposure_rejected(self):
        rt.stage_runtime(self._sample_modules(), root=self.root)
        # Valid mounts pass
        rt.verify_mounts(self._valid_compose(), require_runtime_mount=True, require_key_mount=True)

        # Writable runtime mount rejected
        bad = self._valid_compose()
        bad["services"]["rspamd-mailcow"]["volumes"][0]["read_only"] = False
        with self.assertRaisesRegex(ValueError, "OSW-RSP-002.*RSPAMD_RUNTIME_MOUNT_INVALID"):
            rt.verify_mounts(bad)

        # Overlapping child mount under /etc/opensigweave-runtime rejected
        overlap = self._valid_compose()
        overlap["services"]["rspamd-mailcow"]["volumes"].append({
            "type": "bind", "source": str(self.root),
            "target": rt.RUNTIME_TARGET + "/opensigweave.lua", "read_only": True,
        })
        with self.assertRaisesRegex(ValueError, "OSW-RSP-002.*RSPAMD_RUNTIME_MOUNT_OVERLAP"):
            rt.verify_mounts(overlap)

        # Cross-service mount exposing protected key directory rejected
        cross = self._valid_compose()
        cross["services"]["postfix-mailcow"]["volumes"].append({
            "type": "bind", "source": str(self.key_dir),
            "target": "/stolen-key", "read_only": True,
        })
        with self.assertRaisesRegex(ValueError, "OSW-RSP-002.*RSPAMD_RUNTIME_CROSS_SERVICE_ALIAS"):
            rt.verify_mounts(cross)

    def test_untrusted_includes_lua_paths_and_policy_tampering_rejected(self):
        clean_cfg = (
            'opensigweave {\n'
            '  engine_url = "https://engine.example";\n'
            '  engine_api_key_file = "/etc/opensigweave-key/engine.key";\n'
            '  fail_closed = true;\n'
            '}\n'
        )
        rt.verify_rspamd_config(
            clean_cfg,
            expected_engine_url="https://engine.example",
            require_protected_key=True,
        )

        # Untrusted include
        with self.assertRaisesRegex(ValueError, "OSW-RSP-003.*RSPAMD_UNTRUSTED_INCLUDE"):
            rt.verify_rspamd_config(clean_cfg + '.include "/tmp/evil.conf"\n')

        # Dynamic Lua path override
        with self.assertRaisesRegex(ValueError, "OSW-RSP-003.*RSPAMD_UNTRUSTED_LUA_PATH"):
            rt.verify_rspamd_config(clean_cfg + 'package.path = "/tmp/?.lua"\n')

        # Unauthorized fail_closed = false
        with self.assertRaisesRegex(ValueError, "OSW-RSP-004.*RSPAMD_POLICY_FAIL_OPEN_DENIED"):
            rt.verify_rspamd_config(clean_cfg.replace("fail_closed = true", "fail_closed = false"))

        # Inline key forbidden when protected key required
        with self.assertRaisesRegex(ValueError, "OSW-RSP-004.*RSPAMD_INLINE_KEY_FORBIDDEN"):
            rt.verify_rspamd_config(
                clean_cfg + 'engine_api_key = "inline-secret";\n',
                require_protected_key=True,
            )

    def test_lua_entry_prepends_protected_runtime_before_mailcow_lua(self):
        lua_src = (Path(__file__).resolve().parents[1] / "adapters/mailcow/rspamd/opensigweave.lua").read_text(encoding="utf-8")
        protected_idx = lua_src.index("/etc/opensigweave-runtime/?.lua")
        mailcow_idx = lua_src.index("/etc/rspamd/lua/?.lua")
        self.assertLess(protected_idx, mailcow_idx)

    def test_snapshot_replace_reconciles_container_on_failed_activation(self):
        store = Path(self.temp.name) / "private-snap" / "compose"
        store.parent.mkdir(mode=0o700)
        for k, v in (
            ("STORE", store),
            ("SOURCE", store / "compose.json"),
            ("RECEIPT", store / "approval.json"),
            ("EMPTY_ENV", store / "empty.env"),
            ("PENDING", store / "replace-pending.json"),
        ):
            p = patch.object(snap, k, v)
            p.start()
            self.addCleanup(p.stop)

        cand = Path(self.temp.name) / "cand.json"
        v1 = json.dumps(self._valid_compose()).encode()
        v1_sha = hashlib.sha256(v1).hexdigest()
        cand.write_bytes(v1)
        snap.approve(self.root, cand, v1_sha)

        v2_obj = self._valid_compose()
        v2_obj["services"]["postfix-mailcow"]["image"] = "postfix:v2"
        v2 = json.dumps(v2_obj).encode()
        v2_sha = hashlib.sha256(v2).hexdigest()
        cand.write_bytes(v2)

        reconciled = []
        with self.assertRaisesRegex(ValueError, "OSW-SNP-003.*COMPOSE_SNAPSHOT_ACTIVATION_FAILED"):
            snap.replace(
                self.root,
                cand,
                v2_sha,
                v1_sha,
                activate=lambda _r, _c: (_ for _ in ()).throw(RuntimeError("up failed")),
                rollback_activate=lambda r, cfg: reconciled.append((r, cfg["services"]["postfix-mailcow"]["image"])),
            )
        self.assertEqual(reconciled, [(self.root, "postfix:test")])
        self.assertEqual(snap.SOURCE.read_bytes(), v1)


if __name__ == "__main__":
    unittest.main()
