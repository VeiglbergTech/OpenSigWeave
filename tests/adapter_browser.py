"""Serve the real portal over loopback HTTPS with a fixture-approved Engine manifest."""
import json
import secrets
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

import uvicorn
from sqlalchemy import create_engine

from tests.test_first_run_setup import BrowserBootstrapTests, main
from core.adapter_manifest import build_manifest
from core.adapter_release_selection import ReleaseSelection
from unittest.mock import patch
from core.adapter_runtime import digest


class ConcurrentBrowser(BrowserBootstrapTests):
    def create_test_engine(self):
        # Chromium issues simultaneous requests. Give each transaction its
        # own connection instead of sharing the serial TestClient's StaticPool.
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return create_engine("sqlite:///" + str(Path(directory.name) / "portal.db"))


def run():
    case = ConcurrentBrowser()
    try:
        case.setUp()
        csrf, _ = case._login_and_configure_for_activity()
        saved = case.client.put("/api/admin/browser-session-settings",
                                json={"duration_seconds": 3600, "offer_remember_me": True, "remember_duration_seconds": 604800},
                                headers={"X-CSRF-Token": csrf})
        assert saved.status_code == 200
        with patch.dict("os.environ", {"OSW_RELEASE_TAG": "2026.12-beta", "OSW_RELEASE_SHA": "a"*40}):
            manifest = build_manifest()
        assert manifest["installable"] is True  # Regular beta identity; not production approval.
        target = ReleaseSelection("manifest_ready", manifest["engine_version"], manifest["channel"],
                                  manifest["source_commit"], manifest["content_sha256"], True, True)
        # Use a unique printable fixture credential, independent of the runner
        # environment and any previously populated system clipboard.
        engine_key = secrets.token_hex(32)
        for override in (patch.object(main, "ENGINE_API_KEY", engine_key),
                         patch.object(main, "resolve_release", return_value=target),
                         patch("core.adapter_build_manifest.load_build_manifest", return_value=manifest)):
            override.start()
            case.addCleanup(override.stop)
        with tempfile.TemporaryDirectory() as d, socket.socket() as sock:
            key, cert = Path(d)/"key", Path(d)/"cert"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                            "-subj", "/CN=app.example.org", "-keyout", key, "-out", cert], check=True)
            sock.bind(("127.0.0.1", 0))
            server = uvicorn.Server(uvicorn.Config(main.app, lifespan="off", log_level="warning",
                                      ssl_keyfile=str(key), ssl_certfile=str(cert)))
            thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
            thread.start()
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(.05)
                host = {"schema_version": 2, "adapter": "mailcow_rspamd", "installation_id": "b"*32,
                        "root_sha256": digest(b"/opt/mailcow"), "installation_state": "installed",
                        "source_commit": "a"*40, "content_sha256": "c"*64, "engine_version": "2026.12-beta",
                        "channel": "beta", "rspamd_version": "4.2.3", "event": "install",
                        "integrity": "verified", "compatibility": "host_preflight_passed"}
                subprocess.run(["node", "tests/adapter_browser.cjs", str(sock.getsockname()[1])],
                               input=json.dumps([engine_key, host]), text=True,
                               timeout=75, check=True)
            finally:
                server.should_exit = True
                thread.join(5)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    run()
