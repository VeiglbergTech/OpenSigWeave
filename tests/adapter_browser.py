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
        with tempfile.TemporaryDirectory() as d, socket.socket() as tls_sock, socket.socket() as upstream_sock:
            key, cert = Path(d)/"key", Path(d)/"cert"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                            "-subj", "/CN=app.example.org", "-keyout", key, "-out", cert], check=True)
            tls_sock.bind(("127.0.0.1", 0))
            upstream_sock.bind(("127.0.0.1", 0))
            tls_port = tls_sock.getsockname()[1]
            upstream_port = upstream_sock.getsockname()[1]
            proxy_port = socket.socket()
            proxy_port.bind(("127.0.0.1", 0))
            public_port = proxy_port.getsockname()[1]
            proxy_port.close()
            tls_server = uvicorn.Server(uvicorn.Config(main.app, lifespan="off", log_level="warning",
                                          ssl_keyfile=str(key), ssl_certfile=str(cert)))
            upstream_server = uvicorn.Server(uvicorn.Config(main.app, lifespan="off", log_level="warning"))
            tls_thread = threading.Thread(target=tls_server.run, kwargs={"sockets": [tls_sock]}, daemon=True)
            upstream_thread = threading.Thread(target=upstream_server.run,
                                               kwargs={"sockets": [upstream_sock]}, daemon=True)
            tls_thread.start()
            upstream_thread.start()
            proxy = subprocess.Popen(["node", "tests/portal_websocket_proxy.cjs", str(public_port),
                                      str(upstream_port), str(key), str(cert)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            try:
                for _ in range(100):
                    if tls_server.started and upstream_server.started:
                        break
                    time.sleep(.05)
                for _ in range(100):
                    if proxy.poll() is not None:
                        raise RuntimeError("TLS reverse proxy exited before readiness: " +
                                           (proxy.stderr.read() if proxy.stderr else ""))
                    try:
                        with socket.create_connection(("127.0.0.1", public_port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError("TLS reverse proxy did not start")
                if not tls_server.started or not upstream_server.started:
                    raise RuntimeError("HTTPS portal test servers did not start")
                host = {"schema_version": 2, "adapter": "mailcow_rspamd", "installation_id": "b"*32,
                        "root_sha256": digest(b"/opt/mailcow"), "installation_state": "installed",
                        "source_commit": "a"*40, "content_sha256": "c"*64, "engine_version": "2026.12-beta",
                        "channel": "beta", "rspamd_version": "4.2.3", "event": "install",
                        "integrity": "verified", "compatibility": "host_preflight_passed"}
                subprocess.run(["node", "tests/adapter_browser.cjs", str(tls_port), str(public_port)],
                               input=json.dumps([engine_key, host]), text=True,
                               timeout=75, check=True)
            finally:
                proxy.terminate()
                try:
                    proxy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proxy.kill()
                    proxy.wait(timeout=5)
                tls_server.should_exit = True
                upstream_server.should_exit = True
                tls_thread.join(5)
                upstream_thread.join(5)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    run()
