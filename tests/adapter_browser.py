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

CADDY_TEST_IMAGE = (
    "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
)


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
            ca_key, ca_cert, csr = Path(d)/"ca.key", Path(d)/"ca.crt", Path(d)/"app.csr"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                            "-subj", "/CN=OpenSigWeave browser test CA",
                            "-addext", "basicConstraints=critical,CA:TRUE",
                            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                            "-keyout", ca_key, "-out", ca_cert], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=app.example.org",
                            "-addext", "subjectAltName=DNS:app.example.org",
                            "-keyout", key, "-out", csr], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", ca_cert,
                            "-CAkey", ca_key, "-CAcreateserial", "-days", "1",
                            "-copy_extensions", "copy", "-out", cert], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            tls_sock.bind(("127.0.0.1", 8443))
            upstream_sock.bind(("127.0.0.1", 0))
            tls_port = tls_sock.getsockname()[1]
            upstream_port = upstream_sock.getsockname()[1]
            proxy_port = socket.socket()
            proxy_port.bind(("127.0.0.1", 0))
            public_port = proxy_port.getsockname()[1]
            proxy_port.close()
            caddy_port_socket = socket.socket()
            caddy_port_socket.bind(("127.0.0.1", 0))
            caddy_port = caddy_port_socket.getsockname()[1]
            caddy_port_socket.close()
            tls_server = uvicorn.Server(uvicorn.Config(
                main.create_runtime_app(), lifespan="off", log_level="warning",
                proxy_headers=False, ws="wsproto", ssl_keyfile=str(key), ssl_certfile=str(cert),
            ))
            upstream_server = uvicorn.Server(uvicorn.Config(
                main.create_runtime_app(), lifespan="off", log_level="warning",
                proxy_headers=False, ws="wsproto",
            ))
            tls_thread = threading.Thread(target=tls_server.run, kwargs={"sockets": [tls_sock]}, daemon=True)
            upstream_thread = threading.Thread(target=upstream_server.run,
                                               kwargs={"sockets": [upstream_sock]}, daemon=True)
            tls_thread.start()
            upstream_thread.start()
            proxy = subprocess.Popen(["node", "tests/portal_websocket_proxy.cjs", str(public_port),
                                      str(upstream_port), str(key), str(cert)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            caddyfile = Path(d) / "Caddyfile"
            caddyfile.write_text(
                f"""{{
    admin off
}}
https://app.example.org:{caddy_port} {{
    tls internal
    reverse_proxy https://app.example.org:{tls_port} {{
        transport http {{
            tls_trust_pool file /etc/caddy/osw-test-ca.crt
        }}
    }}
}}
""",
                encoding="utf-8",
            )
            caddy = subprocess.Popen([
                "docker", "run", "--rm", "--network", "host",
                "--add-host", "app.example.org:127.0.0.1",
                "--env", "NO_PROXY=app.example.org,127.0.0.1",
                "--env", "no_proxy=app.example.org,127.0.0.1",
                "--volume", f"{caddyfile}:/etc/caddy/Caddyfile:ro",
                "--volume", f"{ca_cert}:/etc/caddy/osw-test-ca.crt:ro",
                CADDY_TEST_IMAGE, "caddy", "run", "--config", "/etc/caddy/Caddyfile",
                "--adapter", "caddyfile",
            ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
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
                for _ in range(150):
                    if caddy.poll() is not None:
                        raise RuntimeError("Caddy HTTPS-upstream fixture exited: " + caddy.stdout.read())
                    try:
                        with socket.create_connection(("127.0.0.1", caddy_port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise RuntimeError("Caddy HTTPS-upstream fixture did not start")
                session_cookie = case.client.cookies.get("__Host-opensigweave-session")
                session_probe = subprocess.run([
                    "curl", "--noproxy", "*", "--silent", "--show-error", "--insecure",
                    "--resolve", f"app.example.org:{caddy_port}:127.0.0.1",
                    "-H", f"Cookie: __Host-opensigweave-session={session_cookie}",
                    "-o", "/dev/null", "-w", "%{http_code}",
                    f"https://app.example.org:{caddy_port}/api/session/status",
                ], capture_output=True, text=True, timeout=10)
                if session_probe.returncode or session_probe.stdout.strip() != "204":
                    caddy.terminate()
                    caddy.wait(timeout=5)
                    caddy_log = caddy.stdout.read() if caddy.stdout else ""
                    raise RuntimeError(
                        "Caddy HTTPS-upstream authenticated session probe failed: "
                        + session_probe.stdout.strip() + " " + session_probe.stderr.strip()
                        + "\nCaddy runtime: " + caddy_log[-2000:]
                    )
                if not tls_server.started or not upstream_server.started:
                    raise RuntimeError("HTTPS portal test servers did not start")
                host = {"schema_version": 2, "adapter": "mailcow_rspamd", "installation_id": "b"*32,
                        "root_sha256": digest(b"/opt/mailcow"), "installation_state": "installed",
                        "source_commit": "a"*40, "content_sha256": "c"*64, "engine_version": "2026.12-beta",
                        "channel": "beta", "rspamd_version": "4.2.3", "event": "install",
                        "integrity": "verified", "compatibility": "host_preflight_passed"}
                subprocess.run(["node", "tests/adapter_browser.cjs", str(tls_port), str(public_port), str(caddy_port)],
                               input=json.dumps([engine_key, host]), text=True,
                               timeout=75, check=True)
            finally:
                caddy.terminate()
                try:
                    caddy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    caddy.kill()
                    caddy.wait(timeout=5)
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
