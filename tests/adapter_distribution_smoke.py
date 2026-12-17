"""Run only in the disposable, networkless container from tests.yml.

Real TLS, release assets, bootstrap, disk state, Engine API and timer command.
The external Compose, Rspamd, Git and systemd probes are deterministic fixtures.
"""
import base64
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import termios
import shlex
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.test_first_run_setup import BrowserBootstrapTests, main
from fastapi.testclient import TestClient
from tests import legacy_adapter_release_selection as selection
from tests.legacy_adapter_management import legacy_configuration
from unittest.mock import patch
from scripts import adapter_package as pkg, adapter_bootstrap, adapter_publisher
from scripts.osw_adapter import VERSION

ROOT = Path("/opt/mailcow")
STORE = ROOT / "data/conf/osw-adapter"
ADMIN = "/api/admin/mail-adapter-setup"
ASSETS = {}
ROWS = {}
COMMITS = {}


def publish(version, revision, private, public, pin):
    tag = pkg.release_id(version, "beta")
    # This synthetic host runs inside the disposable Engine image. Its
    # actual OS identity changed with the Engine runtime migration. Sign
    # only the observed fixture profile; never relax production matching.
    host_os = platform.freedesktop_os_release()
    host_python = subprocess.check_output(
        ["/usr/bin/python3", "-IB", "-c", "import platform; print(platform.python_version())"],
        text=True,
    ).strip()
    profile = dict(zip(pkg.PROFILE_FIELDS, (host_os["ID"], host_os["VERSION_ID"],
                   platform.machine(), host_python, "257", "2.40.0", "b"*40",
                   "4.2.3", "2026.12-beta")))
    now = int(time.time())
    raw, archive = pkg.build(Path.cwd(), adapter_version=version, manager_version=VERSION,
        channel="beta", revision=revision, sequence=int(version.split(".")[1]),
        issued_at=now, expires_at=now+3600, key_id=pin,
        profiles=[dict(profile, evidence_commit=revision, evidence_run_id=123)],
        acceptance_sha256="c"*64)
    bootstrap = adapter_bootstrap.build(Path.cwd(), version=version, channel="beta",
                                        public_key=public, key_id=pin)
    manifest = pkg.decode(raw)
    manifest["bootstrap"] = {"name": tag+".bootstrap.py", "size": len(bootstrap),
                             "sha256": pkg.digest(bootstrap)}
    raw = pkg.canonical(manifest)
    signature, _ = pkg.sign_manifest(raw, private)
    entries = []
    for suffix, data in ((".manifest.json", raw), (".manifest.sig", signature),
                         (".bootstrap.py", bootstrap), (".tar.gz", archive)):
        name = tag+suffix
        path = f"/{pkg.REPOSITORY}/releases/download/{tag}/{name}"
        ASSETS[path] = data
        entries.append({"name": name, "state": "uploaded", "size": len(data),
                        "digest": "sha256:"+pkg.digest(data), "browser_download_url": "https://github.com"+path})
    COMMITS[tag] = revision
    ROWS[tag] = {"tag_name": tag, "draft": False, "prerelease": True,
                 "published_at": "fixture", "assets": entries}
    selection._cache = None


class Endpoint(BaseHTTPRequestHandler):
    def exchange(self):
        path = self.path
        tag = path.split("/")[-1]
        status = 200
        if path == "/api/v1/mail/domain-policy" and self.server.outage:
            status, body = 503, b"{}"
        elif path.startswith("/api/v1/"):
            size = int(self.headers.get("Content-Length", 0))
            with_client = TestClient(main.app, base_url="https://app.example.org")
            try:
                reply = with_client.request(self.command, path, content=self.rfile.read(size),
                    headers={"X-Engine-Key": self.headers.get("X-Engine-Key", ""),
                             "Content-Type": "application/json"})
                status, body = reply.status_code, reply.content
            finally:
                with_client.close()
        elif path in ASSETS:
            body = ASSETS[path]
        elif "/releases?" in path:
            body = pkg.canonical(list(ROWS.values()))
        elif "/git/ref/tags/" in path:
            body = pkg.canonical({"ref": "refs/tags/"+tag, "object": {"type": "commit", "sha": COMMITS[tag]}})
        else:
            body = pkg.canonical(ROWS[tag])
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = exchange


def fixture():
    if (os.getenv("OSW_DISPOSABLE_FIXTURE") != "1" or not Path("/.dockerenv").exists()
            or os.getuid() != 0 or ROOT.exists() or Path("/var/run/docker.sock").exists()
            or set(os.listdir("/sys/class/net")) != {"lo"}):
        raise SystemExit("Requires a new isolated test container")
    for directory in ("plugins.d", "lua", "local.d"):
        (ROOT / "data/conf/rspamd" / directory).mkdir(parents=True)
    (ROOT / "docker-compose.yml").write_text("services: {rspamd-mailcow: {}}")
    Path("/run/systemd/system").mkdir(parents=True, exist_ok=True)
    Path("/etc/systemd/system").mkdir(parents=True, exist_ok=True)
    if not Path("/usr/bin/python3").exists():
        Path("/usr/bin/python3").symlink_to(sys.executable)
    for name in ("git", "systemctl", "docker"):
        target = Path("/usr/bin") / name
        target.unlink(missing_ok=True)
        target.write_text(Path("tests/adapter_probe_fixture.py").read_text())
        target.chmod(0o755)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "1", "-subj", "/CN=app.example.org",
                    "-addext", "subjectAltName=DNS:api.github.com,DNS:github.com,DNS:app.example.org",
                    "-keyout", "/root/tls.key", "-out", "/root/test.crt"], check=True)
    os.environ.update(SSL_CERT_FILE="/root/test.crt", OSW_RELEASE_TAG="2026.12-beta", OSW_RELEASE_SHA="a"*40)
    server = ThreadingHTTPServer(("127.0.0.1", 443), Endpoint)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/root/test.crt", "/root/tls.key")
    server.outage = False
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def exercise(t, server):
    private = Path("/root/test-signing.key")
    private.write_bytes(pkg._openssl("genpkey", "-algorithm", "Ed25519"))
    private.chmod(0o600)
    public = pkg._openssl("pkey", "-in", str(private), "-pubout")
    pin = pkg._key_id(public, private.parent)
    adapter_publisher.PUBLISHER_FILE = private.parent / "publisher.json"
    adapter_publisher.PUBLISHER_FILE.write_bytes(pkg.canonical(
        {"key_id": pin, "public_key_pem_b64": base64.b64encode(public).decode()}))
    publish("0.9.0", "c"*40, private, public, pin)
    csrf, payload = t._login_and_configure_for_activity()
    payload.update(mail_server="mailcow_rspamd", bootstrap={"root": str(ROOT)})
    response = t.client.put(ADMIN, json=payload, headers={"X-CSRF-Token": csrf})
    t.assertEqual(response.status_code, 200, response.text)
    def settings():
        return t.client.get(ADMIN).json()

    def install(argv):
        # Exercise the actual terminal flow, including masked entry and both approvals.
        master, slave = pty.openpty()
        try:
            with subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                                  start_new_session=True) as process:
                try:
                    for prompt, answer in ((b"TRUST-INIT to continue:", "TRUST-INIT"),
                                           (b"(input hidden):", main.ENGINE_API_KEY),
                                           (b"INSTALL to continue:", "INSTALL")):
                        output = b""
                        deadline = time.monotonic() + 30
                        while prompt not in output:
                            if (time.monotonic() > deadline or process.poll() is not None
                                    or len(output) > 65536):
                                # This historical bootstrap test runs against a disposable
                                # adapter stub. Redact high-entropy output before including
                                # any failure diagnostics in public CI logs.
                                # Log only the machine-readable reason/error
                                # type, never arbitrary terminal output.
                                safe = output.decode("utf-8", "replace")
                                safe = safe.replace(main.ENGINE_API_KEY, "[redacted]")
                                reason = re.search(r"(?m)^reason: ([A-Z][A-Z0-9_]{2,100})\s*$", safe)
                                error_type = re.search(r"(?m)^error_type: ([A-Za-z]{3,48})\s*$", safe)
                                summary = ("reason=" + (reason.group(1) if reason else "unavailable")
                                           + " error_type="
                                           + (error_type.group(1) if error_type else "unavailable"))
                                t.fail("Expected bootstrap prompt missing: " + prompt.decode()
                                       + " (exit=" + str(process.poll()) + ") " + summary)
                            if select.select([master], [], [], 0.2)[0]:
                                output += os.read(master, 4096)
                        t.assertFalse(main.ENGINE_API_KEY.encode() in output)
                        if prompt == b"(input hidden):":
                            t.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                        os.write(master, (answer + "\n").encode())
                    t.assertEqual(process.wait(timeout=45), 0)
                finally:
                    if process.poll() is None:
                        process.kill()
        finally:
            os.close(slave)
            os.close(master)

    def apply(initial=False, fail=False):
        data = settings()
        command = data["instructions"]["commands"]
        t.assertTrue(command, data["release_selection"])
        t.assertNotIn(main.ENGINE_API_KEY, command)
        argv = shlex.split(command)
        t.assertEqual(argv.pop(0), "sudo")
        if initial:
            install(argv)
        else:
            result = subprocess.run(argv + ["--yes"], timeout=60)
            t.assertEqual(result.returncode == 0, not fail)
        subprocess.run(["osw-adapter", "verify"], check=True)
    apply(True)
    t.assertEqual(settings()["host_report"]["installed_adapter_version"], "0.9.0")
    before = (STORE / "private/install-state.json").read_bytes()
    apply()
    t.assertEqual((STORE / "private/install-state.json").read_bytes(), before)
    publish("0.10.0", "d"*40, private, public, pin)
    t.assertTrue(settings()["host_report"]["update_available"])
    server.outage = True
    apply(fail=True)
    t.assertEqual((STORE / "private/install-state.json").read_bytes(), before)
    server.outage = False
    apply()
    service = (STORE / "systemd/opensigweave-mailcow-policy.service").read_text()
    timer = shlex.split(service.split("ExecStart=")[1].splitlines()[0])
    time.sleep(1)
    server.outage = True
    t.assertNotEqual(subprocess.run(timer).returncode, 0)
    t.assertEqual(settings()["host_report"]["sync_result"], "failed")
    time.sleep(1)
    server.outage = False
    subprocess.run(timer, check=True)
    evidence = settings()["host_report"]
    t.assertEqual(evidence["installed_adapter_version"], "0.10.0")
    t.assertEqual(evidence["sync_result"], "success")
    t.assertFalse(evidence["smtp_verified"])
    publish("0.11.0", "e"*40, private, public, pin)
    apply()
    subprocess.run(["osw-adapter", "rollback", "--yes"], check=True)
    t.assertEqual(json.loads((STORE / "private/install-state.json").read_bytes())["revision"], "d"*40)
    subprocess.run(["osw-adapter", "verify"], check=True)
    uninstall = ["osw-adapter", "uninstall", "--all", "--yes"]
    subprocess.run(uninstall, check=True)
    t.assertFalse(STORE.exists())
    t.assertFalse(os.path.lexists("/usr/local/bin/osw-adapter"))
    reset = t.client.put(ADMIN, json=dict(payload, reset_adapter_status=True),
                         headers={"X-CSRF-Token": csrf})
    t.assertEqual(reset.status_code, 200)
    apply(True)
    t.assertEqual(settings()["host_report"]["installed_adapter_version"], "0.11.0")
    subprocess.run(uninstall, check=True)
    t.assertFalse(STORE.exists())
    print("Signed distribution and isolated host lifecycle passed")


if __name__ == "__main__":
    endpoint = fixture()
    case = BrowserBootstrapTests()
    try:
        case.setUp()
        with patch.object(main, "_admin_adapter_configuration", legacy_configuration):
            exercise(case, endpoint)
    finally:
        case.doCleanups()
