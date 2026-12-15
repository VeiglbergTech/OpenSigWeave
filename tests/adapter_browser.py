"""Serve the real portal over loopback HTTPS with ephemeral signed metadata."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

import uvicorn
from sqlalchemy import create_engine

from tests.test_first_run_setup import BrowserBootstrapTests, main
from tests.test_adapter_release_selection import ReleaseSelectionTests
from tests import legacy_adapter_release_selection
from unittest.mock import patch
from tests.test_adapter_status import report


class ConcurrentBrowser(BrowserBootstrapTests):
    def create_test_engine(self):
        # Chromium issues simultaneous requests. Give each transaction its
        # own connection instead of sharing the serial TestClient's StaticPool.
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return create_engine("sqlite:///" + str(Path(directory.name) / "portal.db"))


def run():
    case = ConcurrentBrowser()
    releases = ReleaseSelectionTests()
    try:
        case.setUp()
        case._login_and_configure_for_activity()
        releases.setUp()
        legacy = patch.object(main, "resolve_release", legacy_adapter_release_selection.resolve_release)
        legacy.start()
        case.addCleanup(legacy.stop)
        releases.publish("0.2.0")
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
                host = report(observed_at=int(time.time()), publisher_key_id=releases.pin)
                subprocess.run(["node", "tests/adapter_browser.cjs", str(sock.getsockname()[1])],
                               input=json.dumps([main.ENGINE_API_KEY, host.model_dump()]), text=True,
                               timeout=75, check=True)
            finally:
                server.should_exit = True
                thread.join(5)
    finally:
        releases.doCleanups()
        case.doCleanups()


if __name__ == "__main__":
    run()
