"""Single-container HTTPS and redirect server. Certificate is NOT an adapter mTLS identity."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import re
import stat
import threading
import sys

# The script is executed as python scripts/web_runtime.py from /app; make the
# application root importable exactly as the previous uvicorn CLI did.
APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

TLS_DIR = Path(os.environ.get("OSW_TLS_DIR", "/app/tls"))
CERT = TLS_DIR / "server.crt"
KEY = TLS_DIR / "server.key"


def _hosts() -> list[str]:
    hosts = [h.strip().lower() for h in os.environ["APP_ALLOWED_HOSTS"].split(",")]
    if not hosts or len(hosts) > 64 or any(
        not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", h) for h in hosts
    ):
        raise RuntimeError("Invalid native HTTPS host allowlist")
    return list(dict.fromkeys(hosts))


def _sans(hosts: list[str]):
    from cryptography import x509
    names = []
    binding = os.environ.get("APP_BIND_ADDRESS", "")
    extra = []
    try:
        ip = ipaddress.ip_address(binding)
        if not ip.is_unspecified:
            extra.append(binding)
    except ValueError:
        pass
    for host in [*hosts, "localhost", "127.0.0.1", "::1", *extra]:
        try:
            entry = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            entry = x509.DNSName(host)
        if entry not in names:
            names.append(entry)
    return names


def _verify_files(hosts: list[str]):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    if CERT.is_symlink() or KEY.is_symlink():
        raise RuntimeError("Refusing symlinked TLS material")
    if not CERT.is_file() or not KEY.is_file():
        raise RuntimeError("Incomplete TLS certificate/key pair; manual recovery required")
    if stat.S_IMODE(KEY.stat().st_mode) & 0o077:
        raise RuntimeError("Private TLS key must not be readable by group or others")
    certificate = x509.load_pem_x509_certificate(CERT.read_bytes())
    private_key = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    public_encoding = serialization.Encoding.DER
    public_format = serialization.PublicFormat.SubjectPublicKeyInfo
    if certificate.public_key().public_bytes(public_encoding, public_format) != (
        private_key.public_key().public_bytes(public_encoding, public_format)
    ):
        raise RuntimeError("TLS certificate does not match the private key")
    actual = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    for expected in _sans(hosts):
        if expected not in actual:
            raise RuntimeError("Existing TLS certificate lacks a required SAN; renew explicitly")
    now = datetime.now(timezone.utc)
    if certificate.not_valid_before_utc > now or certificate.not_valid_after_utc <= now:
        raise RuntimeError("Existing TLS certificate expired or is not yet valid; renew explicitly")
    return certificate


def ensure_certificate(hosts: list[str]):
    """Generate only if both files are absent; never replace persisted TLS material."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    TLS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if TLS_DIR.is_symlink() or stat.S_IMODE(TLS_DIR.stat().st_mode) & 0o077:
        raise RuntimeError("TLS directory must be private and not a symlink")
    if CERT.exists() or KEY.exists() or CERT.is_symlink() or KEY.is_symlink():
        return _verify_files(hosts)
    private_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=397))
        .add_extension(x509.SubjectAlternativeName(_sans(hosts)), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )
    key_bytes = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    for target, content, mode in ((KEY, key_bytes, 0o600), (CERT, cert_bytes, 0o644)):
        descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    return _verify_files(hosts)


def certificate_status(certificate) -> str:
    from cryptography.hazmat.primitives import hashes
    return (
        "Portal TLS certificate SHA-256 fingerprint: "
        + certificate.fingerprint(hashes.SHA256()).hex().upper()
        + "\nValid until: " + certificate.not_valid_after_utc.isoformat()
        + "\nA self-signed certificate causes browser warnings until trusted."
    )


def redirect_handler(hosts: list[str], https_port: int):
    accepted = set(hosts)

    class Redirect(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass  # do not log URL paths, queries, or possible credentials

        def do_GET(self):
            self._redirect()

        def do_HEAD(self):
            self._redirect()

        def do_POST(self):
            self.send_error(403, "Use HTTPS for requests with bodies")

        do_PUT = do_POST
        do_PATCH = do_POST
        do_DELETE = do_POST

        def _redirect(self):
            raw = self.headers.get("Host", "").strip().lower()
            host = raw.rsplit(":", 1)[0] if raw.count(":") <= 1 else ""
            if host not in accepted:
                self.send_error(400, "Invalid Host")
                return
            if not self.path.startswith("/") or self.path.startswith("//") or any(
                ord(char) < 32 or ord(char) == 127 for char in self.path
            ):
                self.send_error(400, "Invalid request path")
                return
            # The redirect destination is entirely configuration-derived.
            # Do not reflect untrusted Host or URL/query input into Location.
            # Only preserve two explicitly recognized static onboarding paths.
            path_without_query = self.path.split("?", 1)[0]
            destination = (
                "/login" if path_without_query == "/login" else
                "/setup" if path_without_query == "/setup" else "/"
            )
            port_suffix = "" if https_port == 443 else f":{https_port}"
            self.send_response(308)
            self.send_header("Location", f"https://{hosts[0]}{port_suffix}{destination}")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Redirect


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certificate-status", action="store_true")
    args = parser.parse_args()
    hosts = _hosts()
    mode = os.environ.get("APP_WEB_MODE", "proxy")
    forwarded = os.environ.get("TRUSTED_PROXY_CIDRS", "").strip() or "127.0.0.1"
    if args.certificate_status:
        if mode != "native":
            raise RuntimeError("Native HTTPS not enabled")
        print(certificate_status(_verify_files(hosts)))
        return
    workers = os.getenv("UVICORN_WORKERS", "1")
    if not workers.isdecimal() or int(workers) < 1:
        raise RuntimeError("Invalid UVICORN_WORKERS")
    import uvicorn
    if mode == "proxy":
        uvicorn.run("main:app", host="0.0.0.0", port=8085, workers=int(workers),  # nosec B104 - internal container listener, host publish bound by Compose
                    ws="wsproto", proxy_headers=True, forwarded_allow_ips=forwarded)
        return
    if mode != "native":
        raise RuntimeError("Unknown APP_WEB_MODE")
    if os.getenv("SESSION_COOKIE_SECURE", "true").strip().lower() in ("false", "0", "no"):
        raise RuntimeError("Native HTTPS requires Secure session cookies")
    https_port = int(os.environ["APP_HTTPS_PORT"])
    if not 1 <= https_port <= 65535:
        raise RuntimeError("Invalid external HTTPS port")
    cert = ensure_certificate(hosts)
    print(certificate_status(cert), flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", 8085), redirect_handler(hosts, https_port))  # nosec B104 - container-internal redirect listener; host binding managed by Compose
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        uvicorn.run("main:app", host="0.0.0.0", port=8443, workers=int(workers),  # nosec B104 - container-internal TLS listener, published host binding is explicit
                    ws="wsproto", proxy_headers=True, forwarded_allow_ips=forwarded,
                    ssl_certfile=str(CERT), ssl_keyfile=str(KEY))
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
