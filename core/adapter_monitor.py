"""Adapter-independent monitoring entrypoint with an optional Rspamd probe.

Read-only, no Docker socket, and no mail-server modification. The probe
checks registered symbols by asking Rspamd's EXISTING controller endpoint.
It cannot prove actual signature rewriting or enforce SMTP rejection.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request
from urllib.error import URLError, HTTPError


MAIL_SERVERS = ("unconfigured", "mailcow_rspamd", "rspamd", "stalwart", "other")
MONITOR_MIN_SECONDS = 30
MONITOR_MAX_SECONDS = 3600
MODULE_SYMBOLS = ("OPENSIGWEAVE_INJECT", "OPENSIGWEAVE_GUARD")


def validate_controller_url(url: str) -> str:
    """Allow only private literal IP controllers; prevent SSRF and redirects."""
    url = url.strip()
    if not url:
        return ""
    if len(url) > 255:
        raise ValueError("Controller address is too long")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError("Controller URL must be an HTTP(S) URL without credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("Controller URL must not include a path, query or fragment")
    try:
        ip = ipaddress.ip_address(parts.hostname)
    except ValueError:
        raise ValueError("Use a private numeric IP address for the Rspamd controller") from None
    if not (ip.is_private or ip.is_loopback) or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise ValueError("Controller must use a private IP address")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("Invalid controller port") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid controller port")
    return url.rstrip("/")


class _NoRedirect(HTTPRedirectHandler):
    def http_error_301(self, req, fp, code, msg, headers):
        raise URLError("Controller redirect refused")
    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


def _find_symbols(obj, output: set[str], depth: int = 0) -> None:
    """Parse both Rspamd /symbols layouts without mistaking group names for rules."""
    if depth > 5:
        return
    if isinstance(obj, list):
        for item in obj[:5000]:
            _find_symbols(item, output, depth + 1)
    elif isinstance(obj, dict):
        nested = [obj[key] for key in ("rules", "symbols") if key in obj]
        if nested:
            # Group objects have a "name", but that is not a registered symbol.
            for entries in nested:
                _find_symbols(entries, output, depth + 1)
            return
        value = obj.get("symbol") or obj.get("name")
        if isinstance(value, str) and value in MODULE_SYMBOLS:
            output.add(value)
        # Some controller versions use a top-level symbol-name mapping.
        if depth <= 1:
            for name in MODULE_SYMBOLS:
                if isinstance(obj.get(name), dict):
                    output.add(name)


def probe(server: str, url: str, *, fetch=None, password: str | None = None) -> dict[str, object]:
    """Bounded module probe; probe correlation ID is NOT a mail correlation ID."""
    probe_id = secrets.token_hex(8)

    def result(status, detail, code, evidence="none"):
        return {"status": status, "detail": detail, "code": code,
                "probe_id": probe_id, "adapter": server, "adapter_version": None,
                "evidence": evidence, "smtp_verified": False}

    if server not in {"mailcow_rspamd", "rspamd"}:
        return result("unsupported", "No module registration probe for this adapter",
                      "PROBE_UNSUPPORTED")
    try:
        origin = validate_controller_url(url)
        if not origin:
            return result("unconfigured", "Private Rspamd controller address missing",
                          "CONTROLLER_NOT_CONFIGURED")
        if fetch is None:
            # No environment HTTP(S) proxy: the request must terminate at
            # the validated private literal IP, not a proxy or redirect.
            opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPSHandler())
            # Use only the controller's read-only password, never enable_password.
            controller_password = password if password is not None else os.environ.get(
                "OSW_RSPAMD_CONTROLLER_PASSWORD", ""
            )
            def fetch(resource: str) -> bytes:
                headers = {"Accept": "application/json"}
                if controller_password:
                    headers["Password"] = controller_password
                request = Request(resource, headers=headers, method="GET")
                with opener.open(request, timeout=3) as response:
                    if response.status != 200:
                        raise ValueError("Unexpected HTTP status")
                    return response.read(256 * 1024 + 1)
        data = fetch(origin + "/symbols")
        if len(data) > 256 * 1024:
            raise ValueError("Response exceeds probe size limit")
        payload = json.loads(data)
        found: set[str] = set()
        _find_symbols(payload, found)
        if not found:
            return result("unknown", "Controller response does not verify OpenSigWeave symbols",
                          "SYMBOLS_UNVERIFIED")
        if "OPENSIGWEAVE_INJECT" not in found:
            return result("missing", "Required OpenSigWeave injector symbol is missing",
                          "INJECTOR_MISSING", "controller_symbols")
        if "OPENSIGWEAVE_GUARD" not in found:
            return result("configured", "Injector registered; optional guard not installed (not a mail delivery test)",
                          "INJECTOR_REGISTERED", "controller_symbols")
        return result("configured", "Injector and optional guard registered (not a mail delivery test)",
                      "INJECTOR_REGISTERED", "controller_symbols")
    except HTTPError as exc:
        if exc.code in (401, 403):
            return result("auth_required", "Rspamd read-only controller authentication required or refused",
                          "CONTROLLER_AUTH_DENIED")
        return result("unknown", "Controller returned a non-success status",
                      "CONTROLLER_HTTP_ERROR")
    except (TimeoutError, socket.timeout):
        return result("unknown", "Controller timed out", "CONTROLLER_TIMEOUT")
    except URLError as exc:
        # urllib may wrap a socket timeout in URLError(reason=...).
        # Never echo .reason: network exceptions can contain target URLs.
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return result("unknown", "Controller timed out", "CONTROLLER_TIMEOUT")
        return result("unknown", "Controller request was unavailable", "CONTROLLER_UNVERIFIED")
    except (ValueError, KeyError, TypeError, OSError):
        # Never return URL, response body, password or foreign exception text.
        return result("unknown", "Controller probe unavailable or returned invalid data",
                      "CONTROLLER_UNVERIFIED")


def adapter_instructions(server: str, engine_url: str = "",
                         failure_policy: str = "enabled", *, bootstrap=None) -> dict[str, object]:
    """Admin-only copy instruction, no remote access or credential material."""
    if failure_policy not in ("enabled", "disabled"):
        raise ValueError("Failure Policy must be enabled or disabled")
    if server == "mailcow_rspamd":
        from core.adapter_bootstrap_settings import read_settings
        from scripts.adapter_package import PackageError

        commands = ""
        release_id = None
        issue = ""
        try:
            settings = read_settings(bootstrap)
            if not settings.ready:
                issue = ("Save the Mailcow directory, release channel, exact published adapter "
                         "version and independently confirmed bootstrap/publisher fingerprints. "
                         "No installation command is available until these are configured.")
            elif not engine_url:
                issue = "Save a valid Engine HTTPS endpoint first."
            else:
                commands = settings.render(engine_url, failure_policy)
                release_id = ("adapter-mailcow-rspamd-" + settings.version + "-" + settings.channel)
        except (ValueError, PackageError, TypeError):
            issue = "Invalid saved bootstrap settings. Review and save the approved release configuration."
        return {
            "supported": True, "title": "Mailcow / Rspamd",
            "description": issue or (
                "Copy the single verified bootstrap command and run it on the Mailcow host. "
                "The host checks the approved bootstrap SHA-256, pinned publisher, signed release, "
                "compatibility and local installation state. It asks for explicit approval and "
                "prompts for an Engine key only if needed. No installation or update runs from this page. "
                "The pins are administrator-attested; publication, compatibility and SMTP delivery "
                "are not verified by OpenSigWeave's web interface."
            ),
            "commands": commands, "verify": "", "config": "",
            "release_id": release_id,
            "distribution": "signed_bootstrap",
            "approval_source": "administrator_attestation" if commands else None,
            "smtp_verified": False,
        }
    if server == "rspamd":
        return {"supported": True, "title": "Rspamd / other MTA",
                "description": "Use the adapter documentation for manual Rspamd integration outside Mailcow. Never substitute a moving branch for a release.",
                "commands": "", "config": "", "verify": ""}
    if server == "stalwart":
        return {"supported": True, "title": "Stalwart",
                "description": "Configure the Stalwart DATA-stage hook using its Bearer token and the OpenSigWeave HTTPS URL described in docs/ADAPTERS.md. No Rspamd changes required.",
                "commands": "", "config": "", "verify": ""}
    return {"supported": False, "title": "Other mail server",
            "description": "Choose a supported adapter against the HTTPS engine API; see docs/ADAPTERS.md.",
            "commands": "", "config": "", "verify": ""}
