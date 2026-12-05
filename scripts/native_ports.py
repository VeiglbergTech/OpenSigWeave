"""Safe, advisory first-install host port selection for native HTTPS (stdlib only)."""
from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
from pathlib import Path

from deploy_common import DeploymentError

HTTP_CANDIDATES = (80, 8080, 9080, 10080, 18080)
HTTPS_CANDIDATES = (443, 8443, 9443, 10443, 18443)


def parse_port(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise DeploymentError("Port must be a decimal integer between 1 and 65535", 4)
    port = int(value)
    if not 1 <= port <= 65535:
        raise DeploymentError("Port must be between 1 and 65535", 4)
    return port


def _overlaps(a: str, b: str) -> bool:
    """Conservative Docker collision test; unspecified IPv6 may cover IPv4."""
    if a in ("", "0.0.0.0", "::") or b in ("", "0.0.0.0", "::"):
        return True
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return True


def docker_bindings() -> list[tuple[str, int]]:
    """Inspect actual *running* container published ports, including NAT-only publishes."""
    try:
        ids = subprocess.run(
            ["docker", "ps", "-q"], capture_output=True, text=True, timeout=15, check=True
        ).stdout.split()
        if not ids:
            return []
        rows = subprocess.run(
            ["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", *ids],
            capture_output=True, text=True, timeout=20, check=True,
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeploymentError("Cannot inspect Docker port publications; refusing uncertain selection", 4) from exc
    published = []
    try:
        for row in rows:
            for mappings in (json.loads(row) or {}).values():
                for mapping in mappings or []:
                    published.append((mapping.get("HostIp", ""), int(mapping["HostPort"])))
    except (ValueError, KeyError, TypeError) as exc:
        raise DeploymentError("Cannot parse Docker published ports", 4) from exc
    return published


def _proc_listeners(port: int) -> bool:
    """Fallback if an unprivileged user cannot test-bind host port 80/443."""
    seen = False
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        path = Path(name)
        if not path.exists():
            continue
        seen = True
        try:
            for line in path.read_text().splitlines()[1:]:
                fields = line.split()
                if len(fields) > 3 and fields[3] == "0A" and int(fields[1].rsplit(":", 1)[1], 16) == port:
                    return True
        except (ValueError, OSError):
            return True  # unknown means do not advertise as free
    return not seen  # if /proc unavailable, return True (= uncertain/occupied)


def port_free(bind: str, port: int, published: list[tuple[str, int]]) -> bool:
    if any(p == port and _overlaps(bind, address) for address, p in published):
        return False
    ip = ipaddress.ip_address(bind)
    addresses = [(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, bind)]
    if ip.version == 4 and ip.is_unspecified:
        addresses.append((socket.AF_INET6, "::"))
    if ip.version == 6 and ip.is_unspecified:
        addresses.append((socket.AF_INET, "0.0.0.0"))
    for family, address in addresses:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                if family == socket.AF_INET6:
                    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                probe.bind((address, port))  # never listens or accepts connections
        except PermissionError:
            if _proc_listeners(port):
                return False
        except OSError:
            return False
    return True


def suggest(bind: str, candidates: tuple[int, ...], published: list[tuple[str, int]],
            exclude: set[int] | None = None) -> int:
    for port in (*candidates, *range(20000, 20101)):
        if port not in (exclude or set()) and port_free(bind, port, published):
            return port
    raise DeploymentError("No verified free host port found; choose a different bind address", 4)


def select_ports(bind: str, *, ask=input, interactive: bool = True,
                 published: list[tuple[str, int]] | None = None) -> tuple[int, int]:
    if not interactive:
        raise DeploymentError("Native HTTPS first installation requires interactive port confirmation", 4)
    mappings = docker_bindings() if published is None else published
    http = suggest(bind, HTTP_CANDIDATES, mappings)
    https = suggest(bind, HTTPS_CANDIDATES, mappings, {http})
    print(f"Native HTTPS: proposed host ports HTTP {http}, HTTPS {https} (not yet reserved)")
    raw_http = ask(f"HTTP-Port [{http}]: ").strip()
    http = parse_port(raw_http) if raw_http else http
    if not port_free(bind, http, mappings):
        raise DeploymentError(f"HTTP port {http} is occupied or not verifiably free", 4)
    raw_https = ask(f"HTTPS-Port [{https}]: ").strip()
    https = parse_port(raw_https) if raw_https else https
    if http == https or not port_free(bind, https, mappings):
        raise DeploymentError(f"HTTPS port {https} conflicts with HTTP or an existing binding", 4)
    approval = ask(f"Confirm native HTTPS on {bind} (HTTP {http}, HTTPS {https}) [type YES]: ").strip()
    if approval != "YES":
        raise DeploymentError("Native HTTPS port selection was not confirmed", 4)
    return http, https
