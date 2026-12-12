#!/usr/bin/env python3
"""Fail closed when the actually resolved Compose service loses security controls.

This validates container isolation. It does NOT prove that Debian CVEs are fixed
or that all application/library vulnerability paths are unreachable.
"""
import json
import sys
from pathlib import Path


def validate_compose(config: dict) -> None:
    service = config.get("services", {}).get("opensigweave")
    if not isinstance(service, dict):
        raise ValueError("Missing OpenSigWeave service")
    env = service.get("environment") or {}
    if not isinstance(env, dict) or not str(env.get("DATABASE_URL", "")).startswith("postgresql+psycopg://"):
        raise ValueError("The audited default deployment must use PostgreSQL, not SQLite")
    # Docker Compose JSON may contain a number for user: 0, not just "0".
    user = service.get("user")
    if user == 0 or (isinstance(user, str) and
                     (user.strip().casefold() in {"0", "root", "0:0", "root:root"}
                      or user.split(":", 1)[0].strip().casefold() in {"0", "root"})):
        raise ValueError("Running as root is prohibited")
    if service.get("read_only") is not True:
        raise ValueError("OpenSigWeave must have a read-only root filesystem")
    if service.get("cap_drop") != ["ALL"]:
        raise ValueError("All Linux capabilities must be dropped")
    # Compose lets cap_add restore capabilities even with cap_drop: ALL.
    if service.get("cap_add"):
        raise ValueError("The default service must not re-add Linux capabilities")
    security_opts = service.get("security_opt") or []
    if "no-new-privileges:true" not in security_opts:
        raise ValueError("Privilege escalation must be disabled")
    if any(not isinstance(option, str) or
           option.casefold().replace(" ", "").startswith((
               "seccomp=unconfined", "apparmor=unconfined", "label=disable",
               "no-new-privileges:false"
           )) for option in security_opts):
        raise ValueError("Container security isolation must not be disabled")
    volumes = service.get("volumes") or []
    for item in volumes:
        if not isinstance(item, dict):
            raise ValueError("Expected normalized Compose mount definition")
        target = str(item.get("target", ""))
        source = str(item.get("source", ""))
        if "docker.sock" in (target + source).lower() or "/run/docker" in (target + source).lower():
            raise ValueError("Docker socket/daemon must not be mounted")
        if item.get("type") == "bind" and str(source).startswith(("/proc", "/sys", "/dev")):
            raise ValueError("Host kernel interfaces must not be bind-mounted")
    if service.get("privileged"):
        raise ValueError("Privileged mode is prohibited")
    for field in ("devices", "device_cgroup_rules"):
        if service.get(field):
            raise ValueError("Host device access is prohibited")
    if (service.get("pid") == "host" or service.get("network_mode") == "host"
            or service.get("ipc") == "host" or service.get("uts") == "host"
            or service.get("userns_mode") == "host" or
            service.get("cgroup") == "host"):
        raise ValueError("Host namespace sharing is prohibited")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: verify_runtime_hardening.py compose.json")
    validate_compose(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    print("Effective Compose application isolation: verified")
