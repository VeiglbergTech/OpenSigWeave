#!/usr/bin/python3
"""Synthetic external command responses for the networkless disposable host."""
import json
from pathlib import Path
import sys

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
if tool == "git":
    print("b"*40)
elif tool == "systemctl":
    if args[0] == "--version":
        print("systemd 257")
    elif args[0] == "is-enabled":
        print("linked")
    elif args[0] == "is-active":
        print("active")
elif tool == "docker":
    override = Path("docker-compose.override.yml")
    volumes = (json.loads(override.read_text().split("\n", 1)[1])["services"]["rspamd-mailcow"]["volumes"]
               if override.exists() else [])
    if args[:2] == ["compose", "version"]:
        print("2.40.0")
    elif "--services" in args:
        print("rspamd-mailcow")
    elif args[:2] == ["compose", "config"]:
        print(json.dumps({"name": "mailcow", "services": {"rspamd-mailcow": {"volumes": volumes}}}))
    elif args[:2] == ["compose", "ps"]:
        print("a"*64)
    elif args[0] == "inspect":
        print(json.dumps([{"State": {"Running": True}, "Config": {"Labels": {
            "com.docker.compose.project": "mailcow", "com.docker.compose.service": "rspamd-mailcow"}},
            "Mounts": [{"Source": v["source"], "Destination": v["target"],
                        "Type": "bind", "RW": False} for v in volumes]}]))
    elif "--version" in args:
        print("Rspamd daemon version 4.2.3")
    elif args[1] not in ("up", "exec"):
        sys.exit(1)
