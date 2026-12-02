#!/usr/bin/env python3
"""Pure systemd unit templates for host-side Mailcow Submission proof services.

No containers, public listeners, inline credentials or Postfix global settings.
Only a future journaled full-stack installer may actually install these units.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
import re

DOCKER_PRIVATE = tuple(ipaddress.ip_network(cidr) for cidr in
                       ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
RUNTIME = "/usr/local/lib/opensigweave-mailcow"
RECEIPT_KEY = "/etc/opensigweave-mailcow/submission-receipt.key"


def units(bridge_ip: str, mailcow_root: Path) -> dict[str, str]:
    try:
        addr = ipaddress.ip_address(bridge_ip)
    except ValueError as exc:
        raise ValueError("An explicit private Docker bridge IPv4 is mandatory") from exc
    if not isinstance(addr, ipaddress.IPv4Address) or not any(addr in net for net in DOCKER_PRIVATE):
        raise ValueError("Proof daemons must bind to an RFC1918 Docker bridge address")
    root = str(mailcow_root)
    if (not root.startswith("/") or not re.fullmatch(r"/[A-Za-z0-9_./-]+", root)
            or ".." in mailcow_root.parts):
        raise ValueError("Unsafe Mailcow path for systemd unit")
    policy = root.rstrip("/") + "/data/conf/rspamd/local.d/opensigweave-policy/policy.json"
    sandbox = ("NoNewPrivileges=true\nDynamicUser=yes\nProtectSystem=strict\n"
               "ProtectHome=true\nPrivateTmp=true\nPrivateDevices=true\n"
               "ProtectKernelModules=true\nProtectKernelTunables=true\n"
               "ProtectControlGroups=true\nRestrictAddressFamilies=AF_INET AF_UNIX\n"
               "UMask=0077\nCapabilityBoundingSet=\n"
               "LockPersonality=true\nRestart=always\nRestartSec=3s\n"
               "LoadCredential=receipt_key:" + RECEIPT_KEY + "\n"
               "Environment=OSW_SUBMISSION_RECEIPT_KEY_FILE=%d/receipt_key\n")
    gate = (
        "[Unit]\nDescription=OpenSigWeave isolated Submission receipt gate\n"
        "After=network-online.target docker.service\nWants=network-online.target docker.service\n"
        "[Service]\nType=simple\n"
        "ExecStart=/usr/bin/python3 " + RUNTIME + "/opensigweave_submission_gate.py\n"
        "Environment=OSW_SUBMISSION_BIND=" + str(addr) + "\n"
        "Environment=OSW_SUBMISSION_POLICY_FILE=" + policy + "\n"
        "Environment=OSW_SUBMISSION_POLICY_PORT=10043\n"
        "Environment=OSW_SUBMISSION_RECEIPT_PORT=10044\n"
        + sandbox +
        "[Install]\nWantedBy=multi-user.target\n"
    )
    milter = (
        "[Unit]\nDescription=OpenSigWeave independent Submission-only proof Milter\n"
        "Requires=opensigweave-mailcow-gate.service\n"
        "After=opensigweave-mailcow-gate.service\n"
        "[Service]\nType=simple\n"
        "ExecStart=/usr/bin/python3 " + RUNTIME + "/opensigweave_submission_milter.py\n"
        "Environment=OSW_SUBMISSION_MILTER_SOCKET=inet:10045@" + str(addr) + "\n"
        "Environment=OSW_SUBMISSION_GATE_HOST=" + str(addr) + "\n"
        "Environment=OSW_SUBMISSION_POLICY_PORT=10043\n"
        + sandbox +
        "[Install]\nWantedBy=multi-user.target\n"
    )
    return {"opensigweave-mailcow-gate.service": gate,
            "opensigweave-mailcow-milter.service": milter}
