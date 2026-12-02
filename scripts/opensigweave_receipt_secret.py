#!/usr/bin/env python3
"""Read a local receipt secret without exposing it through process arguments.

Managed systemd services must supply a LoadCredential path using
OSW_SUBMISSION_RECEIPT_KEY_FILE. The direct environment variable remains
supported only for standalone prototype/test compatibility.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat


def read_receipt_key() -> str:
    location = os.environ.get("OSW_SUBMISSION_RECEIPT_KEY_FILE", "")
    supplied = os.environ.get("OSW_SUBMISSION_RECEIPT_KEY", "")
    if location:
        if supplied:
            raise ValueError("Conflicting receipt-secret sources")
        if not Path(location).is_absolute():
            raise ValueError("Receipt-secret file path must be absolute")
        try:
            fd = os.open(location, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_CLOEXEC", 0))
            try:
                meta = os.fstat(fd)
                if (not stat.S_ISREG(meta.st_mode)
                        or meta.st_uid not in (0, os.geteuid())
                        or meta.st_mode & 0o077
                        or meta.st_size < 32 or meta.st_size > 256):
                    raise ValueError("Unsafe receipt-secret file metadata")
                with os.fdopen(fd, "rb", closefd=False) as handle:
                    raw = handle.read(257)
            finally:
                os.close(fd)
            if raw.endswith(b"\n"):
                raw = raw[:-1]
            secret = raw.decode("ascii")
        except (OSError, UnicodeError) as exc:
            raise ValueError("Receipt-secret credential unavailable or invalid") from exc
    else:
        secret = supplied
    if (not 32 <= len(secret) <= 256
            or secret.startswith("REPLACE_")
            or any(not 33 <= ord(ch) <= 126 for ch in secret)):
        raise ValueError("Receipt secret must be a high-entropy printable 32-256 character value")
    return secret
