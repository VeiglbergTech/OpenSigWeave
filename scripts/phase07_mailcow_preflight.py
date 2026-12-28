"""Compatibility shim for the canonical Mailcow adapter module."""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
MODULE = "adapters.mailcow.phase07_mailcow_preflight"
if __name__ == "__main__":
    runpy.run_module(MODULE, run_name="__main__")
else:
    _module = __import__(MODULE, fromlist=["*"])
    sys.modules[__name__] = _module
