"""Compatibility import for the historical Postfix adapter module path."""
from __future__ import annotations

import sys

from .postfix import milter as _implementation

# Keep both import paths bound to the same module object. Existing callers
# that patch module globals therefore retain their prior behavior.
sys.modules[__name__] = _implementation
