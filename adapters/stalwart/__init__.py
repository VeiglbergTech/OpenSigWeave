"""Stalwart MTA-hook integration helpers.

The framework route remains in ``src.main`` and imports this stable package
surface so integration MIME logic stays independent from request routing.
"""

from .hook import build_stalwart_hook_response

__all__ = ["build_stalwart_hook_response"]
