"""User-facing errors."""

from __future__ import annotations


class KeysweepError(Exception):
    """A problem the CLI should print, without a traceback."""
