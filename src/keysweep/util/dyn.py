"""Call optional third-party modules without untyped imports."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import cast


def module_available(name: str) -> bool:
    """Return True when ``name`` can be imported."""
    try:
        importlib.import_module(name)
    except ImportError:
        return False
    return True


def load_symbol(module: str, name: str) -> Callable[..., object]:
    """Import ``module`` and return a callable attribute."""
    mod = importlib.import_module(module)
    symbol = cast(object, getattr(mod, name))
    if not callable(symbol):
        raise TypeError(f"{module}.{name} is not callable")
    return symbol


def module_attr(module: str, name: str) -> object:
    """Return an attribute of an imported module."""
    mod = importlib.import_module(module)
    return cast(object, getattr(mod, name))


def call(fn: Callable[..., object], *args: object, **kwargs: object) -> object:
    """Call ``fn`` and return the result as object."""
    return fn(*args, **kwargs)


def method(obj: object, name: str) -> Callable[..., object]:
    """Return a callable attribute of ``obj``."""
    symbol = cast(object, getattr(obj, name))
    if not callable(symbol):
        raise TypeError(name)
    return symbol


def attr(obj: object, name: str) -> object:
    """Return an attribute of ``obj``."""
    return cast(object, getattr(obj, name))
