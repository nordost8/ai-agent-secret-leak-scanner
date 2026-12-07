"""JSON helpers that stay inside the type checker."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import cast


def parse_json(data: bytes | str) -> object:
    """Parse JSON into an object. Invalid JSON returns None."""
    try:
        return cast(object, json.loads(data))
    except ValueError:
        return None


def as_dict(value: object) -> dict[str, object]:
    """Return a string-keyed dict, or an empty dict."""
    if not isinstance(value, dict):
        return {}
    out: dict[str, object] = {}
    for key, item in value.items():
        out[str(key)] = cast(object, item)
    return out


def as_list(value: object) -> list[object]:
    """Return a list, or an empty list."""
    if isinstance(value, list):
        return [cast(object, item) for item in value]
    return []


def as_str(value: object, default: str = "") -> str:
    """Return a string. Numbers are rendered; other types use ``default``."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return default
    if isinstance(value, int | float):
        return str(value)
    return default


def as_int(value: object, default: int = 0) -> int:
    """Return an int, or ``default``."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def as_bool(value: object, default: bool = False) -> bool:
    """Return a bool, or ``default``."""
    if isinstance(value, bool):
        return value
    return default


def write_private_json(path: Path, payload: Mapping[str, object]) -> None:
    """Write JSON and restrict the file to the current user."""
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)


def read_json_object(path: Path) -> dict[str, object]:
    """Read a JSON object from ``path``."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OSError(str(exc)) from exc
    return as_dict(parse_json(text))
