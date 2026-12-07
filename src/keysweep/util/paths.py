"""Home directory, state directory, and file permissions."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from keysweep.errors import KeysweepError


def user_home() -> Path:
    """Return the home directory keysweep should treat as the user's.

    ``KEYSWEEP_HOME`` overrides the real home so tests and staged trees can
    run without touching ``Path.home()``.
    """
    override = os.environ.get("KEYSWEEP_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home()


def state_root() -> Path:
    """Return the keysweep state directory, creating it with mode 0700."""
    override = os.environ.get("KEYSWEEP_STATE_DIR")
    if override:
        path = Path(override).expanduser()
    else:
        base = os.environ.get("XDG_STATE_HOME")
        root = Path(base).expanduser() if base else user_home() / ".local" / "state"
        path = root / "keysweep"
    try:
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)
    except OSError as exc:
        raise KeysweepError(f"cannot create state directory {path}: {exc}") from exc
    return path


def is_private_dir(path: Path) -> bool:
    """Return True when ``path`` is a directory and not group/world accessible."""
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return stat.S_ISDIR(mode) and (mode & 0o077) == 0
