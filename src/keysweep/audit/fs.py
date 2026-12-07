"""Small file reads for audit checks. Symlinks are not followed."""

from __future__ import annotations

import stat
from pathlib import Path


def read_text(path: Path, limit: int = 200_000) -> str | None:
    """Return up to ``limit`` decoded bytes, or None when the path cannot be read."""
    try:
        info = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    try:
        data = path.read_bytes()[:limit]
    except OSError:
        return None
    return data.decode("utf-8", "replace")


def others_can_reach(path: Path, cache: dict[Path, bool] | None = None) -> bool:
    """Return True when every directory above ``path`` is searchable by other users."""
    memo = cache if cache is not None else {}
    for parent in path.parents:
        known = memo.get(parent)
        if known is None:
            try:
                known = bool(parent.stat().st_mode & stat.S_IXOTH)
            except OSError:
                known = False
            memo[parent] = known
        if not known:
            return False
    return True


def world_readable(path: Path) -> bool:
    """Return True when other users can read a regular file."""
    try:
        info = path.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    return bool(info.st_mode & stat.S_IROTH)
