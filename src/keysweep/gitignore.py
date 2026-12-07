"""Global git ignore block for files that commonly leak secrets.

``core.excludesFile`` applies to every repository of the user. Files that are
already tracked stay tracked; only new, untracked copies are ignored. The
block is delimited so uninstall removes exactly what install added.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

BEGIN = "# >>> keysweep >>>"
END = "# <<< keysweep <<<"
PATTERNS = (
    ".claude/settings.local.json",
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.sample",
    "!.env.template",
    "*.pem",
    "*.key",
    ".git-credentials",
)


def excludes_file(home: Path) -> Path:
    """Return the global excludes file git uses for ``home``."""
    env = {**os.environ, "HOME": str(home)}
    env.pop("GIT_CONFIG_GLOBAL", None)
    result = subprocess.run(
        ["git", "config", "--global", "--path", "--get", "core.excludesFile"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=15,
    )
    configured = result.stdout.strip()
    if result.returncode == 0 and configured:
        return Path(configured).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME") if home == Path.home() else None
    base = Path(xdg) if xdg else home / ".config"
    return base / "git" / "ignore"


def block() -> str:
    return "\n".join((BEGIN, *PATTERNS, END)) + "\n"


def _strip(text: str) -> str:
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped == BEGIN:
            inside = True
            continue
        if stripped == END:
            inside = False
            continue
        if not inside:
            out.append(line)
    return "".join(out)


def install(home: Path) -> str:
    path = excludes_file(home)
    current = path.read_text(encoding="utf-8") if path.is_file() else ""
    if BEGIN in current:
        return f"gitignore guard already in {path}"
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = current if not current or current.endswith("\n") else current + "\n"
    path.write_text(prefix + block(), encoding="utf-8")
    return f"gitignore guard added to {path}"


def uninstall(home: Path) -> str:
    path = excludes_file(home)
    if not path.is_file():
        return "gitignore guard not installed"
    current = path.read_text(encoding="utf-8")
    if BEGIN not in current:
        return "gitignore guard not installed"
    path.write_text(_strip(current), encoding="utf-8")
    return f"gitignore guard removed from {path}"


def status(home: Path) -> str:
    path = excludes_file(home)
    present = path.is_file() and BEGIN in path.read_text(encoding="utf-8")
    return f"gitignore: {'installed' if present else 'not installed'} ({path})"
