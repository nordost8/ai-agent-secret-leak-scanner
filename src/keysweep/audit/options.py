"""Options for one audit run."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AuditOptions:
    """What to scan and where user-owned files live.

    ``sys_root`` is ``/`` in production. Tests point it at a temporary tree so
    the suite does not read the machine's ``/etc``.
    """

    home: Path
    sys_root: Path = Path("/")
    sysfs: Path = Path("/sys")
    root: bool = False
    quick: bool = False
    progress_path: Path | None = None
    unit: str = ""
