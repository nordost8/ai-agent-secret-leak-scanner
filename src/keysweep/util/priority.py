"""Idle scheduling for long disk walks."""

from __future__ import annotations

import os
import shutil
import subprocess


def become_idle() -> None:
    """Lower CPU priority and, when ionice exists, switch to idle I/O.

    Failures are ignored. A process can always make itself nicer, but ionice
    is not installed everywhere and some sandboxes block it.
    """
    try:
        os.nice(19)
    except OSError:
        pass
    if shutil.which("ionice") is None:
        return
    try:
        subprocess.run(
            ["ionice", "-c", "3", "-p", str(os.getpid())],
            check=False,
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
