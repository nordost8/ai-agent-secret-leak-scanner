"""Progress file for a foreground or detached audit."""

from __future__ import annotations

from pathlib import Path

from keysweep.audit.model import Finding, actionable
from keysweep.util.jsonio import (
    as_bool,
    as_int,
    as_list,
    as_str,
    read_json_object,
    write_private_json,
)
from keysweep.util.paths import state_root


def progress_path() -> Path:
    """Return the current-audit progress file, creating its directory."""
    directory = state_root() / "audit"
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    return directory / "current.json"


def write_progress(
    path: Path,
    *,
    unit: str,
    phase: str,
    done: list[str],
    findings: list[Finding],
    finished: bool,
) -> None:
    """Atomically replace the progress file. Mode stays 0600."""
    payload: dict[str, object] = {
        "unit": unit,
        "phase": phase,
        "done": list(done),
        "open": sum(1 for item in findings if actionable(item)),
        "finished": finished,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    write_private_json(path, payload)


def read_progress(path: Path | None = None) -> dict[str, object] | None:
    """Return the progress object, or None when no audit has been recorded."""
    target = path if path is not None else progress_path()
    if not target.is_file():
        return None
    try:
        data = read_json_object(target)
    except OSError:
        return None
    if not data:
        return None
    return data


def format_progress(data: dict[str, object]) -> str:
    """Render a progress object for ``keysweep audit status``."""
    done = [as_str(item) for item in as_list(data.get("done")) if as_str(item)]
    lines = [
        f"unit: {as_str(data.get('unit')) or '(foreground)'}",
        f"phase: {as_str(data.get('phase')) or 'unknown'}",
        f"done: {', '.join(done) if done else '(none)'}",
        f"open findings: {as_int(data.get('open'))}",
        f"finished: {'yes' if as_bool(data.get('finished')) else 'no'}",
    ]
    return "\n".join(lines) + "\n"
