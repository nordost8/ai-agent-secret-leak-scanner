"""Persisted scan runs. Files in a run are masked."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from keysweep.errors import KeysweepError
from keysweep.models import Finding
from keysweep.scan import ScanResult
from keysweep.util.jsonio import (
    as_bool,
    as_int,
    as_list,
    as_str,
    read_json_object,
    write_private_json,
)
from keysweep.util.paths import state_root


def create_run(kind: str) -> tuple[Path, str]:
    """Create ``runs/<timestamp>/`` with mode 0700 and return the path and id."""
    root = state_root() / "runs"
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    run_id = f"{stamp}Z"
    path = root / run_id
    suffix = 0
    while path.exists():
        suffix += 1
        run_id = f"{stamp}Z-{suffix}"
        path = root / run_id
    path.mkdir()
    path.chmod(0o700)
    meta: dict[str, object] = {
        "version": 1,
        "id": run_id,
        "kind": kind,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finding_count": 0,
        "verified": False,
    }
    write_private_json(path / "run.json", meta)
    return path, run_id


def list_runs() -> list[Path]:
    """Return run directories, newest first."""
    root = state_root() / "runs"
    if not root.is_dir():
        return []
    found = [path for path in root.iterdir() if path.is_dir() and (path / "run.json").is_file()]
    return sorted(found, key=lambda path: path.name, reverse=True)


def resolve_run(spec: str | None) -> Path:
    """Resolve a run id, a unique prefix, or the latest run."""
    runs = list_runs()
    if not spec:
        if not runs:
            raise KeysweepError("no runs yet; scan first")
        return runs[0]
    exact = [path for path in runs if path.name == spec]
    if len(exact) == 1:
        return exact[0]
    prefix = [path for path in runs if path.name.startswith(spec)]
    if len(prefix) == 1:
        return prefix[0]
    if not prefix:
        raise KeysweepError(f"no run named {spec}")
    raise KeysweepError(f"run id {spec} is ambiguous")


def load_meta(run: Path) -> dict[str, object]:
    """Read ``run.json``."""
    try:
        return read_json_object(run / "run.json")
    except OSError as exc:
        raise KeysweepError(f"cannot read {run}: {exc}") from exc


def load_findings(run: Path) -> list[Finding]:
    """Read masked findings from a run."""
    path = run / "findings.json"
    if not path.is_file():
        return []
    try:
        data = read_json_object(path)
    except OSError as exc:
        raise KeysweepError(f"cannot read findings in {run}: {exc}") from exc
    return [Finding.from_dict(item) for item in as_list(data.get("findings"))]


def save_scan(
    result: ScanResult,
    *,
    agents_only: bool,
    command: list[str],
) -> Path:
    """Persist a scan. The written JSON has no raw secret field."""
    run, run_id = create_run("scan")
    created = as_str(load_meta(run).get("created"))
    meta: dict[str, object] = {
        "version": 1,
        "id": run_id,
        "kind": "scan",
        "created": created,
        "roots": result.roots,
        "agents_only": agents_only,
        "scanned_files": result.scanned_files,
        "finding_count": len(result.findings),
        "verified": False,
        "command": command,
    }
    write_private_json(run / "run.json", meta)
    payload = dict(meta)
    payload["findings"] = [item.to_dict() for item in result.findings]
    write_private_json(run / "findings.json", payload)
    return run


def save_findings(run: Path, findings: list[Finding], *, verified: bool) -> None:
    """Rewrite findings after verify. Still masked."""
    meta = load_meta(run)
    meta["finding_count"] = len(findings)
    meta["verified"] = verified
    live = sum(1 for item in findings if item.status == "LIVE" and not item.noise)
    meta["live_count"] = live
    write_private_json(run / "run.json", meta)
    payload = dict(meta)
    payload["findings"] = [item.to_dict() for item in findings]
    write_private_json(run / "findings.json", payload)


def format_run_line(run: Path) -> str:
    """One masked line for ``runs list``."""
    meta = load_meta(run)
    kind = as_str(meta.get("kind"), "scan")
    created = as_str(meta.get("created"))
    count = as_int(meta.get("finding_count"))
    verified = "verified" if as_bool(meta.get("verified")) else "not-verified"
    live = as_int(meta.get("live_count"))
    extra = f" live={live}" if as_bool(meta.get("verified")) else ""
    return f"{run.name}  {created}  {kind}  findings={count}  {verified}{extra}"
