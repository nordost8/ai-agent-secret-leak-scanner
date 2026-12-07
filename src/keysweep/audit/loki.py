"""Optional Loki scanner (YARA rules for stealers, miners, and backdoors)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import loki_explanation, loki_lines
from keysweep.util.paths import state_root

INSTALL = (
    "Loki is optional. Install https://github.com/Neo23x0/Loki and set KEYSWEEP_LOKI "
    "to the loki.py path, or put loki on PATH"
)
_TIMEOUT = 6 * 60 * 60


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Run Loki when it is installed. A missing install is a skip, not an error."""
    argv = _locate(runner, options.home)
    if argv is None:
        return [skip("loki", "Loki is not installed", INSTALL)]
    log_path = state_root() / "audit" / "loki.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        *argv,
        "-p",
        str(options.home),
        "--noindicator",
        "--dontwait",
        "--intense",
        "-l",
        str(log_path),
    ]
    result = runner.run(command, timeout=_TIMEOUT, idle=True)
    text = output_text(result)
    if log_path.is_file():
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace") + "\n" + text
        except OSError:
            pass
    if result.timed_out:
        return [
            open_finding(
                "medium",
                "loki",
                "Loki timed out",
                "the scan was stopped so the audit could finish",
                "keysweep audit --detach",
            )
        ]
    findings = loki_findings(text)
    if not findings:
        if result.returncode != 0 and not text.strip():
            return [
                open_finding(
                    "low",
                    "loki",
                    "Loki exited without a log",
                    f"exit {result.returncode}",
                    INSTALL,
                )
            ]
        findings.append(ok("loki", "Loki reported no alerts"))
    return findings


def _locate(runner: Runner, home: Path) -> list[str] | None:
    override = os.environ.get("KEYSWEEP_LOKI")
    if override:
        return _argv(Path(override).expanduser())
    found = runner.which("loki")
    if found:
        return [found]
    candidates = (
        home / ".local" / "share" / "loki" / "loki.py",
        Path("/opt/loki/loki.py"),
        Path("/usr/local/share/loki/loki.py"),
    )
    for path in candidates:
        if path.is_file():
            return _argv(path)
    return None


def _argv(path: Path) -> list[str] | None:
    if not path.is_file():
        return None
    if path.suffix == ".py":
        python = shutil.which("python3") or "python3"
        return [python, str(path)]
    return [str(path)]


def loki_findings(text: str) -> list[Finding]:
    """Alerts are high, warnings medium; hits on scanner files are explained."""
    alerts, warnings = loki_lines(text)
    findings: list[Finding] = []
    for severity, title, lines in (
        ("high", "Loki alert", alerts),
        ("medium", "Loki warning", warnings),
    ):
        for line in lines:
            reason = loki_explanation(line)
            if reason:
                findings.append(
                    Finding(
                        severity="info",
                        check="loki",
                        title=f"{title} explained",
                        detail=f"{line} — {reason}",
                        fix="no change required",
                        status="explained",
                    )
                )
                continue
            findings.append(
                open_finding(
                    severity,
                    "loki",
                    title,
                    line,
                    "review the file Loki named before deleting it",
                )
            )
    return findings
