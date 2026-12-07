"""Audit findings.

This is not the secret :class:`keysweep.models.Finding`. An audit finding
names a check, a severity, and a fix. It never contains a secret value.
"""

from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
STATUSES = frozenset({"open", "skipped", "ok", "false-positive", "explained"})


@dataclass(frozen=True)
class Finding:
    """One audit result."""

    severity: str
    check: str
    title: str
    detail: str
    fix: str = ""
    status: str = "open"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status {self.status}")


def skip(check: str, title: str, fix: str, detail: str = "") -> Finding:
    """A check that did not run, with the install or privilege hint in ``fix``."""
    return Finding(
        severity="info",
        check=check,
        title=title,
        detail=detail,
        fix=fix,
        status="skipped",
    )


def ok(check: str, title: str, detail: str = "") -> Finding:
    """A check that ran and found nothing to act on."""
    return Finding(severity="info", check=check, title=title, detail=detail, status="ok")


def open_finding(severity: str, check: str, title: str, detail: str, fix: str = "") -> Finding:
    """An issue the operator should look at."""
    return Finding(
        severity=severity,
        check=check,
        title=title,
        detail=detail,
        fix=fix,
        status="open",
    )


def actionable(finding: Finding) -> bool:
    """Return True when the finding should make the process exit 1."""
    return finding.status == "open" and finding.severity != "info"
