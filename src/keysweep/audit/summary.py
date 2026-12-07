"""Text summary of an audit."""

from __future__ import annotations

from keysweep.audit.model import Finding, actionable

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def audit_exit(findings: list[Finding]) -> int:
    """Return 1 when any open, non-info finding exists."""
    return 1 if any(actionable(item) for item in findings) else 0


def format_report(findings: list[Finding], *, root: bool, quick: bool) -> str:
    """Render findings, skips, and triage notes."""
    mode = "quick" if quick else "full"
    privilege = "root" if root else "no root"
    lines = [f"keysweep audit ({mode}, {privilege})", ""]
    if not root:
        lines.append(
            "Non-root subset. Root-only steps are listed under skipped. "
            "Re-run with keysweep audit --root to include them."
        )
        lines.append("")
    opened = [item for item in findings if item.status == "open"]
    opened.sort(key=lambda item: (_ORDER.get(item.severity, 9), item.check, item.title))
    if opened:
        lines.append("findings:")
        for item in opened:
            lines.append(f"  [{item.severity}] {item.check}  {item.title}")
            if item.detail:
                lines.append(f"    {item.detail}")
            if item.fix:
                lines.append(f"    fix: {item.fix}")
    else:
        lines.append("findings: none")
    skipped = [item for item in findings if item.status == "skipped"]
    if skipped:
        lines.append("")
        lines.append("skipped:")
        for item in skipped:
            hint = f" — {item.fix}" if item.fix else ""
            lines.append(f"  {item.check}: {item.title}{hint}")
            if item.detail:
                lines.append(f"    {item.detail}")
    triage = [item for item in findings if item.status in {"false-positive", "explained"}]
    if triage:
        lines.append("")
        lines.append("triage:")
        for item in triage:
            lines.append(f"  [{item.status}] {item.check}  {item.title}")
            if item.detail:
                lines.append(f"    {item.detail}")
    lines.append("")
    lines.append(
        f"open={sum(1 for item in findings if actionable(item))} "
        f"skipped={len(skipped)} triage={len(triage)}"
    )
    return "\n".join(lines) + "\n"
