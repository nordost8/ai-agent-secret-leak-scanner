"""unhide looks for processes hidden from ps. It needs root."""

from __future__ import annotations

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text

INSTALL = "install unhide (package unhide), then re-run with keysweep audit --root"


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Run ``unhide quick`` under sudo when ``--root`` was given."""
    if not options.root:
        hint = INSTALL if runner.which("unhide") is None else "keysweep audit --root"
        return [
            skip(
                "unhide",
                "unhide needs root",
                hint,
                "hidden-process checks were not run",
            )
        ]
    if runner.which("unhide") is None:
        return [skip("unhide", "unhide is not installed", INSTALL)]
    result = runner.run(["unhide", "quick"], timeout=300, sudo=True)
    if result.timed_out:
        return [open_finding("medium", "unhide", "unhide timed out", "", "re-run unhide quick")]
    text = output_text(result)
    hits = [line.strip() for line in text.splitlines() if "hidden" in line.lower()]
    if not hits:
        return [ok("unhide", "unhide did not report hidden processes")]
    return [
        open_finding(
            "high",
            "unhide",
            "possible hidden process",
            line[:300],
            "compare ps and unhide output before killing a process",
        )
        for line in hits[:20]
    ]
