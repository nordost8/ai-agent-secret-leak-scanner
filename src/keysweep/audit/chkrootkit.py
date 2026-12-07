"""chkrootkit, with triage for its known false positives."""

from __future__ import annotations

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import as_finding, needs_root_message, triage_chkrootkit

INSTALL = "install chkrootkit (package chkrootkit)"
_TIMEOUT = 900.0


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Run chkrootkit. Root is used only when the operator passed ``--root``."""
    if runner.which("chkrootkit") is None:
        return [skip("chkrootkit", "chkrootkit is not installed", INSTALL)]
    result = runner.run(["chkrootkit"], timeout=_TIMEOUT, sudo=options.root)
    if result.timed_out:
        return [
            open_finding(
                "medium",
                "chkrootkit",
                "chkrootkit timed out",
                "re-run when the machine is idle",
                "keysweep audit --detach",
            )
        ]
    text = output_text(result)
    if needs_root_message(text):
        detail = next((line.strip() for line in text.splitlines() if line.strip()), "")
        return [
            skip(
                "chkrootkit",
                "chkrootkit needs root",
                "keysweep audit --root",
                detail[:200],
            )
        ]
    hits = triage_chkrootkit(text)
    findings = [as_finding(hit) for hit in hits]
    if not options.root and "not tested" in text.lower():
        findings.append(
            skip(
                "chkrootkit",
                "some chkrootkit tests need root",
                "keysweep audit --root",
                "the tests that ran as this user are included above",
            )
        )
    if not findings:
        findings.append(ok("chkrootkit", "no chkrootkit hits"))
    return findings
