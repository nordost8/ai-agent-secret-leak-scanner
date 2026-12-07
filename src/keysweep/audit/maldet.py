"""Linux Malware Detect scan of the home directory."""

from __future__ import annotations

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import maldet_hits

INSTALL = (
    "install Linux Malware Detect (maldet). "
    "Many distributions do not package it; see https://github.com/rfxn/linux-malware-detect"
)
_TIMEOUT = 6 * 60 * 60


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Run ``maldet -a`` on the home directory."""
    if runner.which("maldet") is None:
        return [skip("maldet", "maldet is not installed", INSTALL)]
    result = runner.run(["maldet", "-a", str(options.home)], timeout=_TIMEOUT, idle=True)
    if result.timed_out:
        return [
            open_finding(
                "medium",
                "maldet",
                "maldet timed out",
                "the scan was stopped so the audit could finish",
                "keysweep audit --detach",
            )
        ]
    text = output_text(result)
    hits = maldet_hits(text)
    if hits is None:
        return [
            open_finding(
                "low",
                "maldet",
                "maldet did not print a hit count",
                text[-400:],
                "run maldet -a on the home directory and read the report",
            )
        ]
    if hits == 0:
        return [ok("maldet", "maldet reported 0 hits")]
    return [
        open_finding(
            "critical",
            "maldet",
            f"maldet reported {hits} hit(s)",
            text[-800:],
            "read the maldet report and quarantine files before deleting them",
        )
    ]
