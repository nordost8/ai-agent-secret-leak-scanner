"""Run every audit check. Parsers stay pure; this module only sequences them."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from keysweep.audit.chkrootkit import run as run_chkrootkit
from keysweep.audit.clamav import run as run_clamav
from keysweep.audit.credentials import run as run_credentials
from keysweep.audit.extensions import run as run_extensions
from keysweep.audit.loki import run as run_loki
from keysweep.audit.maldet import run as run_maldet
from keysweep.audit.miners import run as run_miners
from keysweep.audit.model import Finding, skip
from keysweep.audit.network import run as run_network
from keysweep.audit.options import AuditOptions
from keysweep.audit.osv import run as run_osv
from keysweep.audit.persistence import run as run_persistence
from keysweep.audit.progress import write_progress
from keysweep.audit.rkhunter import run as run_rkhunter
from keysweep.audit.runner import Runner
from keysweep.audit.unhide import run as run_unhide
from keysweep.audit.updates import run as run_updates

CheckFn = Callable[[Runner, AuditOptions], list[Finding]]


@dataclass(frozen=True)
class Check:
    """One check module."""

    name: str
    function: CheckFn
    long: bool = False
    root_only: bool = False


CHECKS: tuple[Check, ...] = (
    Check("clamav", run_clamav, long=True),
    Check("maldet", run_maldet, long=True),
    Check("loki", run_loki, long=True),
    Check("rkhunter", run_rkhunter),
    Check("chkrootkit", run_chkrootkit),
    Check("unhide", run_unhide, root_only=True),
    Check("osv", run_osv),
    Check("miners", run_miners),
    Check("persistence", run_persistence),
    Check("credentials", run_credentials),
    Check("extensions", run_extensions),
    Check("network", run_network),
    Check("updates", run_updates),
)


def run_audit(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Run the non-root subset unless ``options.root`` is set.

    ``--quick`` skips ClamAV, maldet, and Loki. Missing tools come back as
    skipped findings with an install hint. Nothing here calls ``sudo -S``.
    """
    findings: list[Finding] = []
    done: list[str] = []
    _mark(options, phase="start", done=done, findings=findings, finished=False)
    for check in CHECKS:
        _mark(options, phase=check.name, done=done, findings=findings, finished=False)
        if options.quick and check.long:
            findings.append(
                skip(
                    check.name,
                    f"{check.name} skipped by --quick",
                    "run keysweep audit without --quick",
                    "ClamAV, maldet, and Loki are the long scanners",
                )
            )
        elif check.root_only and not options.root:
            findings.append(
                skip(
                    check.name,
                    f"{check.name} needs root",
                    "keysweep audit --root",
                )
            )
        else:
            findings.extend(check.function(runner, options))
        done.append(check.name)
    _mark(options, phase="done", done=done, findings=findings, finished=True)
    return findings


def _mark(
    options: AuditOptions,
    *,
    phase: str,
    done: list[str],
    findings: list[Finding],
    finished: bool,
) -> None:
    if options.progress_path is None:
        return
    write_progress(
        options.progress_path,
        unit=options.unit,
        phase=phase,
        done=done,
        findings=findings,
        finished=finished,
    )
