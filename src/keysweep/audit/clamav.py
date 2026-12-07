"""ClamAV scan of the home directory, /tmp, and /opt."""

from __future__ import annotations

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import clam_infected

INSTALL = "install ClamAV (package clamav). freshclam updates signatures and needs --root"
_TIMEOUT = 6 * 60 * 60


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Scan readable trees. ``freshclam`` runs only with ``--root``."""
    if runner.which("clamscan") is None:
        return [skip("clamav", "clamscan is not installed", INSTALL)]
    findings: list[Finding] = []
    if options.root and runner.which("freshclam") is not None:
        updated = runner.run(["freshclam", "--quiet"], timeout=300, sudo=True)
        if updated.timed_out or updated.returncode not in {0, 1}:
            detail = output_text(updated)[-400:]
            findings.append(
                open_finding(
                    "low",
                    "clamav",
                    "freshclam did not update signatures",
                    detail or f"exit {updated.returncode}",
                    "run freshclam once interactively and read its log",
                )
            )
    elif runner.which("freshclam") is not None:
        findings.append(
            skip(
                "clamav",
                "freshclam was not run",
                "keysweep audit --root",
                "signature update needs root; the scan below uses the signatures already on disk",
            )
        )
    roots = [str(options.home)]
    for extra in (options.sys_root / "tmp", options.sys_root / "opt"):
        if extra.is_dir():
            roots.append(str(extra))
    argv = [
        "clamscan",
        "-r",
        "-i",
        "--max-filesize=100M",
        "--max-scansize=300M",
        "--exclude-dir=\\.cache$",
        "--exclude-dir=\\.git$",
        "--exclude-dir=\\.rustup$",
        "--exclude-dir=\\.dotnet$",
        "--exclude-dir=google-cloud-sdk$",
        *roots,
    ]
    result = runner.run(argv, timeout=_TIMEOUT, idle=True)
    if result.timed_out:
        findings.append(
            open_finding(
                "medium",
                "clamav",
                "clamscan timed out",
                "the scan was stopped so the audit could finish",
                "keysweep audit --detach",
            )
        )
        return findings
    count, rows = clam_infected(output_text(result))
    if count is None:
        findings.append(
            open_finding(
                "low",
                "clamav",
                "clamscan did not print a summary",
                output_text(result)[-400:],
                INSTALL,
            )
        )
        return findings
    if count == 0:
        findings.append(ok("clamav", "clamscan reported no infected files"))
        return findings
    if not rows:
        findings.append(
            open_finding(
                "critical",
                "clamav",
                f"clamscan reported {count} infected file(s)",
                "the summary counted hits but no FOUND line was parsed",
                "re-run clamscan -i on the same roots and quarantine matches",
            )
        )
        return findings
    for path, signature in rows:
        findings.append(
            open_finding(
                "critical",
                "clamav",
                f"malware signature {signature}",
                path,
                "quarantine the file and confirm it is not a trusted tool",
            )
        )
    return findings
