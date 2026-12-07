"""rkhunter, with package-manager triage for changed file properties."""

from __future__ import annotations

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import (
    as_finding,
    classify_rkhunter,
    dpkg_owner,
    needs_root_message,
    rkhunter_changed_files,
    rpm_owner,
)

INSTALL = "install rkhunter (package rkhunter)"
_TIMEOUT = 900.0


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Run rkhunter and verify each changed file with dpkg or rpm."""
    del options
    if runner.which("rkhunter") is None:
        return [skip("rkhunter", "rkhunter is not installed", INSTALL)]
    result = runner.run(
        ["rkhunter", "--check", "--sk", "--nocolors", "--rwo"],
        timeout=_TIMEOUT,
    )
    if result.timed_out:
        return [
            open_finding(
                "medium",
                "rkhunter",
                "rkhunter timed out",
                "re-run when the machine is idle",
                "keysweep audit --detach",
            )
        ]
    text = output_text(result)
    if needs_root_message(text):
        return [
            skip(
                "rkhunter",
                "rkhunter needs root",
                "keysweep audit --root",
                _first_line(text),
            )
        ]
    paths = rkhunter_changed_files(text)
    if paths:
        return [_one(runner, path) for path in paths]
    if result.returncode != 0 and text.strip():
        return [
            open_finding(
                "low",
                "rkhunter",
                "rkhunter failed before the file-property check",
                _first_line(text),
            )
        ]
    return [ok("rkhunter", "no file-property warnings")]


def _first_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:200]
    return ""


def _one(runner: Runner, path: str) -> Finding:
    if runner.which("dpkg") is not None:
        owner = runner.run(["dpkg", "-S", path], timeout=30)
        package = dpkg_owner(output_text(owner))
        if package:
            verified = runner.run(["dpkg", "--verify", package], timeout=120)
            return as_finding(
                classify_rkhunter(
                    path,
                    owned=True,
                    verify_output=output_text(verified),
                    tool="dpkg",
                )
            )
    if runner.which("rpm") is not None:
        owner = runner.run(["rpm", "-qf", path], timeout=30)
        package = rpm_owner(output_text(owner))
        if package:
            verified = runner.run(["rpm", "-V", package], timeout=120)
            return as_finding(
                classify_rkhunter(
                    path,
                    owned=True,
                    verify_output=output_text(verified),
                    tool="rpm",
                )
            )
    return as_finding(classify_rkhunter(path, owned=False, verify_output="", tool=""))
