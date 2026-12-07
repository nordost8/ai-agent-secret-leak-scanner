"""Pending security updates. The package lists are not refreshed (no network)."""

from __future__ import annotations

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import parse_apt_security


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Report security-pocket packages from a local apt or dnf simulation."""
    del options
    if runner.which("apt-get") is not None:
        result = runner.run(
            ["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"],
            timeout=60,
        )
        names = parse_apt_security(output_text(result))
        if names:
            return [
                open_finding(
                    "medium",
                    "updates",
                    f"{len(names)} pending security update(s)",
                    ", ".join(names[:12]),
                    "apt upgrade, after you have read the package names",
                )
            ]
        if result.returncode == 0:
            return [ok("updates", "no pending apt security updates in the local lists")]
        return [
            skip(
                "updates",
                "apt could not simulate an upgrade",
                "check that the apt lists are readable",
                output_text(result)[-240:],
            )
        ]
    if runner.which("dnf") is not None:
        result = runner.run(["dnf", "--cacheonly", "updateinfo", "list", "security"], timeout=60)
        lines = [
            line for line in output_text(result).splitlines() if "/" in line or "Important" in line
        ]
        if lines:
            return [
                open_finding(
                    "medium",
                    "updates",
                    f"{len(lines)} dnf security notice(s)",
                    lines[0][:200],
                    "dnf upgrade --security",
                )
            ]
        return [ok("updates", "dnf reported no cached security notices")]
    return [skip("updates", "no apt-get or dnf", "install the platform package manager")]
