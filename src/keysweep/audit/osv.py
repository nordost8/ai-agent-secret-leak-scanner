"""osv-scanner on lockfiles. Only malicious-package (MAL-) advisories are reported."""

from __future__ import annotations

import os
from pathlib import Path

from keysweep.audit.model import Finding, ok, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import mal_advisories
from keysweep.locations import skip_dir

INSTALL = (
    "install osv-scanner and, for offline use, run osv-scanner --download-offline-databases once"
)
_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Pipfile.lock",
        "uv.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
        "packages.lock.json",
    }
)
_MAX_LOCKS = 40
_MAX_DIRS = 8000


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Scan up to 40 lockfiles offline. Network is not used."""
    if runner.which("osv-scanner") is None:
        return [skip("osv", "osv-scanner is not installed", INSTALL)]
    lockfiles = _lockfiles(options.home)
    if not lockfiles:
        return [ok("osv", "no lockfiles under the home directory")]
    argv = ["osv-scanner", "--format", "json", "--offline"]
    for path in lockfiles:
        argv.extend(["--lockfile", str(path)])
    result = runner.run(argv, timeout=180)
    text = output_text(result)
    if result.timed_out:
        return [open_finding("low", "osv", "osv-scanner timed out", "", INSTALL)]
    if "offline" in text.lower() and result.returncode != 0 and "MAL-" not in text:
        return [
            skip(
                "osv",
                "osv-scanner has no offline database",
                INSTALL,
                "keysweep does not fall back to the network",
            )
        ]
    advisories = mal_advisories(text)
    if not advisories:
        return [ok("osv", f"no MAL- advisories in {len(lockfiles)} lockfile(s)")]
    findings: list[Finding] = []
    for item in advisories:
        findings.append(
            open_finding(
                item.severity,
                "osv",
                f"{item.advisory} in {item.package}",
                item.note if item.advisory == "MAL-2023-462" else (item.summary or item.note),
                "upgrade or remove the package; MAL-2023-462 on fsevents is macOS-only",
            )
        )
    return findings


def _lockfiles(home: Path) -> list[Path]:
    found: list[Path] = []
    seen_dirs = 0
    if not home.is_dir():
        return found
    for directory, dirnames, filenames in os.walk(home, followlinks=False):
        seen_dirs += 1
        if seen_dirs > _MAX_DIRS or len(found) >= _MAX_LOCKS:
            break
        current = Path(directory)
        dirnames[:] = [name for name in dirnames if not skip_dir(current / name, home)]
        for name in filenames:
            if name in _NAMES:
                found.append(current / name)
                if len(found) >= _MAX_LOCKS:
                    break
    return found
