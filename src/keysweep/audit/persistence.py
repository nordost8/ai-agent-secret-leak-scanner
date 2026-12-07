"""Crontabs, unpackaged units, autostart entries, shell rc, and ld.so.preload."""

from __future__ import annotations

import re
from pathlib import Path

from keysweep.audit.fs import read_text
from keysweep.audit.model import Finding, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text

_SUSPICIOUS = re.compile(
    r"(?i)(\bcurl\b|\bwget\b)[^\n]{0,180}\|\s*(?:sh|bash|zsh)\b"
    r"|base64\s+(?:-d|--decode)\b"
    r"|/dev/tcp/"
    r"|\bLD_PRELOAD\s*="
)
_RC_NAMES = (".bashrc", ".zshrc", ".profile", ".bash_profile", ".bash_login")


def suspicious_lines(text: str) -> list[str]:
    """Return non-comment lines that download a shell, decode base64, or set LD_PRELOAD."""
    found: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _SUSPICIOUS.search(line):
            found.append(line[:300])
    return found


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Inventory user persistence, and system persistence when ``--root`` is set."""
    findings: list[Finding] = []
    findings.extend(_shell_rc(options.home))
    findings.extend(_autostart(options.home))
    findings.extend(_user_units(options.home))
    findings.extend(_preload(options))
    if runner.which("crontab") is not None:
        result = runner.run(["crontab", "-l"], timeout=15)
        text = result.stdout if result.returncode == 0 else ""
        findings.extend(_named("user crontab", text))
    if options.root:
        for path in _system_cron_files(options.sys_root):
            text = read_text(path) or ""
            findings.extend(_named(str(path), text))
        findings.extend(_system_units(runner, options))
    else:
        findings.append(
            skip(
                "persistence",
                "system crontab and system units were not read",
                "keysweep audit --root",
            )
        )
    return findings


def _named(label: str, text: str) -> list[Finding]:
    return [
        open_finding(
            "high",
            "persistence",
            f"suspicious startup command in {label}",
            line,
            "remove the command if you did not add it",
        )
        for line in suspicious_lines(text)
    ]


def _shell_rc(home: Path) -> list[Finding]:
    findings: list[Finding] = []
    for name in _RC_NAMES:
        text = read_text(home / name)
        if text:
            findings.extend(_named(name, text))
    return findings


def _autostart(home: Path) -> list[Finding]:
    directory = home / ".config" / "autostart"
    if not directory.is_dir():
        return []
    files = sorted(path for path in directory.glob("*.desktop") if path.is_file())
    findings: list[Finding] = []
    if files:
        names = ", ".join(path.name for path in files[:12])
        findings.append(
            open_finding(
                "info",
                "persistence",
                f"{len(files)} autostart entry(ies)",
                names,
                "review ~/.config/autostart",
            )
        )
    for path in files:
        text = read_text(path) or ""
        findings.extend(_named(path.name, text))
    return findings


def _user_units(home: Path) -> list[Finding]:
    directory = home / ".config" / "systemd" / "user"
    if not directory.is_dir():
        return []
    units = sorted(path for path in directory.glob("*.service") if path.is_file())
    findings: list[Finding] = []
    for path in units:
        text = read_text(path) or ""
        findings.append(
            open_finding(
                "info",
                "persistence",
                f"user systemd unit {path.name}",
                "unit files under ~/.config/systemd/user are not from a distro package",
                "disable the unit if you do not recognize it",
            )
        )
        findings.extend(_named(path.name, text))
    return findings


def _preload(options: AuditOptions) -> list[Finding]:
    path = options.sys_root / "etc" / "ld.so.preload"
    text = read_text(path)
    if text is None or not text.strip():
        return []
    return [
        open_finding(
            "high",
            "persistence",
            "ld.so.preload is not empty",
            " ".join(text.split())[:300],
            "an empty preload file is normal; libraries listed here load into every process",
        )
    ]


def _system_cron_files(sys_root: Path) -> list[Path]:
    found: list[Path] = []
    crontab = sys_root / "etc" / "crontab"
    if crontab.is_file():
        found.append(crontab)
    for directory in (
        sys_root / "etc" / "cron.d",
        sys_root / "var" / "spool" / "cron" / "crontabs",
    ):
        if not directory.is_dir():
            continue
        found.extend(sorted(path for path in directory.iterdir() if path.is_file()))
    return found


def _system_units(runner: Runner, options: AuditOptions) -> list[Finding]:
    directory = options.sys_root / "etc" / "systemd" / "system"
    if not directory.is_dir():
        return []
    findings: list[Finding] = []
    units = sorted(path for path in directory.glob("*.service") if path.is_file())
    for path in units[:80]:
        text = read_text(path) or ""
        owned = _owned(runner, path)
        if not owned:
            findings.append(
                open_finding(
                    "low",
                    "persistence",
                    f"unpackaged system unit {path.name}",
                    str(path),
                    "confirm the unit is one you installed",
                )
            )
        findings.extend(_named(path.name, text))
    return findings


def _owned(runner: Runner, path: Path) -> bool:
    if runner.which("dpkg") is not None:
        result = runner.run(["dpkg", "-S", str(path)], timeout=20)
        if result.returncode == 0 and "no path found" not in output_text(result).lower():
            return True
    if runner.which("rpm") is not None:
        result = runner.run(["rpm", "-qf", str(path)], timeout=20)
        text = output_text(result).lower()
        if result.returncode == 0 and "not owned" not in text:
            return True
    return False
