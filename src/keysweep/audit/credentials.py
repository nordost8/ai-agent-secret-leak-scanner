"""Credential hygiene: sudo -S passwords, world-readable secrets, authorized_keys."""

from __future__ import annotations

import os
import re
from pathlib import Path

from keysweep.audit.fs import others_can_reach, read_text, world_readable
from keysweep.audit.model import Finding, open_finding
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner
from keysweep.audit.triage import sudo_s_lines
from keysweep.locations import skip_dir

_KEY_NAMES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"})
_KEY_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx"})
_MAX_FILES = 200_000
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tpl")
_RC = (".bashrc", ".zshrc", ".profile", ".bash_profile")


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Look for inline sudo passwords, loose permissions, and SSH keys."""
    findings: list[Finding] = []
    for label, text in _texts(runner, options):
        for line in sudo_s_lines(text):
            findings.append(
                open_finding(
                    "high",
                    "credentials",
                    f"sudo -S with an inline password in {label}",
                    _redact_line(line),
                    "remove the password; use a sudoers rule or a credential store",
                )
            )
    findings.extend(_loose(options.home))
    findings.extend(_authorized_keys(options.home))
    return findings


def _texts(runner: Runner, options: AuditOptions) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if runner.which("crontab") is not None:
        result = runner.run(["crontab", "-l"], timeout=15)
        if result.returncode == 0:
            rows.append(("user crontab", result.stdout))
    for name in _RC:
        text = read_text(options.home / name)
        if text:
            rows.append((name, text))
    for directory in (options.home / "bin", options.home / ".local" / "bin"):
        if not directory.is_dir():
            continue
        for path in sorted(directory.iterdir()):
            if path.is_file():
                text = read_text(path, limit=100_000)
                if text:
                    rows.append((path.name, text))
    if options.root:
        crontab = options.sys_root / "etc" / "crontab"
        text = read_text(crontab)
        if text:
            rows.append(("system crontab", text))
        cron_d = options.sys_root / "etc" / "cron.d"
        if cron_d.is_dir():
            for path in sorted(cron_d.iterdir()):
                if path.is_file():
                    body = read_text(path)
                    if body:
                        rows.append((path.name, body))
    return rows


def _redact_line(line: str) -> str:
    """Drop quoted chunks so a password on the line is not repeated in the report."""
    return re.sub(r"(['\"]).*?\1", "'…'", line)[:240]


def _candidate(path: Path) -> bool:
    name = path.name
    if name.endswith(_TEMPLATE_SUFFIXES):
        return False
    if name.startswith(".env") or name in _KEY_NAMES:
        return True
    return path.suffix.lower() in _KEY_SUFFIXES


def _loose(home: Path) -> list[Finding]:
    findings: list[Finding] = []
    if not home.is_dir():
        return findings
    seen = 0
    stopped = False
    shielded: list[Path] = []
    reach: dict[Path, bool] = {}
    for directory, dirnames, filenames in os.walk(home, followlinks=False):
        current = Path(directory)
        dirnames[:] = [name for name in dirnames if not skip_dir(current / name, home)]
        for name in filenames:
            seen += 1
            if seen > _MAX_FILES:
                stopped = True
                break
            path = current / name
            if not (_candidate(path) and world_readable(path)):
                continue
            if not others_can_reach(path, reach):
                shielded.append(path)
                continue
            findings.append(
                open_finding(
                    "high",
                    "credentials",
                    "world-readable secret file",
                    str(path),
                    "chmod go-rwx the file",
                )
            )
        if stopped:
            break
    if shielded:
        sample = ", ".join(str(path) for path in shielded[:5])
        findings.append(
            open_finding(
                "low",
                "credentials",
                f"{len(shielded)} secret file(s) are world-readable behind a closed directory",
                f"a parent directory has no o+x, so other users cannot reach them; e.g. {sample}",
                "chmod go-rwx them anyway, in case the directory permissions change",
            )
        )
    if stopped:
        findings.append(
            open_finding(
                "info",
                "credentials",
                "world-readable scan stopped early",
                f"stopped after {_MAX_FILES} files",
                "re-run on a smaller tree if you expected more",
            )
        )
    return findings


def _authorized_keys(home: Path) -> list[Finding]:
    directory = home / ".ssh"
    if not directory.is_dir():
        return []
    findings: list[Finding] = []
    for path in sorted(directory.glob("authorized_keys*")):
        text = read_text(path)
        if text is None:
            continue
        described: list[str] = []
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            kind = parts[0]
            if not (kind.startswith("ssh-") or kind.startswith("ecdsa-") or kind.startswith("sk-")):
                continue
            comment = parts[2] if len(parts) >= 3 else "(no comment)"
            described.append(f"{kind} {comment}"[:120])
        if described:
            findings.append(
                open_finding(
                    "info",
                    "credentials",
                    f"{len(described)} SSH authorized key(s) in {path.name}",
                    "; ".join(described[:8]),
                    "remove keys you do not recognize",
                )
            )
        if world_readable(path):
            findings.append(
                open_finding(
                    "high",
                    "credentials",
                    "world-readable authorized_keys",
                    str(path),
                    "chmod 600 the file",
                )
            )
    return findings
