"""Miner process names, stratum ports, and the same strings in startup files."""

from __future__ import annotations

import re
from pathlib import Path

from keysweep.audit.fs import read_text
from keysweep.audit.model import Finding, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import parse_established_ports

MINERS = frozenset(
    {
        "bzminer",
        "claymore",
        "cpuminer",
        "ethminer",
        "gminer",
        "hellminer",
        "kawpowminer",
        "lolminer",
        "minerd",
        "nanominer",
        "nbminer",
        "phoenixminer",
        "srbminer",
        "teamredminer",
        "t-rex",
        "trex",
        "xmrig",
        "xmrig-notls",
    }
)
POOL_PORTS = frozenset({3333, 4444, 5555, 7777, 14444, 45700})
_STRATUM = re.compile(r"(?i)stratum\+tcp://")


def parse_processes(text: str) -> list[tuple[str, str]]:
    """Return ``(comm, args)`` rows from ``ps -eo comm=,args=``."""
    found: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        comm = parts[0]
        args = parts[1] if len(parts) > 1 else comm
        found.append((comm, args))
    return found


def is_miner(comm: str, args: str) -> bool:
    """Return True when the process name or arguments look like a miner."""
    if Path(comm).name.lower() in MINERS:
        return True
    for token in args.split():
        if Path(token.strip("\"'")).name.lower() in MINERS:
            return True
    return _STRATUM.search(args) is not None


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Check processes, outbound stratum ports, cron, and autostart."""
    findings: list[Finding] = []
    if runner.which("ps") is None:
        findings.append(skip("miners", "ps is not installed", "install procps"))
    else:
        result = runner.run(["ps", "-eo", "comm=,args="], timeout=20)
        for comm, args in parse_processes(output_text(result)):
            if is_miner(comm, args):
                findings.append(
                    open_finding(
                        "critical",
                        "miners",
                        f"miner-like process {Path(comm).name}",
                        args[:240],
                        "stop it and remove its unit or cron entry if it is not yours",
                    )
                )
    if runner.which("ss") is not None:
        result = runner.run(["ss", "-H", "-tpn", "state", "established"], timeout=20)
        for port, process in parse_established_ports(output_text(result)):
            if port not in POOL_PORTS:
                continue
            miner = bool(process) and Path(process).name.lower() in MINERS
            findings.append(
                open_finding(
                    "critical" if miner else "low",
                    "miners",
                    f"connection to common stratum port {port}",
                    process or "(process hidden without permission)",
                    "a miner process name is a stronger signal than the port alone",
                )
            )
    else:
        findings.append(skip("miners", "ss is not installed", "install iproute2"))
    blob = _startup_text(runner, options)
    if _STRATUM.search(blob) or any(name in blob.lower() for name in MINERS):
        findings.append(
            open_finding(
                "high",
                "miners",
                "miner string in crontab or autostart",
                "a startup file mentions a known miner name or stratum+tcp",
                "remove the entry if you did not add a miner",
            )
        )
    if runner.which("nvidia-smi") is not None:
        result = runner.run(
            ["nvidia-smi", "--query-compute-apps=pid,process_name", "--format=csv,noheader"],
            timeout=20,
        )
        for line in output_text(result).splitlines():
            name = line.split(",")[-1].strip()
            if not name or name.lower() == "process_name":
                continue
            if Path(name).name.lower() in MINERS:
                continue
            findings.append(
                open_finding(
                    "info",
                    "miners",
                    "GPU compute process",
                    name[:200],
                    "a GPU compute app is not a miner by itself",
                )
            )
    return findings


def _startup_text(runner: Runner, options: AuditOptions) -> str:
    chunks: list[str] = []
    if runner.which("crontab") is not None:
        result = runner.run(["crontab", "-l"], timeout=15)
        chunks.append(output_text(result))
    autostart = options.home / ".config" / "autostart"
    if autostart.is_dir():
        for path in sorted(autostart.glob("*.desktop")):
            text = read_text(path)
            if text:
                chunks.append(text)
    return "\n".join(chunks)
