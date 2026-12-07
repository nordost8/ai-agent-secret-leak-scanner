"""Pure parsers and triage decisions.

These functions do not run commands and do not read the clock. Check modules
pass command output in and get structured results back.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from keysweep.audit.model import Finding
from keysweep.util.jsonio import as_dict, as_list, as_str, parse_json

_BROWSER = re.compile(
    r"(?i)(?:chrome|chromium|electron|code|cursor|discord|slack|spotify|teams|vscode)"
)
_PROMISC_BENIGN = re.compile(r"(?i)networkmanager|wpa_supplicant")
_SCRIPT_SUFFIX = re.compile(r"(?i)\.(?:sh|py|pl|rb|php)$")
_PATH = re.compile(r"(/[\w.@+/.-]+)")
_SUDO_STDIN = re.compile(r"(?i)(?:sudo\s+-[A-Za-z]*S\b|sudo\s+--stdin\b)")
_INLINE_PASSWORD = re.compile(r"(?i)(\|\s*sudo\b|<<<|<<(?:\s|'|\")|echo\b|printf\b)")
_SS_USERS = re.compile(r'users:\(\("([^"]+)"')
_DOCKER_BIND = re.compile(r"(?P<bind>0\.0\.0\.0|\[::\]|:::|\*):(?P<port>\d+)->(?P<container>\d+)")
_LOOPBACK = re.compile(r"^(?:127\.|\[::1\]|::1$|localhost$)")
_MAL_ID = "MAL-2023-462"
_ROOT_REFUSAL = re.compile(
    r"(?i)must be the root|needs root privileges|must be root|only be run by the root"
)


@dataclass(frozen=True)
class TriageHit:
    """One explained or still-open audit row."""

    check: str
    status: str
    severity: str
    title: str
    detail: str
    fix: str


@dataclass(frozen=True)
class Listener:
    """One socket from ``ss``."""

    proto: str
    address: str
    port: int
    process: str

    @property
    def loopback(self) -> bool:
        """True for 127.0.0.0/8 and ::1."""
        addr = self.address
        if addr in {"*", "0.0.0.0", "::", "[::]", ""}:
            return False
        return addr.startswith("127.") or addr in {"::1", "[::1]"}

    @property
    def docker_proxy(self) -> bool:
        """True when ss attributes the socket to docker-proxy."""
        return "docker-proxy" in self.process


@dataclass(frozen=True)
class PublishedPort:
    """A Docker container port published on a non-loopback address."""

    name: str
    bind: str
    port: int


@dataclass(frozen=True)
class MalAdvisory:
    """One malicious-package advisory from osv-scanner."""

    package: str
    advisory: str
    summary: str
    severity: str
    note: str


def needs_root_message(text: str) -> bool:
    """True when a scanner refused to start because the user is not root."""
    return _ROOT_REFUSAL.search(text) is not None


def as_finding(hit: TriageHit) -> Finding:
    """Copy a triage decision into an audit finding."""
    return Finding(
        severity=hit.severity,
        check=hit.check,
        title=hit.title,
        detail=hit.detail,
        fix=hit.fix,
        status=hit.status,
    )


def rkhunter_changed_files(text: str) -> list[str]:
    """Return file paths from rkhunter "file properties have changed" blocks."""
    found: list[str] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if "file properties have changed" not in line.lower():
            continue
        inline = re.search(r"file '([^']+)'", line, re.IGNORECASE)
        if inline:
            _add(found, inline.group(1))
            continue
        window = lines[index + 1 : index + 8]
        for follow in window:
            named = re.search(r"File:\s*(\S+)", follow)
            if named:
                _add(found, named.group(1))
                break
    return found


def verify_output_mentions(output: str, path: str) -> bool:
    """Return True when ``dpkg --verify`` or ``rpm -V`` lists ``path``.

    A package whose output does not mention the path still matches the
    package manager's checksum. Comparison is on whitespace-separated fields
    so ``/usr/bin/ls`` does not match ``/usr/bin/lsof``.
    """
    for line in output.splitlines():
        if path in line.split():
            return True
    return False


def dpkg_owner(output: str) -> str | None:
    """Return the package from ``dpkg -S``, or None when the path is unknown."""
    if "no path found" in output.lower():
        return None
    for line in output.splitlines():
        if ":" not in line:
            continue
        name = line.split(":", 1)[0].strip()
        if name and " " not in name and not name.startswith("dpkg"):
            return name
    return None


def rpm_owner(output: str) -> str | None:
    """Return the package from ``rpm -qf``, or None when it is not owned."""
    text = output.strip()
    if not text or "not owned" in text.lower() or text.lower().startswith("error"):
        return None
    first = text.splitlines()[0].strip()
    if not first or " " in first:
        return None
    return first


def classify_rkhunter(path: str, *, owned: bool, verify_output: str, tool: str) -> TriageHit:
    """Decide whether one rkhunter file-property warning is a false positive."""
    if not owned:
        return TriageHit(
            "rkhunter",
            "open",
            "high",
            f"changed file is not owned by a package: {path}",
            "rkhunter reports new file properties and neither dpkg nor rpm owns the path",
            "inspect the file, then update the rkhunter baseline only if it is trusted",
        )
    if verify_output_mentions(verify_output, path):
        return TriageHit(
            "rkhunter",
            "open",
            "high",
            f"package checksum mismatch: {path}",
            f"{tool} verify mentions this path, so the file does not match the package",
            "reinstall the package if you did not change the file on purpose",
        )
    return TriageHit(
        "rkhunter",
        "false-positive",
        "info",
        f"false positive: {path}",
        f"rkhunter baseline is stale; {tool} checksum for this path matches the package",
        "after you accept the package, rkhunter --propupd refreshes the baseline",
    )


def triage_chkrootkit(text: str) -> list[TriageHit]:
    """Explain known chkrootkit heuristics and keep the other hits open.

    BPFDoor plus a Chrome/Electron ``unix_seqpacket_recvmsg`` symbol is a
    false positive. ifpromisc on NetworkManager or wpa_supplicant is normal.
    Xor.DDoS on a script under ``/tmp`` is the script heuristic, not a binary.
    ``chkwtmp`` lines stay open.
    """
    hits: list[TriageHit] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        payload = _payload(line)
        if payload is None:
            continue
        lower = payload.lower()
        if "bpfdoor" in lower or "unix_seqpacket_recvmsg" in lower:
            hits.append(_bpfdoor(payload))
            continue
        if "packet sniffer" in lower or "promisc" in lower:
            hits.append(_ifpromisc(payload))
            continue
        if "xor.ddos" in lower or "xorddos" in lower:
            hits.append(_xorddos(payload))
            continue
        if "chkwtmp" in lower or ("wtmp" in lower and "delet" in lower):
            hits.append(_chkwtmp(payload))
            continue
        if "infected" in lower:
            hits.append(
                TriageHit(
                    "chkrootkit",
                    "open",
                    "high",
                    "chkrootkit reported an infection",
                    payload[:400],
                    "review the named file before deleting anything",
                )
            )
    return hits


def _payload(line: str) -> str | None:
    """Drop a bare ``Checking ...`` header that has no result on the same line."""
    lowered = line.lower()
    if lowered.startswith("checking ") or lowered.startswith("searching "):
        if "chkwtmp" in lowered or "deleted wtmp" in lowered:
            return line
        if "INFECTED" not in line and "PACKET" not in line and "PROMISC" not in line:
            return None
        if "INFECTED" in line:
            tail = line.split("INFECTED", 1)[1].strip(" :.")
            if not tail:
                return None
    return line


def _bpfdoor(line: str) -> TriageHit:
    browser = _BROWSER.search(line) is not None
    symbol = "unix_seqpacket_recvmsg" in line
    if browser and (symbol or "bpfdoor" in line.lower()):
        return TriageHit(
            "chkrootkit",
            "false-positive",
            "info",
            "BPFDoor heuristic matched a browser or Electron binary",
            line[:400] + " — chkrootkit flags unix_seqpacket_recvmsg inside Chrome and Electron; "
            "that symbol is part of the application, not BPFDoor",
            "no change required for this heuristic",
        )
    return TriageHit(
        "chkrootkit",
        "open",
        "critical",
        "possible BPFDoor backdoor",
        line[:400],
        "quarantine the named binary and compare it with the package manager",
    )


def _ifpromisc(line: str) -> TriageHit:
    if _PROMISC_BENIGN.search(line):
        return TriageHit(
            "chkrootkit",
            "explained",
            "info",
            "promiscuous socket belongs to NetworkManager or wpa_supplicant",
            line[:400] + " — those daemons hold packet sockets on wireless and wired links",
            "no change required for this heuristic",
        )
    return TriageHit(
        "chkrootkit",
        "open",
        "high",
        "interface is promiscuous",
        line[:400],
        "identify the process holding the packet socket",
    )


def _xorddos(line: str) -> TriageHit:
    paths = _PATH.findall(line)
    script = [path for path in paths if path.startswith("/tmp/") and _SCRIPT_SUFFIX.search(path)]
    if script:
        return TriageHit(
            "chkrootkit",
            "explained",
            "info",
            f"Xor.DDoS heuristic matched a script in /tmp: {script[0]}",
            line[:400] + " — chkrootkit's Xor.DDoS check greps scripts; a .sh/.py file under /tmp "
            "is not by itself the Xor.DDoS binary",
            "read the script before treating it as malware",
        )
    return TriageHit(
        "chkrootkit",
        "open",
        "critical",
        "possible Xor.DDoS binary",
        line[:400],
        "inspect the named file and remove it if it is not yours",
    )


def _chkwtmp(line: str) -> TriageHit:
    return TriageHit(
        "chkrootkit",
        "open",
        "medium",
        "wtmp entry looks deleted or inconsistent",
        line[:400] + " — unclean shutdowns and log rotation also rewrite wtmp",
        "compare last and the system journal before assuming the log was tampered with",
    )


def parse_listeners(text: str) -> list[Listener]:
    """Parse ``ss -tulpn`` (with or without a header) into listeners."""
    found: list[Listener] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("netid") or line.lower().startswith("state"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in {"tcp", "udp", "tcp6", "udp6"}:
            continue
        local = parts[4]
        address, port = _split_addr(local)
        if port is None:
            continue
        process_match = _SS_USERS.search(line)
        process = process_match.group(1) if process_match else ""
        found.append(Listener(proto, address, port, process))
    return found


def _split_addr(local: str) -> tuple[str, int | None]:
    if local.startswith("[") and "]" in local:
        address, _, rest = local.partition("]")
        address = address + "]"
        port_text = rest[1:] if rest.startswith(":") else ""
    else:
        if ":" not in local:
            return local, None
        address, port_text = local.rsplit(":", 1)
    if not port_text.isdigit():
        return address, None
    return address, int(port_text)


def parse_docker_ps(text: str) -> list[PublishedPort]:
    """Return non-loopback published ports from ``docker ps`` output."""
    found: list[PublishedPort] = []
    seen: set[tuple[str, str, int]] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("CONTAINER"):
            continue
        if "\t" in line:
            name, _, _ports = line.partition("\t")
        else:
            name = line.split()[-1]
        for match in _DOCKER_BIND.finditer(line):
            bind = match.group("bind")
            if _LOOPBACK.match(bind):
                continue
            port = int(match.group("port"))
            key = (name, bind, port)
            if key in seen:
                continue
            seen.add(key)
            found.append(PublishedPort(name, bind, port))
    return found


def parse_established_ports(text: str) -> list[tuple[int, str]]:
    """Return ``(remote port, process)`` pairs from ``ss -tpn`` established rows."""
    found: list[tuple[int, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("netid") or line.lower().startswith("state"):
            continue
        parts = line.split()
        if len(parts) < 6 or not parts[1].lower().startswith("estab"):
            continue
        _address, port = _split_addr(parts[5])
        if port is None:
            continue
        process_match = _SS_USERS.search(line)
        process = process_match.group(1) if process_match else ""
        found.append((port, process))
    return found


def sudo_s_lines(text: str) -> list[str]:
    """Return crontab or script lines that feed a password to ``sudo -S``.

    A bare ``sudo -S`` with no pipe, heredoc, or echo is ignored. Comments
    are ignored.
    """
    found: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _SUDO_STDIN.search(line) is None:
            continue
        if _INLINE_PASSWORD.search(line) is None:
            continue
        found.append(line)
    return found


def mal_advisories(text: str) -> list[MalAdvisory]:
    """Return ``MAL-`` advisories from osv-scanner JSON.

    Ordinary GHSA/CVE rows are ignored. ``MAL-2023-462`` (fsevents, macOS
    only) is low severity. Other ``MAL-`` ids are high.
    """
    payload = parse_json(text)
    found: list[MalAdvisory] = []
    seen: set[tuple[str, str]] = set()
    for package, advisory, summary in _walk_mal(payload, ""):
        key = (package, advisory)
        if key in seen:
            continue
        seen.add(key)
        if advisory == _MAL_ID:
            severity = "low"
            note = "MAL-2023-462 is the macOS-only fsevents advisory and is not a Linux compromise"
        else:
            severity = "high"
            note = "osv-scanner reported a malicious-package advisory"
        found.append(MalAdvisory(package or "(unknown)", advisory, summary, severity, note))
    return found


def _walk_mal(node: object, package: str) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    if isinstance(node, dict):
        data = as_dict(node)
        current = package
        raw_pkg = data.get("package")
        if isinstance(raw_pkg, dict):
            name = as_str(as_dict(raw_pkg).get("name"))
            if name:
                current = name
        elif as_str(data.get("name")) and "vulnerabilities" not in data and "vulns" not in data:
            pass
        consumed: set[str] = set()
        for key in ("vulnerabilities", "vulns"):
            items = data.get(key)
            if not isinstance(items, list):
                continue
            consumed.add(key)
            for item in as_list(items):
                vuln = as_dict(item)
                summary = as_str(vuln.get("summary")) or as_str(vuln.get("details"))
                identifiers = [as_str(vuln.get("id"))]
                identifiers.extend(as_str(alias) for alias in as_list(vuln.get("aliases")))
                for identifier in identifiers:
                    if identifier.startswith("MAL-"):
                        found.append((current, identifier, summary))
        for key, value in data.items():
            if key in consumed:
                continue
            found.extend(_walk_mal(value, current))
    elif isinstance(node, list):
        for item in node:
            found.extend(_walk_mal(item, package))
    return found


def parse_apt_security(text: str) -> list[str]:
    """Return package names from an apt simulation that come from a security pocket."""
    found: list[str] = []
    for line in text.splitlines():
        if "-security" not in line:
            continue
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "Inst" and len(parts) >= 2:
            _add(found, parts[1])
        elif "/" in parts[0] and parts[0].endswith("-security"):
            _add(found, parts[0].split("/", 1)[0])
    return found


def clam_infected(text: str) -> tuple[int | None, list[tuple[str, str]]]:
    """Return ``(infected count, [(path, signature), ...])`` from clamscan.

    The count is None when clamscan did not print a summary.
    """
    summary = re.search(r"Infected files:\s*(\d+)", text)
    count = int(summary.group(1)) if summary else None
    rows: list[tuple[str, str]] = []
    for match in re.finditer(r"^(.+):\s*(.+?)\s+FOUND\s*$", text, re.MULTILINE):
        rows.append((match.group(1).strip(), match.group(2).strip()))
    return count, rows


def maldet_hits(text: str) -> int | None:
    """Return the hit count from maldet output, or None when it is absent."""
    match = re.search(r"(\d+)\s+hits\b", text, re.IGNORECASE)
    if match is None:
        return None
    return int(match.group(1))


_LOKI_LEVEL = re.compile(r"LOKI:\s*(Alert|Warning):|\[(ALERT|WARNING)\]", re.IGNORECASE)
_LOKI_FILE = re.compile(r"FILE:\s*(\S+)")
_LOKI_SELF = (
    (
        re.compile(r"/maldetect-[^/]+/files/(clean|sigs|internals)/|/maldetect/(clean|sigs)/"),
        "part of a maldet install: its cleaners and signatures resemble what they remove",
    ),
    (
        re.compile(r"/signature-base/|/Loki/(signature-base|config)/"),
        "part of Loki's own signature set",
    ),
    (re.compile(r"/keysweep/audit/"), "keysweep's own audit output"),
)


def loki_lines(text: str) -> tuple[list[str], list[str]]:
    """Split Loki log lines into alerts and warnings.

    Loki writes ``[ALERT]`` on the console and ``LOKI: Alert:`` in a log file;
    both are accepted, case-insensitively.
    """
    alerts: list[str] = []
    warnings: list[str] = []
    for line in text.splitlines():
        matched = _LOKI_LEVEL.search(line)
        if matched is None:
            continue
        level = (matched.group(1) or matched.group(2) or "").lower()
        target = alerts if level == "alert" else warnings
        target.append(line.strip()[:300])
    return alerts, warnings


def loki_explanation(line: str) -> str:
    """Return why a Loki hit is a known false positive, or an empty string."""
    found = _LOKI_FILE.search(line)
    path = found.group(1) if found else ""
    for pattern, reason in _LOKI_SELF:
        if pattern.search(path):
            return reason
    return ""


def ufw_locked_down(text: str) -> bool:
    """Return True when ufw is active, inbound deny, outbound allow."""
    lowered = text.lower()
    active = "status: active" in lowered
    deny = "deny (incoming)" in lowered
    allow = "allow (outgoing)" in lowered
    return active and deny and allow


def ufw_active(text: str) -> bool | None:
    """Return ufw status, or None when the output is not a status report."""
    lowered = text.lower()
    if "status: active" in lowered:
        return True
    if "status: inactive" in lowered:
        return False
    return None


def firewalld_running(text: str) -> bool:
    """Return True when firewall-cmd reports ``running``."""
    return text.strip().lower().startswith("running")


def docker_user_missing(iptables_s: str, interfaces: list[str]) -> list[str]:
    """Return physical interfaces that lack a keysweep DROP in DOCKER-USER."""
    missing: list[str] = []
    for name in interfaces:
        if not _docker_user_drops(iptables_s, name):
            missing.append(name)
    return missing


def docker_user_comment_lines(iptables_s: str) -> list[str]:
    """Return ``iptables -S`` lines that belong to keysweep."""
    return [
        line
        for line in iptables_s.splitlines()
        if "keysweep-docker-lan-block" in line and line.startswith("-A ")
    ]


def _docker_user_drops(iptables_s: str, name: str) -> bool:
    for line in iptables_s.splitlines():
        fields = line.split()
        if "keysweep-docker-lan-block" not in fields:
            continue
        if "-j" not in fields or "-i" not in fields:
            continue
        jump_at = fields.index("-j")
        iface_at = fields.index("-i")
        if jump_at + 1 >= len(fields) or iface_at + 1 >= len(fields):
            continue
        if fields[jump_at + 1] == "DROP" and fields[iface_at + 1] == name:
            return True
    return False


def _add(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)
