"""Listening sockets, Docker published ports, and whether a firewall covers them."""

from __future__ import annotations

from keysweep.audit.model import Finding, open_finding, skip
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner, output_text
from keysweep.audit.triage import (
    Listener,
    PublishedPort,
    docker_user_missing,
    firewalld_running,
    parse_docker_ps,
    parse_listeners,
    ufw_active,
)
from keysweep.netiface import physical_interfaces

_QUIET_PORTS = frozenset({22, 68, 123, 5353})


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Report non-loopback listeners and Docker ports that bypass the host firewall."""
    findings: list[Finding] = []
    listeners = _listeners(runner, findings)
    published = _published(runner, findings)
    ufw_text = ""
    if runner.which("ufw") is None:
        findings.append(skip("network", "ufw is not installed", "install ufw, or use firewalld"))
        firewall = False
    else:
        result = runner.run(["ufw", "status", "verbose"], timeout=20, sudo=options.root)
        ufw_text = output_text(result)
        state = ufw_active(ufw_text)
        if state is None and not options.root:
            result = runner.run(["ufw", "status"], timeout=20)
            ufw_text = output_text(result)
            state = ufw_active(ufw_text)
        firewall = bool(state)
        if state is False:
            findings.append(
                open_finding(
                    "low",
                    "network",
                    "ufw is inactive",
                    "incoming policy is not enforced",
                    "keysweep fix ufw-enable",
                )
            )
    firewalld = False
    if runner.which("firewall-cmd") is not None:
        result = runner.run(["firewall-cmd", "--state"], timeout=15)
        firewalld = firewalld_running(output_text(result))
        firewall = firewall or firewalld
    for item in listeners:
        if item.loopback or item.docker_proxy:
            continue
        severity = "low" if item.port in _QUIET_PORTS else "medium"
        process = item.process or "unknown"
        findings.append(
            open_finding(
                severity,
                "network",
                f"{item.proto} {item.address}:{item.port} ({process})",
                "listening on a non-loopback address",
                "bind to 127.0.0.1 when the service does not need the network",
            )
        )
    if published:
        findings.extend(_docker(runner, options, published, firewall, ufw_text))
    return findings


def _listeners(runner: Runner, findings: list[Finding]) -> list[Listener]:
    if runner.which("ss") is None:
        findings.append(skip("network", "ss is not installed", "install iproute2"))
        return []
    result = runner.run(["ss", "-H", "-tulpn"], timeout=20)
    return parse_listeners(output_text(result))


def _published(runner: Runner, findings: list[Finding]) -> list[PublishedPort]:
    if runner.which("docker") is None:
        return []
    result = runner.run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"], timeout=20)
    text = output_text(result)
    if result.returncode != 0:
        findings.append(
            open_finding(
                "info",
                "network",
                "docker ps was not readable",
                text[-240:],
                "add this user to the docker group, or re-run with keysweep audit --root",
            )
        )
        return []
    published = parse_docker_ps(text)
    if published:
        return published
    table = runner.run(["docker", "ps"], timeout=20)
    return parse_docker_ps(output_text(table))


def _docker(
    runner: Runner,
    options: AuditOptions,
    published: list[PublishedPort],
    firewall: bool,
    ufw_text: str,
) -> list[Finding]:
    del ufw_text
    interfaces = physical_interfaces(options.sysfs)
    iptables_text = ""
    readable = False
    if runner.which("iptables") is not None:
        result = runner.run(["iptables", "-S", "DOCKER-USER"], timeout=20, sudo=options.root)
        iptables_text = output_text(result)
        readable = result.returncode == 0 and "DOCKER-USER" in iptables_text
        if not readable and not options.root:
            return [
                open_finding(
                    "high",
                    "network",
                    _publish_title(published),
                    "DOCKER-USER was not readable; the publish may bypass the firewall",
                    "keysweep audit --root, then keysweep fix docker-lan-block",
                )
            ]
    missing = docker_user_missing(iptables_text, interfaces) if readable else list(interfaces)
    covered = readable and not missing
    if covered:
        return [
            open_finding(
                "info",
                "network",
                _publish_title(published),
                "DOCKER-USER drops these physical interfaces: " + ", ".join(interfaces),
                "no further change",
            )
        ]
    if not firewall:
        detail = "no host firewall is active, and DOCKER-USER does not drop the physical interfaces"
    else:
        detail = (
            "ufw or firewalld does not filter Docker published ports; "
            "DOCKER-USER is missing drops for: "
            + (", ".join(missing) if missing else "(none detected)")
        )
    return [
        open_finding(
            "high",
            "network",
            _publish_title(published),
            detail,
            "keysweep fix docker-lan-block",
        )
    ]


def _publish_title(published: list[PublishedPort]) -> str:
    ports = ", ".join(f"{item.name}:{item.port}" for item in published[:6])
    return f"Docker publishes on all interfaces ({ports})"
