"""Triage parsers and the audit orchestrator."""

from __future__ import annotations

from pathlib import Path

from keysweep.audit.chkrootkit import run as run_chkrootkit
from keysweep.audit.options import AuditOptions
from keysweep.audit.orchestrator import run_audit
from keysweep.audit.rkhunter import run as run_rkhunter
from keysweep.audit.runner import command_line
from keysweep.audit.triage import (
    docker_user_missing,
    mal_advisories,
    parse_docker_ps,
    parse_listeners,
    rkhunter_changed_files,
    sudo_s_lines,
    triage_chkrootkit,
    verify_output_mentions,
)
from keysweep.netiface import physical_interfaces
from tests.fakes import FakeRunner

FIXTURES = Path(__file__).parent / "fixtures"


def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_rkhunter_extracts_changed_files() -> None:
    paths = rkhunter_changed_files(_text("rkhunter_properties.txt"))
    assert paths == ["/usr/bin/lsof", "/usr/sbin/rsyslogd", "/bin/dash"]


def test_package_verify_ignores_a_different_path() -> None:
    assert verify_output_mentions("??5?????? /usr/bin/lsof\n", "/usr/bin/ls") is False
    assert verify_output_mentions("??5?????? /usr/bin/lsof\n", "/usr/bin/lsof") is True
    assert verify_output_mentions("", "/usr/bin/lsof") is False


def test_rkhunter_triage_uses_the_package_manager(tmp_path: Path) -> None:
    runner = FakeRunner()
    runner.stub(
        ["rkhunter", "--check", "--sk", "--nocolors", "--rwo"],
        stdout=_text("rkhunter_properties.txt"),
    )
    runner.stub(["dpkg", "-S", "/usr/bin/lsof"], stdout="lsof: /usr/bin/lsof\n")
    runner.stub(["dpkg", "--verify", "lsof"], stdout="")
    runner.stub(["dpkg", "-S", "/usr/sbin/rsyslogd"], stdout="rsyslog: /usr/sbin/rsyslogd\n")
    runner.stub(["dpkg", "--verify", "rsyslog"], stdout="??5?????? /usr/sbin/rsyslogd\n")
    runner.stub(
        ["dpkg", "-S", "/bin/dash"],
        stdout="dpkg-query: no path found matching pattern /bin/dash\n",
    )
    findings = run_rkhunter(runner, AuditOptions(home=tmp_path, sys_root=tmp_path))
    by_title = {item.title: item.status for item in findings}
    assert by_title["false positive: /usr/bin/lsof"] == "false-positive"
    assert by_title["package checksum mismatch: /usr/sbin/rsyslogd"] == "open"
    assert by_title["changed file is not owned by a package: /bin/dash"] == "open"


def test_chkrootkit_triage_explains_known_heuristics() -> None:
    hits = {item.title: item for item in triage_chkrootkit(_text("chkrootkit_triage.txt"))}
    assert hits["BPFDoor heuristic matched a browser or Electron binary"].status == "false-positive"
    assert (
        "unix_seqpacket_recvmsg"
        in hits["BPFDoor heuristic matched a browser or Electron binary"].detail
    )
    network = hits["promiscuous socket belongs to NetworkManager or wpa_supplicant"]
    assert network.status == "explained"
    assert hits["interface is promiscuous"].status == "open"
    script = [item for item in hits.values() if "cache-clean.sh" in item.title]
    assert script and script[0].status == "explained"
    assert hits["possible Xor.DDoS binary"].status == "open"
    assert hits["wtmp entry looks deleted or inconsistent"].status == "open"
    assert hits["chkrootkit reported an infection"].severity == "high"


def test_ss_listeners_skip_loopback() -> None:
    listeners = parse_listeners(_text("ss_tulpn.txt"))
    exposed = [(item.port, item.process) for item in listeners if not item.loopback]
    assert (22, "sshd") in exposed
    assert (443, "nginx") in exposed
    assert (8080, "docker-proxy") in exposed
    assert all(item.port != 631 for item in listeners if not item.loopback)
    assert any(item.loopback and item.port == 631 for item in listeners)


def test_docker_ps_published_ports() -> None:
    ports = parse_docker_ps(_text("docker_ps.txt"))
    pairs = {(item.name, item.port) for item in ports}
    assert ("web", 8080) in pairs
    assert ("app", 3000) in pairs
    assert all(item.name != "db" for item in ports)


def test_osv_reports_only_mal_advisories() -> None:
    found = mal_advisories(_text("osv_scanner.json"))
    by_id = {item.advisory: item for item in found}
    assert set(by_id) == {"MAL-2023-462", "MAL-2024-1000"}
    assert by_id["MAL-2023-462"].severity == "low"
    assert "macOS" in by_id["MAL-2023-462"].note
    assert by_id["MAL-2024-1000"].severity == "high"
    assert by_id["MAL-2024-1000"].package == "evil-widget"


def test_sudo_s_requires_an_inline_password() -> None:
    lines = sudo_s_lines(_text("crontab_sudo_s.txt"))
    assert len(lines) == 2
    assert all("sudo -S" in line for line in lines)
    assert all("logger" not in line for line in lines)


def test_docker_user_drop_match() -> None:
    text = (
        "-A DOCKER-USER -m comment --comment keysweep-docker-lan-block -j RETURN\n"
        "-A DOCKER-USER -i eth0 -m comment --comment keysweep-docker-lan-block -j DROP\n"
    )
    assert docker_user_missing(text, ["eth0", "enp1s0"]) == ["enp1s0"]


def test_sudo_prefix_never_reads_a_password_from_stdin() -> None:
    line = command_line(["iptables", "-S", "DOCKER-USER"], sudo=True, idle=False)
    assert line[:2] == ["sudo", "--prompt"]
    assert "-S" not in line[:4]
    assert "--stdin" not in line[:4]
    assert line[4:] == ["iptables", "-S", "DOCKER-USER"]


def test_physical_interfaces_skip_virtual_names(tmp_path: Path) -> None:
    root = tmp_path / "sys"
    eth = root / "class" / "net" / "eth0"
    eth.mkdir(parents=True)
    (eth / "device").mkdir()
    (eth / "type").write_text("1\n", encoding="utf-8")
    docker = root / "class" / "net" / "docker0"
    docker.mkdir()
    (docker / "device").mkdir()
    (docker / "type").write_text("1\n", encoding="utf-8")
    loop = root / "class" / "net" / "lo"
    loop.mkdir()
    (loop / "type").write_text("772\n", encoding="utf-8")
    bond = root / "class" / "net" / "bond0"
    bond.mkdir()
    (bond / "type").write_text("1\n", encoding="utf-8")
    assert physical_interfaces(root) == ["bond0", "eth0"]


def test_quick_audit_skips_long_and_root_checks(tmp_path: Path) -> None:
    runner = FakeRunner()
    options = AuditOptions(
        home=tmp_path,
        sys_root=tmp_path,
        sysfs=tmp_path / "sys",
        quick=True,
        root=False,
        progress_path=tmp_path / "progress.json",
    )
    findings = run_audit(runner, options)
    skipped = {item.check for item in findings if item.status == "skipped"}
    assert {"clamav", "maldet", "loki", "unhide"} <= skipped
    assert not any(runner.sudos)
    assert (tmp_path / "progress.json").is_file()


def test_chkrootkit_without_root_does_not_use_sudo(tmp_path: Path) -> None:
    runner = FakeRunner()
    runner.stub(["chkrootkit"], stdout="Checking `nothing'... not tested\n")
    findings = run_chkrootkit(runner, AuditOptions(home=tmp_path, root=False))
    assert runner.sudos == [False]
    assert any(item.status == "skipped" for item in findings)


def test_scanners_that_refuse_without_root_are_skipped(tmp_path: Path) -> None:
    options = AuditOptions(home=tmp_path, root=False)
    rkhunter = FakeRunner()
    rkhunter.stub(
        ["rkhunter", "--check", "--sk", "--nocolors", "--rwo"],
        stdout="You must be the root user to run this program.\n",
        code=1,
    )
    refused = run_rkhunter(rkhunter, options)
    assert refused[0].status == "skipped"
    assert refused[0].title == "rkhunter needs root"
    assert not any(rkhunter.sudos)

    chk = FakeRunner()
    chk.stub(["chkrootkit"], stdout="/usr/sbin/chkrootkit needs root privileges\n", code=1)
    skipped = run_chkrootkit(chk, options)
    assert skipped[0].status == "skipped"
    assert "needs root" in skipped[0].title
    assert not any(chk.sudos)


def test_loki_log_file_format_and_self_hits() -> None:
    from pathlib import Path

    from keysweep.audit.loki import loki_findings

    text = (Path(__file__).parent / "fixtures" / "loki.log").read_text(encoding="utf-8")
    found = loki_findings(text)
    by_status = {(item.status, item.severity, item.title) for item in found}
    assert ("open", "high", "Loki alert") in by_status
    assert ("open", "medium", "Loki warning") in by_status
    explained = [item for item in found if item.status == "explained"]
    assert len(explained) == 2
    assert all("maldet" in item.detail for item in explained)
    open_items = [item for item in found if item.status == "open"]
    assert {item.title for item in open_items} == {"Loki alert", "Loki warning"}
    assert any("invoice.pdf.exe" in item.detail for item in open_items)
    assert any("pydantic_core" in item.detail for item in open_items)
