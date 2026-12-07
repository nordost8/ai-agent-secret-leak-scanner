"""Firewall fixes print commands and refuse to apply without --yes."""

from __future__ import annotations

import pytest

from keysweep.cli import main
from keysweep.fix import apply_docker, apply_ufw, docker_plan, format_plan, render_script
from tests.fakes import FakeRunner


def test_plan_prints_files_and_sudo_commands() -> None:
    text = format_plan(docker_plan(remove=False))
    assert "keysweep-docker-lan-block" in text
    assert "sudo iptables -S DOCKER-USER" in text
    assert "sudo -S" not in text
    script = render_script()
    assert "wlo1" not in script
    assert "iptables -C" in script
    assert "/sys/class/net" in script


def test_fix_refuses_without_yes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["fix", "ufw-enable"]) == 2
    captured = capsys.readouterr()
    assert "sudo ufw default deny incoming" in captured.out
    assert "sudo ufw --force enable" in captured.out
    assert "--yes" in captured.err
    assert "sudo -S" not in captured.out


def test_apply_docker_verifies_the_chain() -> None:
    runner = FakeRunner()
    for name in ("iptables", "install", "tee", "chmod", "systemctl"):
        runner.available[name] = f"/usr/bin/{name}"
    runner.stub(
        ["iptables", "-S", "DOCKER-USER"],
        stdout=("-A DOCKER-USER -i eth0 -m comment --comment keysweep-docker-lan-block -j DROP\n"),
    )
    message = apply_docker(runner, remove=False, interfaces=["eth0"])
    assert "installed" in message
    assert any(sudo for sudo in runner.sudos)
    written = [body for body in runner.inputs if body and "iptables -C" in body]
    assert written
    assert "wlo1" not in written[0]


def test_apply_docker_remove_is_idempotent_when_rules_are_gone() -> None:
    runner = FakeRunner()
    runner.available["iptables"] = "/usr/sbin/iptables"
    runner.available["systemctl"] = "/usr/bin/systemctl"
    runner.available["rm"] = "/bin/rm"
    runner.stub(["iptables", "-S", "DOCKER-USER"], stdout="")
    runner.stub(["iptables", "-S", "DOCKER-USER"], stdout="")
    message = apply_docker(runner, remove=True)
    assert message.startswith("removed")


def test_apply_ufw_checks_the_policy() -> None:
    runner = FakeRunner()
    runner.available["ufw"] = "/usr/sbin/ufw"
    runner.stub(
        ["ufw", "status", "verbose"],
        stdout="Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n",
    )
    assert "active" in apply_ufw(runner)
