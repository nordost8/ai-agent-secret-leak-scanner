"""Reviewed firewall fixes.

``docker-lan-block`` installs a systemd oneshot that drops Docker's published
ports on physical interfaces. Interface names are detected from sysfs at
apply time and again at boot. ``ufw-enable`` sets deny-incoming and
allow-outgoing. Both print the exact files and commands and do nothing
unless ``--yes`` is passed. sudo prompts on the terminal.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from keysweep.audit.runner import CommandResult, Runner, output_text
from keysweep.audit.triage import docker_user_comment_lines, docker_user_missing, ufw_locked_down
from keysweep.errors import KeysweepError
from keysweep.netiface import physical_interfaces, shell_skip_pattern

COMMENT = "keysweep-docker-lan-block"
LIBEXEC = Path("/usr/local/libexec/keysweep/docker-lan-block")
UNIT_PATH = Path("/etc/systemd/system/keysweep-docker-lan-block.service")
UNIT_NAME = "keysweep-docker-lan-block.service"


@dataclass(frozen=True)
class Plan:
    """What a fix would change."""

    title: str
    files: tuple[tuple[str, str], ...]
    commands: tuple[tuple[str, ...], ...]
    note: str


def render_script() -> str:
    """Shell oneshot. Physical interfaces are detected on each boot."""
    pattern = shell_skip_pattern()
    return f"""#!/bin/sh
# keysweep docker-lan-block. Rewritten by `keysweep fix docker-lan-block`.
# Interface names come from sysfs. None are hardcoded.
set -eu
comment={COMMENT}
if [ "${{1:-}}" = "--remove" ]; then
  iptables -S DOCKER-USER 2>/dev/null \\
    | sed -n 's/^-A /-D /p' \\
    | grep -F -- "$comment" \\
    | while IFS= read -r rule; do
    # shellcheck disable=SC2086
    iptables $rule || true
  done
  exit 0
fi
if ! iptables -S DOCKER-USER >/dev/null 2>&1; then
  echo "DOCKER-USER does not exist; start Docker and re-run" >&2
  exit 1
fi
if ! iptables -C DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED \\
  -m comment --comment "$comment" -j RETURN 2>/dev/null; then
  iptables -I DOCKER-USER 1 -m conntrack --ctstate RELATED,ESTABLISHED \\
    -m comment --comment "$comment" -j RETURN
fi
if ! iptables -C DOCKER-USER -i docker0 \\
  -m comment --comment "$comment" -j RETURN 2>/dev/null; then
  iptables -I DOCKER-USER 2 -i docker0 \\
    -m comment --comment "$comment" -j RETURN
fi
if ! iptables -C DOCKER-USER -i br+ \\
  -m comment --comment "$comment" -j RETURN 2>/dev/null; then
  iptables -I DOCKER-USER 3 -i br+ \\
    -m comment --comment "$comment" -j RETURN
fi
for dir in /sys/class/net/*; do
  name=$(basename "$dir")
  case "$name" in
    {pattern}) continue ;;
  esac
  if [ -e "$dir/device" ] || [ "$(cat "$dir/type" 2>/dev/null || true)" = "1" ]; then
    if ! iptables -C DOCKER-USER -i "$name" \\
      -m comment --comment "$comment" -j DROP 2>/dev/null; then
      iptables -I DOCKER-USER 4 -i "$name" \\
        -m comment --comment "$comment" -j DROP
    fi
  fi
done
"""


def render_unit() -> str:
    """systemd unit that runs the oneshot after Docker."""
    return f"""[Unit]
Description=Block Docker published ports on physical interfaces
After=docker.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={LIBEXEC}

[Install]
WantedBy=multi-user.target
"""


def docker_plan(*, remove: bool) -> Plan:
    """Describe the docker-lan-block install or removal."""
    if remove:
        commands = (
            ("systemctl", "disable", "--now", UNIT_NAME),
            ("rm", "-f", str(UNIT_PATH), str(LIBEXEC)),
            ("systemctl", "daemon-reload"),
            ("iptables", "-S", "DOCKER-USER"),
        )
        return Plan(
            title="remove docker-lan-block",
            files=(),
            commands=commands,
            note="Each remaining iptables rule with comment keysweep-docker-lan-block is deleted.",
        )
    interfaces = physical_interfaces()
    listed = (
        ", ".join(interfaces)
        if interfaces
        else "(none right now; the oneshot detects them at boot)"
    )
    return Plan(
        title="install docker-lan-block",
        files=((str(LIBEXEC), render_script()), (str(UNIT_PATH), render_unit())),
        commands=(
            ("install", "-d", "-m", "0755", str(LIBEXEC.parent)),
            ("tee", str(LIBEXEC)),
            ("chmod", "0755", str(LIBEXEC)),
            ("tee", str(UNIT_PATH)),
            ("chmod", "0644", str(UNIT_PATH)),
            ("systemctl", "daemon-reload"),
            ("systemctl", "enable", "--now", UNIT_NAME),
            ("iptables", "-S", "DOCKER-USER"),
        ),
        note=f"Physical interfaces now: {listed}. Rules are inserted only if missing.",
    )


def ufw_plan() -> Plan:
    """Describe enabling ufw with deny-in and allow-out."""
    return Plan(
        title="ufw-enable",
        files=(),
        commands=(
            ("ufw", "default", "deny", "incoming"),
            ("ufw", "default", "allow", "outgoing"),
            ("ufw", "--force", "enable"),
            ("ufw", "status", "verbose"),
        ),
        note=(
            "Incoming connections are denied, including SSH, until you add an allow rule. "
            "Outgoing connections stay allowed."
        ),
    )


def format_plan(plan: Plan) -> str:
    """Render a plan the way the CLI prints it before --yes."""
    lines = [f"keysweep fix {plan.title}", plan.note, ""]
    for path, content in plan.files:
        lines.append(f"file {path}")
        lines.append("-----")
        lines.append(content.rstrip())
        lines.append("-----")
        lines.append("")
    lines.append("commands (via sudo, password typed at the terminal):")
    for command in plan.commands:
        lines.append("  sudo " + " ".join(command))
    lines.append("")
    return "\n".join(lines)


def apply_docker(runner: Runner, *, remove: bool, interfaces: list[str] | None = None) -> str:
    """Apply docker-lan-block and check ``iptables -S DOCKER-USER``."""
    if runner.which("iptables") is None:
        raise KeysweepError("iptables is not installed")
    if remove:
        _delete_rules(runner)
        _run(runner, ["systemctl", "disable", "--now", UNIT_NAME], required=False)
        _run(runner, ["rm", "-f", str(UNIT_PATH), str(LIBEXEC)], required=True)
        _run(runner, ["systemctl", "daemon-reload"], required=False)
        listed = _run(runner, ["iptables", "-S", "DOCKER-USER"], required=False)
        if docker_user_comment_lines(output_text(listed)):
            raise KeysweepError("keysweep rules are still present in DOCKER-USER")
        return "removed docker-lan-block"
    script = render_script()
    unit = render_unit()
    _run(runner, ["install", "-d", "-m", "0755", str(LIBEXEC.parent)], required=True)
    _tee(runner, LIBEXEC, script)
    _run(runner, ["chmod", "0755", str(LIBEXEC)], required=True)
    _tee(runner, UNIT_PATH, unit)
    _run(runner, ["chmod", "0644", str(UNIT_PATH)], required=True)
    _run(runner, ["systemctl", "daemon-reload"], required=True)
    _run(runner, ["systemctl", "enable", "--now", UNIT_NAME], required=True)
    listed = _run(runner, ["iptables", "-S", "DOCKER-USER"], required=True)
    text = output_text(listed)
    names = physical_interfaces() if interfaces is None else interfaces
    missing = docker_user_missing(text, names)
    if missing:
        raise KeysweepError("DOCKER-USER is missing drops for: " + ", ".join(missing))
    return "docker-lan-block installed; iptables -S DOCKER-USER contains the drops"


def apply_ufw(runner: Runner) -> str:
    """Enable ufw and check the resulting policy."""
    if runner.which("ufw") is None:
        raise KeysweepError("ufw is not installed")
    for command in ufw_plan().commands:
        if command[:2] == ("ufw", "status"):
            continue
        _run(runner, list(command), required=True)
    status = _run(runner, ["ufw", "status", "verbose"], required=True)
    if not ufw_locked_down(output_text(status)):
        raise KeysweepError("ufw is not active with deny incoming and allow outgoing")
    return "ufw is active: deny incoming, allow outgoing"


def _tee(runner: Runner, path: Path, content: str) -> None:
    result = runner.run(["tee", str(path)], timeout=20, input_text=content, sudo=True)
    if result.returncode != 0:
        raise KeysweepError(f"could not write {path}: {output_text(result)[-200:]}")


def _run(runner: Runner, argv: list[str], *, required: bool) -> CommandResult:
    result = runner.run(argv, timeout=60, sudo=True)
    if required and result.returncode != 0:
        raise KeysweepError(
            "command failed: sudo " + " ".join(argv) + "\n" + output_text(result)[-400:]
        )
    return result


def _delete_rules(runner: Runner) -> None:
    listed = runner.run(["iptables", "-S", "DOCKER-USER"], timeout=20, sudo=True)
    if listed.returncode != 0:
        return
    for line in docker_user_comment_lines(output_text(listed)):
        _run(runner, ["iptables", "-D", *line.split()[1:]], required=False)
