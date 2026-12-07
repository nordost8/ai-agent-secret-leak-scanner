"""Command execution for audit, fix, and guard.

``sudo`` is prefixed only when a check asks for it. The password is typed at
the terminal. ``-S`` / ``--stdin`` are never added, and the password is never
an argument or an environment variable.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from keysweep.errors import KeysweepError

SUDO_PROMPT = "[keysweep] sudo password: "


@dataclass(frozen=True)
class CommandResult:
    """Captured output of one command."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def output_text(result: CommandResult) -> str:
    """Join stdout and stderr for parsers."""
    if result.stdout and result.stderr:
        return result.stdout + "\n" + result.stderr
    return result.stdout or result.stderr


def command_line(argv: Sequence[str], *, sudo: bool, idle: bool) -> list[str]:
    """Build the argv that will actually be executed.

    Idle wraps the command in ``nice -n 19`` and ``ionice -c 3`` when those
    tools exist. Sudo is ``sudo --prompt ... -- <command>`` with no ``-S``.
    """
    cmd = [str(part) for part in argv]
    if not cmd:
        raise KeysweepError("refusing to run an empty command")
    if cmd[0] == "sudo":
        raise KeysweepError("pass sudo=True instead of putting sudo in the command")
    wrapped: list[str] = []
    if idle:
        if shutil.which("nice"):
            wrapped.extend(["nice", "-n", "19"])
        if shutil.which("ionice"):
            wrapped.extend(["ionice", "-c", "3"])
    cmd = wrapped + cmd
    if sudo:
        # The password prompt is the terminal. Never add -S / --stdin.
        # A later argument such as `iptables -S` is unrelated and must stay.
        prefix = ["sudo", "--prompt", SUDO_PROMPT, "--"]
        if "-S" in prefix or "--stdin" in prefix:
            raise KeysweepError("refusing to run sudo -S")
        cmd = prefix + cmd
    return cmd


class Runner(Protocol):
    """Something that can look up a tool and run a command."""

    def which(self, name: str) -> str | None:
        """Return the executable path, or None when it is not installed."""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        input_text: str | None = None,
        idle: bool = False,
        sudo: bool = False,
        cwd: Path | None = None,
    ) -> CommandResult:
        """Run ``argv`` and capture its output."""


class SubprocessRunner:
    """Run commands on this machine.

    A sudo command inherits the terminal so the operator can type the
    password. The password is not read by keysweep and is not stored.
    """

    def which(self, name: str) -> str | None:
        """Return ``shutil.which``."""
        return shutil.which(name)

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        input_text: str | None = None,
        idle: bool = False,
        sudo: bool = False,
        cwd: Path | None = None,
    ) -> CommandResult:
        """Run one command. Timeouts become ``timed_out`` results, not raises."""
        cmd = command_line(argv, sudo=sudo, idle=idle)
        # sudo reads the password from the tty, not from stdin, unless -S is
        # set (it is not). A script body may still be passed on stdin to tee.
        if input_text is not None:
            stdin: int | None = subprocess.PIPE
        elif sudo:
            stdin = None
        else:
            stdin = subprocess.DEVNULL
        try:
            completed = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                stdin=stdin,
                text=True,
                timeout=timeout,
                cwd=str(cwd) if cwd is not None else None,
                input=input_text,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = exc.stderr if isinstance(exc.stderr, str) else ""
            return CommandResult(tuple(cmd), 124, stdout, stderr, timed_out=True)
        except OSError as exc:
            return CommandResult(tuple(cmd), 127, "", str(exc))
        return CommandResult(
            tuple(cmd),
            completed.returncode,
            completed.stdout,
            completed.stderr,
        )


def default_runner() -> SubprocessRunner:
    """Return the real command runner."""
    return SubprocessRunner()
