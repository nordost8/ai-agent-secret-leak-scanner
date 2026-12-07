"""In-memory command runner for audit, fix, and guard tests."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from keysweep.audit.runner import CommandResult


class FakeRunner:
    """Records calls and returns queued stdout for exact argv matches."""

    def __init__(self) -> None:
        self.available: dict[str, str] = {}
        self.queue: dict[tuple[str, ...], list[CommandResult]] = {}
        self.calls: list[tuple[str, ...]] = []
        self.inputs: list[str | None] = []
        self.sudos: list[bool] = []

    def which(self, name: str) -> str | None:
        return self.available.get(name)

    def stub(self, argv: Sequence[str], stdout: str = "", code: int = 0, stderr: str = "") -> None:
        key = tuple(argv)
        self.available.setdefault(key[0], f"/usr/bin/{key[0]}")
        self.queue.setdefault(key, []).append(CommandResult(key, code, stdout, stderr))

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
        del timeout, idle, cwd
        key = tuple(str(part) for part in argv)
        self.calls.append(key)
        self.inputs.append(input_text)
        self.sudos.append(sudo)
        queued = self.queue.get(key)
        if queued:
            return queued.pop(0)
        if key and key[0] in self.available:
            return CommandResult(key, 0, "", "")
        return CommandResult(key, 127, "", "not stubbed")
