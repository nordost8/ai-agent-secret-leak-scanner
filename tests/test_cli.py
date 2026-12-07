"""CLI surface for the phase A commands."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from keysweep.cli import main
from tests.samples import cases


def test_doctor_reports_tools_only(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["doctor"]) == 0
    text = capsys.readouterr().out.lower()
    assert "keysweep 0.1.0" in text
    assert "openpyxl" in text
    assert "pyzipper" in text
    for word in ("audit", "fix", "guard", "sweep"):
        assert re.search(rf"(?<![a-z]){word}(?![a-z])", text) is None


@pytest.mark.parametrize("command", ["audit", "fix", "guard", "sweep"])
def test_later_commands_are_not_registered(command: str) -> None:
    with pytest.raises(SystemExit):
        main([command])


def test_runs_list_and_show_are_masked(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret = cases()["sendgrid"][0]
    path = isolated / "proj" / ".env"
    path.parent.mkdir(parents=True)
    path.write_text("SENDGRID_API_KEY=" + secret + "\n", encoding="utf-8")
    assert main(["scan", str(path), "--no-idle"]) == 1
    capsys.readouterr()
    assert main(["runs", "list"]) == 0
    assert main(["runs", "show"]) == 1
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    assert "findings=1" in captured.out
