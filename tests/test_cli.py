"""CLI surface."""

from __future__ import annotations

from pathlib import Path

import pytest

from keysweep.cli import main
from tests.samples import cases


def test_doctor_reports_tools(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["doctor"]) == 0
    text = capsys.readouterr().out.lower()
    assert "keysweep 0.1.0" in text
    assert "openpyxl" in text
    assert "pyzipper" in text
    for word in ("clamscan", "rkhunter", "chkrootkit", "osv-scanner", "audit", "guard"):
        assert word in text


def test_sweep_never_redacts(
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("keysweep.cli.run_audit", lambda *_args, **_kwargs: [])
    secret = cases()["sendgrid"][0]
    path = isolated / "note.txt"
    path.write_text("K=" + secret + "\n", encoding="utf-8")
    before = path.read_bytes()
    assert main(["sweep", str(path), "--no-idle"]) == 1
    assert path.read_bytes() == before
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert "does not redact" in captured.out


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
