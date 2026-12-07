"""Password assignments, URL credentials, and user needles."""

from __future__ import annotations

from pathlib import Path

import pytest

from keysweep.cli import main
from keysweep.errors import KeysweepError
from keysweep.passwords import scan_passwords
from tests.samples import alphabet


def test_assignments_urls_and_needles(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    password = alphabet(12, "qwrtpsdfgh")
    needle = "bird" + "ferry" + "91"
    root = isolated / "app"
    env = root / ".env"
    notes = root / "notes.txt"
    binary = root / "dump.dat"
    env.parent.mkdir(parents=True)
    env.write_text("DB_PASSWORD=" + password + "\n", encoding="utf-8")
    notes.write_text("postgres://appuser:" + password + "@db.internal/app\n", encoding="utf-8")
    binary.write_bytes(b"\x00\x01" + needle.encode("utf-8") + b"\xff")
    assert main(["passwords", str(root), "--needle", needle, "--no-idle"]) == 1
    captured = capsys.readouterr()
    assert password not in captured.out
    assert needle not in captured.out
    assert "needle" in captured.out
    assert "url" in captured.out or "assignment" in captured.out
    hits = scan_passwords([root], home=isolated, needles=[needle])
    kinds = {hit.kind for hit in hits}
    assert "needle" in kinds
    assert kinds & {"url", "assignment"}
    for hit in hits:
        assert password not in hit.masked
        assert needle not in hit.masked


def test_placeholders_are_ignored(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text("DB_PASSWORD=changeme\nAPI_SECRET=xxxxxx\n", encoding="utf-8")
    assert scan_passwords([tmp_path], home=tmp_path) == []


def test_short_needle_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(KeysweepError):
        scan_passwords([tmp_path], home=tmp_path, needles=["ab"])
