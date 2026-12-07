"""World-readable secret files: templates, reachability, and aggregation."""

from __future__ import annotations

from pathlib import Path

import pytest

from keysweep.audit import credentials
from keysweep.audit.fs import others_can_reach


def _home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    for name in (".env", ".env.example", "server.key", "notes.txt"):
        path = home / "proj" / name
        path.write_text("x\n", encoding="utf-8")
        path.chmod(0o644)
    return home


def test_closed_home_aggregates_into_one_low_finding(tmp_path: Path) -> None:
    home = _home(tmp_path)
    found = credentials._loose(home)
    assert [item.severity for item in found] == ["low"]
    assert "2 secret file(s)" in found[0].title


def test_reachable_files_are_high_and_templates_are_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    monkeypatch.setattr(credentials, "others_can_reach", lambda path, cache=None: True)
    found = credentials._loose(home)
    assert sorted(Path(item.detail).name for item in found) == [".env", "server.key"]
    assert {item.severity for item in found} == {"high"}


def test_others_can_reach_uses_parent_modes(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "f"
    cache = {parent: True for parent in target.parents}
    assert others_can_reach(target, cache)
    cache[tmp_path / "a"] = False
    assert not others_can_reach(target, cache)
