"""Isolate tests from the real home directory and from the network."""

from __future__ import annotations

import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point keysweep at a throwaway home and refuse real HTTP."""
    home = tmp_path / "home"
    state = tmp_path / "state"
    home.mkdir()
    state.mkdir()
    monkeypatch.setenv("KEYSWEEP_HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("KEYSWEEP_IDLE", "0")
    monkeypatch.delenv("KEYSWEEP_PASSWORD", raising=False)
    monkeypatch.delenv("KEYSWEEP_STATE_DIR", raising=False)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network disabled in tests")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    yield home
