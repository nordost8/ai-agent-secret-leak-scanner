"""Catalog matching and the KEEP list."""

from __future__ import annotations

from pathlib import Path

from keysweep.locations import is_kept, match_location, safe_to_redact


def test_agent_paths_and_keep_list(tmp_path: Path) -> None:
    home = tmp_path
    session = home / ".claude" / "projects" / "demo" / "session.jsonl"
    location = match_location(session, home)
    assert location is not None
    assert location.agent == "claude-code"
    assert location.safe_to_redact is True
    assert safe_to_redact(session, home) is True
    downloads = home / "Downloads" / "notes.txt"
    download_location = match_location(downloads, home)
    assert download_location is not None
    assert download_location.safe_to_redact is False
    assert is_kept(home / ".ssh" / "id_ed25519", home) is True
    assert is_kept(home / ".claude" / ".credentials.json", home) is True
    assert is_kept(home / "profile" / "leveldb" / "0001.ldb", home) is True
    assert safe_to_redact(home / ".ssh" / "config", home) is False
    assert match_location(home / "other" / "notes.txt", home) is None
