"""Redaction plan, apply, restore, and the KEEP list."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from keysweep.cli import main
from keysweep.errors import KeysweepError
from keysweep.redact import apply_plan, build_plan, restore_backup
from keysweep.scan import scan_paths
from tests.samples import cases

PASSWORD = "correct-horse"


def _write(path: Path, text: str) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    path.write_bytes(data)
    return data


def test_plan_does_not_modify(isolated: Path) -> None:
    secret = cases()["groq"][0]
    path = isolated / ".claude" / "projects" / "demo" / "session.jsonl"
    original = _write(path, "user said " + secret + "\n")
    findings = scan_paths([isolated], home=isolated).findings
    plan, _secrets = build_plan(findings, home=isolated, scope="history")
    assert plan.files
    assert path.read_bytes() == original


def test_history_scope_leaves_env_and_skips_backup(isolated: Path, tmp_path: Path) -> None:
    secret = cases()["xai"][0]
    history = isolated / ".claude" / "history.jsonl"
    env = isolated / "proj" / ".env"
    original_history = _write(history, secret + "\n")
    _write(env, "XAI_API_KEY=" + secret + "\n")
    findings = scan_paths([isolated], home=isolated).findings
    plan, secrets = build_plan(findings, home=isolated, scope="history")
    assert any(item.path.endswith("history.jsonl") for item in plan.files)
    assert not any(item.path.endswith(".env") for item in plan.files)
    assert plan.backup_count == 0
    written = apply_plan(plan, secrets, yes=True, password="", backup_path=tmp_path / "unused.zip")
    assert written is None
    updated = history.read_bytes()
    assert len(updated) == len(original_history)
    assert secret.encode() not in updated
    assert b"REDACTED_" in updated
    assert secret.encode() in env.read_bytes()
    assert not (tmp_path / "unused.zip").exists()


def test_apply_text_and_sqlite_restore_round_trip(isolated: Path, tmp_path: Path) -> None:
    secret = cases()["github_classic"][0]
    env = isolated / "proj" / ".env"
    database = isolated / "proj" / "notes.db"
    original_env = _write(env, "GITHUB_TOKEN=" + secret + "\nkeep\n")
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database)
    connection.execute("create table notes (id integer primary key, body text, extra text)")
    connection.execute("insert into notes (body, extra) values (?, ?)", (secret, "keep-me"))
    connection.commit()
    connection.close()
    original_db = database.read_bytes()
    findings = scan_paths([isolated / "proj"], home=isolated).findings
    assert len(findings) == 1
    assert {Path(hit.path).name for hit in findings[0].files} == {".env", "notes.db"}
    plan, secrets = build_plan(findings, home=isolated, scope="all")
    assert plan.edit_count == 2
    assert plan.backup_count == 2
    backup = tmp_path / "backup.zip"
    apply_plan(plan, secrets, yes=True, password=PASSWORD, backup_path=backup)
    updated_env = env.read_bytes()
    assert len(updated_env) == len(original_env)
    assert secret.encode() not in updated_env
    assert b"REDACTED_" in updated_env
    connection = sqlite3.connect(database)
    body, extra = connection.execute("select body, extra from notes").fetchone()
    connection.close()
    assert extra == "keep-me"
    assert secret not in body
    assert len(body) == len(secret)
    sidecar = backup.with_suffix(".manifest.json").read_text(encoding="utf-8")
    assert secret not in sidecar
    assert restore_backup(backup, PASSWORD, yes=True) == 2
    assert env.read_bytes() == original_env
    assert database.read_bytes() == original_db
    connection = sqlite3.connect(database)
    assert connection.execute("select body, extra from notes").fetchone() == (secret, "keep-me")
    connection.close()
    with pytest.raises(KeysweepError):
        restore_backup(backup, "wrong-password", yes=True)
    with pytest.raises(KeysweepError):
        restore_backup(backup, PASSWORD, yes=False)
    assert database.read_bytes() == original_db


def test_keep_list_is_not_edited(isolated: Path, tmp_path: Path) -> None:
    secret = cases()["npm"][0]
    editable = isolated / "proj" / ".env"
    kept = [
        isolated / ".ssh" / "config",
        isolated / ".claude" / ".credentials.json",
        isolated / "profile" / "leveldb" / "0001.ldb",
    ]
    _write(editable, "NPM_TOKEN=" + secret + "\n")
    originals = {path: _write(path, "token=" + secret + "\n") for path in kept}
    findings = scan_paths([isolated], home=isolated).findings
    plan, secrets = build_plan(findings, home=isolated, scope="all")
    assert len(plan.kept) == len(kept)
    assert plan.edit_count == 1
    with pytest.raises(KeysweepError):
        apply_plan(plan, secrets, yes=False, password=PASSWORD, backup_path=tmp_path / "b.zip")
    for path, data in originals.items():
        assert path.read_bytes() == data
    apply_plan(plan, secrets, yes=True, password=PASSWORD, backup_path=tmp_path / "b.zip")
    for path, data in originals.items():
        assert path.read_bytes() == data
    assert secret.encode() not in editable.read_bytes()


def test_cli_plan_and_apply_without_yes(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret = cases()["figma"][0]
    path = isolated / "proj" / ".env"
    original = "FIGMA=" + secret + "\n"
    _write(path, original)
    assert main(["scan", str(path), "--no-idle"]) == 1
    assert main(["redact", "plan", "--scope", "all"]) == 1
    assert path.read_text(encoding="utf-8") == original
    assert main(["redact", "apply", "--scope", "all"]) == 2
    assert path.read_text(encoding="utf-8") == original
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    assert "without --yes" in captured.err
