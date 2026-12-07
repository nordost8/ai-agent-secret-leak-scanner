"""Guards use a fake home and a temporary git repository."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from keysweep.cli import main
from keysweep.guard import (
    HOOK_COMMAND,
    install_claude,
    install_git,
    install_timer,
    merge_claude_settings,
    remove_claude_hook,
    timer_run,
    uninstall_git,
)
from tests.fakes import FakeRunner
from tests.samples import cases


def test_claude_hook_merge_keeps_other_hooks(tmp_path: Path) -> None:
    original = {
        "theme": "dark",
        "hooks": {
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo keep-me"}]}],
            "Stop": [{"hooks": [{"type": "command", "command": "echo stop"}]}],
        },
    }
    merged = merge_claude_settings(dict(original))
    text = json.dumps(merged)
    assert "echo keep-me" in text
    assert "echo stop" in text
    assert HOOK_COMMAND in text
    assert merged["theme"] == "dark"
    again = merge_claude_settings(merged)
    commands = json.dumps(again).count(HOOK_COMMAND)
    assert commands == 1
    removed = remove_claude_hook(again)
    dumped = json.dumps(removed)
    assert HOOK_COMMAND not in dumped
    assert "echo keep-me" in dumped
    assert "echo stop" in dumped


def test_install_backs_up_settings(isolated: Path) -> None:
    path = isolated / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text('{"theme": "dark", "hooks": {}}\n', encoding="utf-8")
    message = install_claude(isolated)
    assert "installed" in message
    backups = list((isolated / ".claude").glob("settings.json.bak-*"))
    assert len(backups) == 1
    assert "dark" in backups[0].read_text(encoding="utf-8")
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert HOOK_COMMAND in json.dumps(saved)


def test_git_hook_chains_and_blocks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "dev"], cwd=repo, check=True)
    hooks = repo / ".git" / "hooks"
    previous = hooks / "pre-commit"
    previous.write_text("#!/bin/sh\ntouch chained-ok\n", encoding="utf-8")
    previous.chmod(0o755)
    install_git(repo)
    secret = cases()["openai_project"][0]
    leaked = repo / "notes.txt"
    leaked.write_text("OPENAI_API_KEY=" + secret + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "notes.txt"], cwd=repo, check=True)
    denied = subprocess.run(["git", "commit", "-m", "nope"], cwd=repo, capture_output=True)
    assert denied.returncode != 0
    assert secret.encode() not in denied.stderr
    assert (repo / "chained-ok").is_file()
    leaked.write_text("OPENAI_API_KEY=replaced\n", encoding="utf-8")
    subprocess.run(["git", "add", "notes.txt"], cwd=repo, check=True)
    allowed = subprocess.run(["git", "commit", "-m", "ok"], cwd=repo, capture_output=True)
    assert allowed.returncode == 0
    uninstall_git(repo)
    restored = (hooks / "pre-commit").read_text(encoding="utf-8")
    assert "chained-ok" in restored


def test_timer_notifies_on_new_live_looking_secrets(isolated: Path) -> None:
    secret = cases()["sendgrid"][0]
    path = isolated / ".claude" / "projects" / "demo" / "session.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text("SENDGRID_API_KEY=" + secret + "\n", encoding="utf-8")
    runner = FakeRunner()
    runner.available["notify-send"] = "/usr/bin/notify-send"
    assert timer_run(runner) == 1
    assert runner.calls
    message = runner.calls[0][-1]
    assert secret not in message
    assert "new live-looking" in message
    assert timer_run(runner) == 0


def test_timer_units_and_guard_status(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runner = FakeRunner()
    runner.available["systemctl"] = "/usr/bin/systemctl"
    message = install_timer(isolated, runner)
    assert "enabled" in message
    unit = isolated / ".config" / "systemd" / "user" / "keysweep-scan.service"
    assert "guard run-timer" in unit.read_text(encoding="utf-8")
    assert "Nice=19" in unit.read_text(encoding="utf-8")
    assert main(["guard", "status"]) == 0
    text = capsys.readouterr().out
    assert "timer: installed" in text
    assert "claude-hook: absent" in text
