"""Scanner behavior: rules, dedupe, names, agents, and masking."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from keysweep.cli import main
from keysweep.patterns import RULES, RULES_BY_ID
from keysweep.scan import extract_hits, scan_paths
from keysweep.util.mask import mask_secret
from tests.samples import cases


def _dump(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("rule_id", [rule.id for rule in RULES])
def test_scan_finds_each_rule(rule_id: str, tmp_path: Path) -> None:
    positive, _negative = cases()[rule_id]
    _dump(tmp_path / "work" / "sample.txt", positive + "\n")
    result = scan_paths([tmp_path / "work"], home=tmp_path)
    assert rule_id in {item.rule_id for item in result.findings}
    hits = extract_hits((positive + "\n").encode("utf-8"))
    values = [hit.value.decode("latin-1") for hit in hits if hit.rule.id == rule_id]
    assert values
    blob = json.dumps([item.to_dict() for item in result.findings])
    for value in values:
        assert value not in blob
        for finding in result.findings:
            assert value not in finding.masked


def test_json_newline_is_not_a_netlify_token(tmp_path: Path) -> None:
    body = "fc_" + ("abcd9876" * 6)
    text = "note\\" + "n" + body + '"'
    glued = "Z" + cases()["netlify"][0]
    _dump(tmp_path / "chat.json", text + "\n" + glued + "\n")
    result = scan_paths([tmp_path], home=tmp_path)
    assert result.findings == []


def test_placeholder_is_not_a_finding(tmp_path: Path) -> None:
    text = "sk-" + "proj-" + ("x" * 60)
    assert RULES_BY_ID["openai_project"].regex.search(text.encode("utf-8"))
    _dump(tmp_path / "ph.txt", text)
    result = scan_paths([tmp_path], home=tmp_path)
    assert result.findings == []


def test_legacy_key_is_not_also_generic(tmp_path: Path) -> None:
    text = cases()["openai_legacy"][0]
    _dump(tmp_path / "legacy.txt", text)
    result = scan_paths([tmp_path], home=tmp_path)
    ids = [item.rule_id for item in result.findings]
    assert ids == ["openai_legacy"]


def test_dedupe_and_variable_name(tmp_path: Path) -> None:
    secret = cases()["openai_project"][0]
    _dump(tmp_path / "a.env", "OPENAI_API_KEY=" + secret + "\n")
    _dump(tmp_path / "b.txt", '{"api_key": "' + secret + '"}')
    result = scan_paths([tmp_path], home=tmp_path)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert {Path(hit.path).name for hit in finding.files} == {"a.env", "b.txt"}
    assert "OPENAI_API_KEY" in finding.vars
    assert "api_key" in finding.vars
    assert secret not in finding.masked


def test_mask_hides_the_value() -> None:
    secret = cases()["github_classic"][0]
    masked = mask_secret(secret, kind="pat")
    assert secret not in masked
    assert "(len " in masked
    assert "…" in masked


def test_agents_only_fake_home(isolated: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = isolated
    monkeypatch.setattr("keysweep.util.paths.user_home", lambda: home)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    secret = cases()["groq"][0]
    files = {
        home / ".claude" / "projects" / "demo" / "session.jsonl": secret,
        home / ".codex" / "sessions" / "chat.jsonl": secret,
        home / ".cursor" / "projects" / "app" / "agent-transcripts" / "t.txt": secret,
        home / ".cursor" / "chats" / "c1" / "store.db": secret,
        home / ".config" / "Cursor" / "User" / "History" / "h.txt": secret,
        home / ".config" / "Cursor" / "User" / "workspaceStorage" / "w" / "state.vscdb": secret,
        home / ".config" / "Code" / "User" / "History" / "e.txt": secret,
        home / "other" / "notes.txt": secret,
    }
    for path, text in files.items():
        _dump(path, text)
    code = main(["scan", "--agents-only", "--no-idle"])
    assert code == 1
    state = Path(os.environ["XDG_STATE_HOME"]) / "keysweep" / "runs"
    run = next(state.iterdir())
    payload = json.loads((run / "findings.json").read_text(encoding="utf-8"))
    paths = [hit["path"] for item in payload["findings"] for hit in item["files"]]
    agents = {hit["agent"] for item in payload["findings"] for hit in item["files"]}
    assert any(path.endswith("session.jsonl") for path in paths)
    assert any(path.endswith("chat.jsonl") for path in paths)
    assert any("agent-transcripts" in path for path in paths)
    assert any(path.endswith("store.db") for path in paths)
    assert any(path.endswith("state.vscdb") for path in paths)
    assert any("Code" in path and path.endswith("e.txt") for path in paths)
    assert not any(path.endswith("notes.txt") for path in paths)
    assert {"claude-code", "codex", "cursor", "vscode"} <= agents
    blob = (run / "findings.json").read_text(encoding="utf-8")
    assert secret not in blob
    assert (run.stat().st_mode & 0o777) == 0o700


def test_cli_output_and_run_are_masked(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret = cases()["stripe_live"][0]
    _dump(isolated / "proj" / ".env", "STRIPE_KEY=" + secret + "\n")
    code = main(["scan", str(isolated / "proj"), "--no-idle"])
    captured = capsys.readouterr()
    assert code == 1
    assert secret not in captured.out
    assert secret not in captured.err
    state = Path(os.environ["XDG_STATE_HOME"]) / "keysweep"
    for path in state.rglob("*"):
        if path.is_file():
            assert secret not in path.read_text(encoding="utf-8", errors="replace")
    code = main(["report", "--quiet", "--csv", str(isolated / "out.csv")])
    assert code == 1
    report_text = (isolated / "out.csv").read_text(encoding="utf-8")
    assert secret not in report_text
    html_files = list(state.rglob("report.html"))
    assert html_files
    assert secret not in html_files[0].read_text(encoding="utf-8")
    again = capsys.readouterr()
    assert secret not in again.out
    assert secret not in again.err
