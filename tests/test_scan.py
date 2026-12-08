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


def _rule_hits(text: str, rule_id: str) -> list[str]:
    hits = extract_hits(text.encode("utf-8"))
    return [hit.value.decode("latin-1") for hit in hits if hit.rule.id == rule_id]


@pytest.mark.parametrize(
    "body",
    [
        "Ab0" + "hf_" + ("Qw9" * 20),
        "x/hf_" + ("Qw9" * 12)[:34] + "+y",
        "hf_" + ("Qw9" * 12)[:34] + "Z",
        "blob=hf_" + ("Qw9" * 12)[:34] + "==",
    ],
)
def test_huggingface_ignores_base64_runs(body: str) -> None:
    assert _rule_hits(body, "huggingface") == []


def test_huggingface_exact_token_still_matches() -> None:
    token = "hf_" + ("Qw9" * 12)[:34]
    assert _rule_hits(f'HF_TOKEN="{token}"\n', "huggingface") == [token]


@pytest.mark.parametrize(
    "url",
    [
        "postgres://app:${POSTGRES_PASSWORD:-secret}@db:5432/app",
        "postgres://${PGUSER}:${PGPASSWORD}@db/app",
        "postgresql://user:[PASSWORD]@db.example.internal:5432/postgres",
        "mysql://root:<password>@localhost/app",
        "redis://default:{{ redis_password }}@cache:6379",
        "mongodb://admin:$MONGO_PASS@mongo/admin",
        "amqp://guest:%(password)s@rabbit/",
    ],
)
def test_database_url_templates_are_ignored(url: str) -> None:
    assert _rule_hits(url + "\n", "database_url") == []


def test_database_url_real_password_still_matches() -> None:
    secret = "Tr0ub4dor" + "Kx9q"
    assert _rule_hits(f"postgres://app:{secret}@db.internal/app\n", "database_url") == [secret]


@pytest.mark.parametrize(
    "url",
    [
        "postgres://postgres:postgres@localhost/app",
        "postgres://app:secret@localhost/app",
        "postgres://productfeed:productfeed@db/productfeed",
        "postgres://app:test-password@db/app",
        "postgres://lenta_app:ваш_пароль@db/lenta",
    ],
)
def test_database_url_sample_passwords_are_ignored(url: str) -> None:
    assert _rule_hits(url + "\n", "database_url") == []


def test_mask_shows_utf8_not_mojibake(tmp_path: Path) -> None:
    secret = "журавлина9Kq"
    _dump(tmp_path / "work" / "a.env", f"DATABASE_URL=postgres://app:{secret}@db.internal/app\n")
    result = scan_paths([tmp_path / "work"], home=tmp_path)
    masks = [item.masked for item in result.findings if item.rule_id == "database_url"]
    assert masks and masks[0].startswith("ж")
    assert secret not in masks[0]


@pytest.mark.parametrize(
    "url",
    [
        "postgres://lenta_app:lenta_change_me@db/lenta",
        "postgres://app:\\u0432\\u0430\\u0448_\\u043f\\u0430\\u0440\\u043e\\u043b\\u044c@db/x",
    ],
)
def test_database_url_escaped_and_snake_placeholders(url: str) -> None:
    assert _rule_hits(url + "\n", "database_url") == []


def test_capture_var_after_escaped_newline() -> None:
    from keysweep.scan import capture_var

    data = b'{"content": "OPENAI_API_KEY=abc\\nSTRIPE_SECRET_KEY=VALUE"}'
    assert capture_var(data, data.index(b"VALUE")) == "STRIPE_SECRET_KEY"
    prose = b"use this key for now: VALUE"
    assert capture_var(prose, prose.index(b"VALUE")) == ""
