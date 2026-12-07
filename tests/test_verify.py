"""Provider checks with a fake HTTP client. No test opens a socket."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path

import pytest

from keysweep.cli import main
from keysweep.scan import scan_paths
from keysweep.verify import verify_finding
from tests.samples import cases

Response = tuple[int | None, dict[str, str], bytes]


def _scan(root: Path, name: str, text: str):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    result = scan_paths([root], home=root)
    assert result.findings
    return result.findings


def _install(monkeypatch: pytest.MonkeyPatch, responder):
    calls: list[str] = []
    paused = {"n": 0}

    def fake(
        url: str,
        headers: Mapping[str, str] | None = None,
        method: str = "GET",
        data: bytes | None = None,
        timeout: float = 12.0,
    ) -> Response:
        calls.append(url)
        return responder(url, dict(headers or {}), method, data)

    def stop() -> None:
        paused["n"] += 1

    monkeypatch.setattr("keysweep.verify.http_request", fake)
    monkeypatch.setattr("keysweep.verify.pause", stop)
    return calls, paused


@pytest.mark.parametrize("rule_id", ["github_refresh", "anthropic_refresh", "google_refresh"])
def test_refresh_tokens_are_not_sent(
    rule_id: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = cases()[rule_id][0]
    calls, paused = _install(monkeypatch, lambda *_args: (200, {}, b"{}"))
    findings = _scan(tmp_path, "OPENAI/token.txt", secret + "\n")
    finding = next(item for item in findings if item.rule_id == rule_id)
    verify_finding(finding)
    assert calls == []
    assert paused["n"] == 0
    assert finding.status == "NOT_CHECKED"
    assert "not sent" in finding.info
    assert secret not in json.dumps(finding.to_dict())


def test_generic_key_without_a_provider_is_not_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = cases()["generic_sk_hex32"][0]
    calls, paused = _install(monkeypatch, lambda *_args: (200, {}, b"{}"))
    finding = _scan(tmp_path, "notes.txt", secret + "\n")[0]
    verify_finding(finding)
    assert calls == []
    assert paused["n"] == 0
    assert finding.status == "NOT_CHECKED"
    assert "not sent" in finding.info


def test_provider_is_guessed_from_the_variable_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = cases()["generic_sk_48"][0]

    def responder(url: str, headers: dict[str, str], _method: str, _data: bytes | None) -> Response:
        token = headers.get("Authorization", "").split(" ", 1)[-1]
        assert "api.deepseek.com" in url
        body = json.dumps({"balance_infos": [{"total_balance": token, "currency": "USD"}]}).encode(
            "utf-8"
        )
        return 200, {}, body

    calls, paused = _install(monkeypatch, responder)
    finding = _scan(tmp_path, "app.env", "DEEPSEEK_API_KEY=" + secret + "\n")[0]
    assert any("DEEPSEEK" in name.upper() for name in finding.vars)
    verify_finding(finding)
    assert calls and all("api.deepseek.com" in url for url in calls)
    assert paused["n"] == 1
    assert finding.status == "LIVE"
    assert finding.provider == "DeepSeek"
    assert secret not in finding.info
    assert secret not in finding.account
    assert secret not in json.dumps(finding.to_dict())


def test_http_401_is_dead_and_429_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    groq = cases()["groq"][0]
    openai = cases()["openai_project"][0]
    seen: list[str] = []

    def responder(
        url: str, _headers: dict[str, str], _method: str, _data: bytes | None
    ) -> Response:
        seen.append(url)
        if "groq" in url:
            return 401, {}, b""
        return 429, {}, b""

    _install(monkeypatch, responder)
    (tmp_path / "a.txt").write_text(groq + "\n" + openai + "\n", encoding="utf-8")
    findings = scan_paths([tmp_path], home=tmp_path).findings
    for finding in findings:
        verify_finding(finding)
    by_id = {item.rule_id: item for item in findings}
    assert by_id["groq"].status == "DEAD"
    assert by_id["openai_project"].status == "UNKNOWN"
    assert "429" in by_id["openai_project"].info
    blob = json.dumps([item.to_dict() for item in findings])
    assert groq not in blob
    assert openai not in blob
    assert seen


def test_google_403_is_live_noise_and_scrubbed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = cases()["google_api"][0]

    def responder(
        url: str, _headers: dict[str, str], _method: str, _data: bytes | None
    ) -> Response:
        assert secret in url
        body = json.dumps(
            {"error": {"message": "blocked " + secret, "errors": [{"reason": "SERVICE_DISABLED"}]}}
        ).encode("utf-8")
        return 403, {}, body

    calls, _paused = _install(monkeypatch, responder)
    finding = _scan(tmp_path, "g.txt", secret + "\n")[0]
    verify_finding(finding)
    assert calls
    assert finding.status == "LIVE"
    assert finding.noise is True
    assert secret not in finding.info
    assert secret not in json.dumps(finding.to_dict())


def test_notion_secret_needs_a_notion_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = cases()["notion_secret"][0]
    calls, _paused = _install(monkeypatch, lambda *_args: (200, {}, b'{"name":"n"}'))
    # The directory name must not contain the provider keyword. Pytest's
    # tmp_path includes the test name, which would count as context.
    with tempfile.TemporaryDirectory(prefix="ks-plain-") as directory:
        root = Path(directory)
        finding = _scan(root, "notes.txt", secret + "\n")[0]
        verify_finding(finding)
        assert calls == []
        assert finding.status == "NOT_CHECKED"
        hinted = _scan(root, "NOTION_TOKEN.txt", "NOTION_TOKEN=" + secret + "\n")
        chosen = next(item for item in hinted if item.rule_id == "notion_secret")
        verify_finding(chosen)
        assert any("api.notion.com" in url for url in calls)
        assert chosen.status == "LIVE"
        assert secret not in json.dumps(chosen.to_dict())


def test_verify_cli_writes_no_raw_value(
    isolated: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = cases()["github_classic"][0]

    def responder(url: str, headers: dict[str, str], _method: str, _data: bytes | None) -> Response:
        token = headers.get("Authorization", "").replace("token ", "")
        body = json.dumps({"login": token}).encode("utf-8")
        return 200, {"x-oauth-scopes": "repo"}, body

    _install(monkeypatch, responder)
    path = isolated / "proj" / ".env"
    path.parent.mkdir(parents=True)
    path.write_text("GITHUB_TOKEN=" + secret + "\n", encoding="utf-8")
    assert main(["scan", str(path), "--no-idle"]) == 1
    assert main(["verify"]) == 1
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    state = Path(os.environ["XDG_STATE_HOME"]) / "keysweep"
    for item in state.rglob("*"):
        if item.is_file():
            assert secret not in item.read_text(encoding="utf-8", errors="replace")
