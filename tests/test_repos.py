"""Repository hygiene: tracked and unignored secret files, remote URL tokens, global ignore."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from keysweep import gitignore
from keysweep.repos import is_risky, rate, scan_repos
from tests.samples import cases


@pytest.fixture(autouse=True)
def _isolated_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for key in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{key}_NAME", "t")
        monkeypatch.setenv(f"GIT_{key}_EMAIL", "t@example.invalid")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=os.environ)


def _repo(root: Path, name: str) -> Path:
    repo = root / name
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    return repo


def test_tracked_settings_with_a_key_is_high(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    repo = _repo(root, "app")
    secret, _negative = cases()["github_classic"]
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.local.json").write_text(
        '{"permissions": {"allow": ["Bash(GH_TOKEN=' + secret + ' gh pr list)"]}}\n',
        encoding="utf-8",
    )
    (repo / ".env.example").write_text("TOKEN=\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    report = scan_repos([root], home=tmp_path / "home")
    assert report.repos == [str(repo)]
    assert [(item.severity, item.title) for item in report.findings] == [
        ("high", "tracked .claude/settings.local.json")
    ]
    assert secret not in report.findings[0].detail


def test_unignored_env_and_remote_token(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    repo = _repo(root, "svc")
    (repo / ".env").write_text("DEBUG=1\n", encoding="utf-8")
    token = "ghp_" + "Ab3" * 12
    _git(repo, "remote", "add", "origin", f"https://bot:{token}@github.com/o/r.git")
    report = scan_repos([root], home=tmp_path / "home")
    titles = {(item.severity, item.title) for item in report.findings}
    assert ("low", ".env is not ignored") in titles
    assert ("high", "remote 'origin' URL contains a credential") in titles
    assert all(token not in item.detail for item in report.findings)


def test_global_gitignore_hides_the_env_file(tmp_path: Path) -> None:
    home = tmp_path / "home"
    root = tmp_path / "projects"
    repo = _repo(root, "svc")
    (repo / ".env").write_text("DEBUG=1\n", encoding="utf-8")
    assert "added" in gitignore.install(home)
    assert "already" in gitignore.install(home)
    assert scan_repos([root], home=home).findings == []
    assert "installed (" in gitignore.status(home)
    assert "removed" in gitignore.uninstall(home)
    assert gitignore.BEGIN not in gitignore.excludes_file(home).read_text(encoding="utf-8")
    assert scan_repos([root], home=home).findings


@pytest.mark.parametrize(
    ("rel", "risky"),
    [
        (".claude/settings.local.json", True),
        ("settings.local.json", False),
        (".env.production", True),
        (".env.example", False),
        ("certs/server.key", True),
        ("venv/lib/python3.12/site-packages/certifi/cacert.pem", False),
        ("certs/cacert.pem", False),
        ("deploy/id_ed25519", True),
    ],
)
def test_is_risky(rel: str, risky: bool) -> None:
    assert is_risky(rel) is risky


def test_rate() -> None:
    assert rate(".npmrc", "") is None
    assert rate(".npmrc", "1 secret(s)") == "high"
    assert rate("k.pfx", "") == "medium"
    assert rate("cert.pem", "") == "low"
    assert rate(".env", "") == "medium"
