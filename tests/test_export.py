"""Encrypted export holds raw values only inside the archive."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from keysweep.archive import read_encrypted_zip
from keysweep.cli import main
from keysweep.errors import KeysweepError
from tests.samples import cases

PASSWORD = "correct-horse"


def test_export_opens_only_with_the_password(
    isolated: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pytest.importorskip("pyzipper")
    secret = cases()["npm"][0]
    path = isolated / "proj" / ".env"
    path.parent.mkdir(parents=True)
    path.write_text("NPM_TOKEN=" + secret + "\n", encoding="utf-8")
    assert main(["scan", str(path), "--no-idle"]) == 1
    destination = tmp_path / "inventory.zip"
    monkeypatch.setenv("KEYSWEEP_PASSWORD", PASSWORD)
    assert main(["export", "--include-raw", "--out", str(destination)]) == 0
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    raw_zip = destination.read_bytes()
    assert secret.encode() not in raw_zip
    with pytest.raises(KeysweepError):
        read_encrypted_zip(destination, "not-the-password")
    members = read_encrypted_zip(destination, PASSWORD)
    assert secret.encode() in members["inventory.csv"]
    with pytest.raises((RuntimeError, NotImplementedError, zipfile.BadZipFile)):
        with zipfile.ZipFile(destination) as handle:
            handle.read("inventory.csv")


def test_export_refuses_without_include_raw(
    isolated: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = cases()["vercel"][0]
    path = isolated / "proj" / ".env"
    path.parent.mkdir(parents=True)
    path.write_text("VERCEL_TOKEN=" + secret + "\n", encoding="utf-8")
    assert main(["scan", str(path), "--no-idle"]) == 1
    destination = tmp_path / "inventory.zip"
    assert main(["export", "--out", str(destination)]) == 2
    assert not destination.exists()
    assert secret not in capsys.readouterr().err
