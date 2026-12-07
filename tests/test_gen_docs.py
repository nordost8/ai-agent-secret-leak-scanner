"""The committed generated docs match the code."""

from __future__ import annotations

from pathlib import Path

from keysweep.tools.gen_docs import render_locations, render_providers

_ROOT = Path(__file__).resolve().parents[1]


def test_providers_doc_is_current() -> None:
    assert (_ROOT / "docs" / "PROVIDERS.md").read_text(encoding="utf-8") == render_providers()


def test_locations_doc_is_current() -> None:
    text = (_ROOT / "docs" / "AGENT-LOCATIONS.md").read_text(encoding="utf-8")
    assert text == render_locations()
