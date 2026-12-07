"""The repository itself must not contain a secret the scanner would flag."""

from __future__ import annotations

from pathlib import Path

from keysweep.scan import scan_paths


def test_repository_scan_is_clean() -> None:
    root = Path(__file__).resolve().parents[1]
    result = scan_paths([root], home=root)
    leaked = [
        (item.rule_id, item.masked, [hit.path for hit in item.files]) for item in result.findings
    ]
    assert leaked == []
