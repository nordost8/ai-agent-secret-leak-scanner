"""Encrypted inventory of raw values.

The CSV that contains raw secrets is written only inside the encrypted zip.
Stdout from this module is counts and the archive path.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

from keysweep.archive import write_encrypted_zip
from keysweep.errors import KeysweepError
from keysweep.models import Finding
from keysweep.patterns import RULES_BY_ID
from keysweep.scan import reread_secret

_COLUMNS = (
    "provider",
    "name",
    "kind",
    "risk",
    "status",
    "account",
    "scopes",
    "info",
    "raw",
    "masked",
    "sha256",
    "vars",
    "files",
    "rotate_url",
)

_NOISE = (
    "/site-packages/",
    "/node_modules/",
    "/.cache/",
    "/extensions/",
    "/CachedData/",
)


def _copy_private(path: Path) -> bool:
    text = str(path)
    if any(part in text for part in _NOISE):
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    return size <= 200_000


def build_inventory(
    findings: list[Finding],
    *,
    copy_private_keys: bool,
) -> dict[str, bytes]:
    """Build zip members. The caller must place them only inside the archive."""
    rows: list[list[str]] = []
    members: dict[str, bytes] = {}
    copied = 0
    for finding in findings:
        raw = "(could not re-read)"
        rule = RULES_BY_ID.get(finding.rule_id)
        if rule is not None and finding.kind != "private_key":
            secret = reread_secret(rule, [hit.path for hit in finding.files], finding.sha256)
            if secret is not None:
                raw = secret.decode("latin-1")
        if finding.kind == "private_key":
            raw = "(private key file)"
            if copy_private_keys:
                for hit in finding.files:
                    path = Path(hit.path)
                    if not _copy_private(path):
                        continue
                    copied += 1
                    name = f"private_keys/{copied:04d}{path.suffix or '.pem'}"
                    try:
                        members[name] = path.read_bytes()
                    except OSError:
                        continue
                    raw = "see " + name
                    break
        rows.append(
            [
                finding.provider,
                finding.name,
                finding.kind,
                finding.risk,
                finding.status or "",
                finding.account,
                finding.scopes,
                finding.info,
                raw,
                finding.masked,
                finding.sha256,
                ", ".join(finding.vars),
                "\n".join(hit.path for hit in finding.files[:60]),
                finding.rotate_url,
            ]
        )
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_COLUMNS)
    writer.writerows(rows)
    members["inventory.csv"] = buffer.getvalue().encode("utf-8")
    return members


def export_run(
    findings: list[Finding],
    destination: Path,
    password: str,
    *,
    include_raw: bool,
    copy_private_keys: bool,
) -> tuple[Path, int]:
    """Write an encrypted inventory. Returns the path and the row count."""
    if not include_raw:
        raise KeysweepError("refusing to write raw values without --include-raw")
    members = build_inventory(findings, copy_private_keys=copy_private_keys)
    write_encrypted_zip(destination, password, members)
    return destination, len(findings)
