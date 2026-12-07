"""Password assignments, URL credentials, and user-supplied needles.

Output is masked. Needles are not echoed back in full.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from keysweep.errors import KeysweepError
from keysweep.locations import MAX_SIZE
from keysweep.scan import iter_files
from keysweep.util.mask import mask_secret, sha256_hex

_ASSIGN = re.compile(
    rb"""(?i)["']?([A-Za-z_][A-Za-z0-9_.\-]{0,40}"""
    rb"""(?:password|passwd|passphrase|pwd|_pass|db_pass|secret_key|jwt_secret|"""
    rb"""client_secret|api_secret|auth_secret|session_secret))["']?"""
    rb"""\s*[:=]\s*["']?([^\s"'`<>{}\[\],;]{6,128})"""
)
_URL = re.compile(
    rb"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
    rb"amqps?|ftp|sftp|smtp|https?)://)"
    rb"([^:@\s/'\"`]{1,64}):([^@\s/'\"`]{4,128})@([A-Za-z0-9.\-_]{1,80})"
)
_BAD = re.compile(
    rb"(?i)^(\$|%|process\.env|os\.environ|env\(|getenv|true|false|null|none|"
    rb"undefined|string|password|your|example|changeme|xxx|\*{3,}|<|\{|\.\.\.|"
    rb"placeholder|redacted|required|optional|bool|number|int)"
)
_TEXT_EXT = frozenset(
    """
    .env .json .yml .yaml .ini .conf .cfg .toml .txt .sh .bash .zsh .py .js
    .mjs .cjs .ts .tsx .jsx .cs .go .rb .php .java .kt .properties .xml .sql
    .md .local .production .development .example .bak .log .netrc .pgpass
    .npmrc .pypirc .boto .rclone
    """.split()
)


@dataclass
class PasswordHit:
    """One masked password finding."""

    kind: str
    masked: str
    sha256: str
    variables: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "masked": self.masked,
            "sha256": self.sha256,
            "variables": self.variables,
            "files": self.files,
            "detail": self.detail,
        }


def _bad(value: bytes) -> bool:
    if _BAD.search(value):
        return True
    if len(value) >= 6 and len(set(value)) < 4:
        return True
    return False


def _textish(path: Path, data: bytes) -> bool:
    if path.name.startswith(".env") or path.suffix.lower() in _TEXT_EXT:
        return True
    return b"\0" not in data[:4096]


def _configish(path: Path) -> bool:
    return path.name.startswith(".env") or path.suffix.lower() in _TEXT_EXT


def _compile_needles(
    literals: Sequence[str], patterns: Sequence[str]
) -> list[tuple[str, re.Pattern[bytes]]]:
    compiled: list[tuple[str, re.Pattern[bytes]]] = []
    for text in literals:
        if len(text) < 4:
            raise KeysweepError("needle must be at least 4 characters")
        compiled.append(("needle", re.compile(re.escape(text).encode("utf-8"))))
    for text in patterns:
        if len(text) < 2:
            raise KeysweepError("needle regex is too short")
        try:
            compiled.append(("needle", re.compile(text.encode("utf-8"))))
        except re.error as exc:
            raise KeysweepError(f"needle regex is invalid: {exc}") from exc
    return compiled


def scan_passwords(
    roots: Sequence[Path],
    *,
    home: Path,
    needles: Sequence[str] = (),
    needle_regexes: Sequence[str] = (),
) -> list[PasswordHit]:
    """Search config-like files and optional needles. Results are masked."""
    extra = _compile_needles(needles, needle_regexes)
    found: dict[str, PasswordHit] = {}

    def add(
        kind: str,
        secret: bytes,
        path: Path,
        variable: str = "",
        detail: str = "",
        *,
        check: bool = True,
    ) -> None:
        if not secret or (check and _bad(secret)):
            return
        text = secret.decode("latin-1")
        digest = sha256_hex(secret)
        display = str(path).replace(text, "***") if text in str(path) else str(path)
        hit = found.get(digest)
        if hit is None:
            hit = PasswordHit(
                kind=kind,
                masked=mask_secret(text, kind="password"),
                sha256=digest,
                detail=detail,
            )
            found[digest] = hit
        if variable and variable not in hit.variables and text not in variable:
            hit.variables.append(variable[:64])
        if display not in hit.files:
            hit.files.append(display)

    for path in iter_files(roots, home=home, agents_only=False):
        try:
            info = path.stat()
        except OSError:
            continue
        if info.st_size <= 0 or info.st_size > MAX_SIZE:
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for _kind, pattern in extra:
            for match in pattern.finditer(data):
                value = match.group(0)
                if len(value) > 256:
                    continue
                add("needle", value, path, check=False)
        if not _textish(path, data):
            continue
        for match in _URL.finditer(data):
            password = match.group(3)
            if password is None or _bad(password):
                continue
            scheme = match.group(1).decode("latin-1", "replace")
            host = match.group(4).decode("latin-1", "replace")
            add("url", password, path, detail=f"{scheme}…@{host}")
        if not _configish(path):
            continue
        for match in _ASSIGN.finditer(data):
            name = match.group(1)
            value = match.group(2)
            if name is None or value is None or _bad(value):
                continue
            add("assignment", value, path, variable=name.decode("latin-1", "replace")[:64])
    hits = list(found.values())
    for hit in hits:
        hit.files.sort()
        hit.variables.sort()
    hits.sort(key=lambda item: (-len(item.files), item.kind, item.masked))
    return hits


def format_passwords(hits: list[PasswordHit], *, scanned_note: str = "") -> str:
    """Render masked password hits."""
    lines = [f"password hits: {len(hits)}"]
    if scanned_note:
        lines.append(scanned_note)
    for hit in hits:
        variables = ",".join(hit.variables[:4])
        lines.append(
            f"{hit.kind}  {hit.masked}  files={len(hit.files)}"
            + (f"  {hit.detail}" if hit.detail else "")
            + (f"  vars={variables}" if variables else "")
        )
    return "\n".join(lines) + "\n"
