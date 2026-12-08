"""Walk a tree, match rules, and dedupe by sha256.

Raw secret bytes live only inside this module's stack frames. Results store
the mask, the sha256, variable names, and file paths.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from keysweep.locations import (
    MAX_SIZE,
    match_location,
    skip_dir,
    skip_file,
)
from keysweep.models import FileHit, Finding
from keysweep.patterns import RULES, Rule, hint_windows, may_match
from keysweep.util import paths as pathutil
from keysweep.util.mask import (
    display_text,
    is_placeholder,
    is_sample_password,
    is_template,
    mask_secret,
    sha256_hex,
)

Progress = Callable[[int, int, Path], None]

_PEM_END = re.compile(
    rb"-----END (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"
)
_VAR = re.compile(
    rb"""["']?([A-Za-z_][A-Za-z0-9_.\-]{1,64})["']?\s*[:=]\s*["']?(?:[Bb]earer\s+|[Bb]ot\s+)?$"""
)
_VAR_SKIP = frozenset(
    {"bearer", "bot", "export", "set", "echo", "now", "here", "this", "is", "it", "use", "then"}
)
# A JSON string keeps line breaks as the two characters backslash and n.
_ESCAPED_BREAKS = (b"\\n", b"\\r", b"\\t")
_PEM_CAP = 131_072
_PEM_FALLBACK = 8_192
_VALUE_CAP = 8_192


@dataclass
class ScanResult:
    """Masked scan output."""

    findings: list[Finding]
    scanned_files: int
    roots: list[str]


@dataclass
class _Hit:
    start: int
    end: int
    rule_index: int
    rule: Rule
    value: bytes
    var: str


@dataclass
class _Bucket:
    rule: Rule
    rule_index: int
    digest: str
    masked: str
    length: int
    variables: set[str] = field(default_factory=set)
    files: dict[str, FileHit] = field(default_factory=dict)


def capture_var(data: bytes, value_start: int) -> str:
    """Return the variable or field name on this line, before the value."""
    line = data.rfind(b"\n", 0, value_start) + 1
    for escaped in _ESCAPED_BREAKS:
        at = data.rfind(escaped, line, value_start)
        if at >= 0:
            line = max(line, at + len(escaped))
    window = data[max(line, value_start - 160) : value_start]
    found = _VAR.search(window)
    if found is None:
        return ""
    name = found.group(1).decode("ascii", "ignore")
    if name.lower() in _VAR_SKIP:
        return ""
    return name


def _pem_value(data: bytes, start: int, header_end: int) -> bytes:
    end_match = _PEM_END.search(data, header_end)
    if end_match is not None and end_match.end() - start <= _PEM_CAP:
        return data[start : end_match.end()]
    return data[start : min(len(data), start + _PEM_FALLBACK)]


def _value_at(rule: Rule, match: re.Match[bytes], data: bytes) -> tuple[int, int, bytes] | None:
    group = rule.value_group
    if group:
        raw = match.group(group)
        if raw is None or is_template(match.group(0)):
            return None
        start = match.start(group)
        end = match.end(group)
    else:
        raw = match.group(0)
        start = match.start()
        end = match.end()
    if rule.pem_block:
        raw = _pem_value(data, start, match.end())
        end = start + len(raw)
    if not raw or len(raw) > (_PEM_CAP if rule.pem_block else _VALUE_CAP):
        return None
    if not rule.pem_block and is_placeholder(raw):
        return None
    if rule.kind == "password" and group and group > 1:
        user = match.group(group - 1) or b""
        if is_sample_password(raw, user):
            return None
    return start, end, raw


def _rule_matches(rule: Rule, data: bytes, lowered: bytes) -> list[re.Match[bytes]]:
    windows = hint_windows(rule, data, lowered)
    if windows is None:
        return list(rule.regex.finditer(data))
    matches: list[re.Match[bytes]] = []
    for start, end in windows:
        for match in rule.regex.finditer(data, start, end):
            if (match.end() == end and end < len(data)) or (match.start() == start and start > 0):
                return list(rule.regex.finditer(data))
            matches.append(match)
    return matches


def extract_hits(data: bytes) -> list[_Hit]:
    """Return non-overlapping secret hits in ``data``."""
    if not data:
        return []
    lowered = data.lower()
    found: list[_Hit] = []
    for index, rule in enumerate(RULES):
        if not may_match(rule, data, lowered):
            continue
        for match in _rule_matches(rule, data, lowered):
            extracted = _value_at(rule, match, data)
            if extracted is None:
                continue
            start, end, value = extracted
            found.append(
                _Hit(
                    start=start,
                    end=end,
                    rule_index=index,
                    rule=rule,
                    value=value,
                    var=capture_var(data, start),
                )
            )
    found.sort(key=lambda hit: (hit.start, -(hit.end - hit.start), hit.rule_index))
    chosen: list[_Hit] = []
    spans: list[tuple[int, int]] = []
    for hit in found:
        if any(hit.start < end and hit.end > start for start, end in spans):
            continue
        chosen.append(hit)
        spans.append((hit.start, hit.end))
    return chosen


def _safe_path(path: str, secret: str) -> str:
    if secret and secret in path:
        return path.replace(secret, "***")
    return path


def _read_file(path: Path) -> bytes | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    if info.st_size <= 0 or info.st_size > MAX_SIZE:
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def iter_files(
    roots: Sequence[Path],
    *,
    home: Path,
    agents_only: bool,
) -> Iterator[Path]:
    """Yield regular files under ``roots``. Symlinks are not followed."""
    seen: set[str] = set()
    for root in roots:
        if root.is_symlink():
            continue
        if root.is_file():
            if not skip_file(root):
                yield root
            continue
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            kept: list[str] = []
            for name in dirnames:
                child = current / name
                if child.is_symlink() or skip_dir(child, home):
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in filenames:
                path = current / name
                if path.is_symlink() or skip_file(path):
                    continue
                if agents_only and match_location(path, home) is None:
                    continue
                key = str(path)
                if key in seen:
                    continue
                seen.add(key)
                yield path


def scan_paths(
    roots: Sequence[Path],
    *,
    home: Path | None = None,
    agents_only: bool = False,
    on_progress: Progress | None = None,
) -> ScanResult:
    """Scan ``roots`` and return deduped masked findings."""
    base = home if home is not None else pathutil.user_home()
    buckets: dict[str, _Bucket] = {}
    scanned = 0
    root_text = [str(root) for root in roots]
    for path in iter_files(roots, home=base, agents_only=agents_only):
        data = _read_file(path)
        scanned += 1
        if not data:
            if on_progress is not None and scanned % 2000 == 0:
                on_progress(scanned, len(buckets), path)
            continue
        location = match_location(path, base)
        for hit in extract_hits(data):
            secret_text = hit.value.decode("latin-1")
            var_name = "" if hit.var and secret_text in hit.var else hit.var
            digest = sha256_hex(hit.value)
            bucket = buckets.get(digest)
            if bucket is None:
                bucket = _Bucket(
                    rule=hit.rule,
                    rule_index=hit.rule_index,
                    digest=digest,
                    masked=mask_secret(display_text(hit.value), kind=hit.rule.kind),
                    length=len(hit.value),
                )
                buckets[digest] = bucket
            elif hit.rule_index < bucket.rule_index:
                bucket.rule = hit.rule
                bucket.rule_index = hit.rule_index
                bucket.masked = mask_secret(secret_text, kind=hit.rule.kind)
                bucket.length = len(hit.value)
            if var_name:
                bucket.variables.add(var_name[:64])
            display = _safe_path(str(path), secret_text)
            if display not in bucket.files:
                bucket.files[display] = FileHit(
                    path=display,
                    agent=location.agent if location is not None else "",
                    category=location.category if location is not None else "",
                    location_id=location.id if location is not None else "",
                )
        if on_progress is not None and scanned % 2000 == 0:
            on_progress(scanned, len(buckets), path)
    findings = [_to_finding(bucket) for bucket in buckets.values()]
    findings.sort(key=lambda item: (item.provider, item.name, item.masked, item.sha256))
    return ScanResult(findings=findings, scanned_files=scanned, roots=root_text)


def _to_finding(bucket: _Bucket) -> Finding:
    rule = bucket.rule
    files = sorted(bucket.files.values(), key=lambda hit: hit.path)
    return Finding(
        rule_id=rule.id,
        name=rule.name,
        provider=rule.provider,
        kind=rule.kind,
        risk=rule.risk,
        sha256=bucket.digest,
        masked=bucket.masked,
        length=bucket.length,
        verifier=rule.verifier,
        requires_context=rule.requires_context,
        context_family=rule.context_family,
        rotate_url=rule.rotate_url,
        vars=sorted(bucket.variables),
        files=files,
    )


def reread_secret(rule: Rule, file_paths: Sequence[str], digest: str) -> bytes | None:
    """Re-read the bytes whose sha256 is ``digest``. Do not store the result."""
    for raw_path in file_paths:
        path = Path(raw_path)
        data = _read_file(path)
        if not data:
            continue
        for hit in extract_hits(data):
            if hit.rule.id != rule.id:
                continue
            if sha256_hex(hit.value) == digest:
                return hit.value
    return None
