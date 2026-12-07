"""Mask secrets and reject placeholder values.

Masked text uses the form ``prefix…last4 (len N)``. The raw value is never a
substring of the mask.
"""

from __future__ import annotations

import hashlib
import re

_PLACEHOLDER = re.compile(
    rb"(?i)(x{8,}|0{12,}|your|example|placeholder|redacted|changeme|abcdef0123|1234567890ab|\.\.\.)"
)
_STRUCTURAL_PREFIX = re.compile(r"^[A-Za-z0-9]{1,12}(?:-[A-Za-z0-9]{1,12})*[-_]")
_PEM_LABEL = re.compile(r"BEGIN ([A-Z0-9 ]+?) ?PRIVATE KEY")
_URL = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^@\s]{1,200})@(\S{1,200})")


def sha256_hex(value: bytes) -> str:
    """Return the hex sha256 of ``value``."""
    return hashlib.sha256(value).hexdigest()


def is_placeholder(value: bytes) -> bool:
    """Return True when ``value`` is an obvious sample or a redaction marker."""
    if not value:
        return True
    if value.startswith(b"REDACTED"):
        return True
    return _PLACEHOLDER.search(value) is not None


def scrub(text: str, secret: str) -> str:
    """Remove ``secret`` from ``text`` and cap the length."""
    if secret and secret in text:
        text = text.replace(secret, "***")
    return text[:400]


def mask_secret(value: str, *, kind: str = "") -> str:
    """Mask ``value``. The returned string does not contain ``value``."""
    length = len(value)
    if kind == "private_key" or "PRIVATE KEY" in value[:80]:
        label = "PRIVATE"
        matched = _PEM_LABEL.search(value[:120])
        if matched is not None:
            label = matched.group(1).strip() or "PRIVATE"
        masked = f"PEM:{label}… (len {length})"
        return _fallback(masked, value, length)
    url = _URL.match(value)
    if url is not None and kind in {"password", "database_url", ""}:
        host = url.group(3).split("/")[0][:80]
        masked = f"{url.group(1)}…@{host} (len {length})"
        if value not in masked and url.group(2) not in masked:
            return masked
    if length <= 8:
        return f"*** (len {length})"
    prefix = _prefix_for(value, length)
    last = value[-4:]
    masked = f"{prefix}…{last} (len {length})"
    return _fallback(masked, value, length)


def _prefix_for(value: str, length: int) -> str:
    matched = _STRUCTURAL_PREFIX.match(value)
    if matched is not None:
        prefix = matched.group(0)
        if len(prefix) > 16:
            prefix = prefix[:16]
        if len(prefix) + 4 < length:
            return prefix
    keep = 4
    while keep > 1 and keep + 4 >= length:
        keep -= 1
    return value[:keep]


def _fallback(masked: str, value: str, length: int) -> str:
    if value and value in masked:
        return f"*** (len {length})"
    return masked
