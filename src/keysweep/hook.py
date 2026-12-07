"""Claude Code UserPromptSubmit guard.

Exit 0 allows the prompt. Exit 2 blocks it. The reason is written to stderr
and does not contain the raw secret. ``KEYSWEEP_HOOK_ALLOW`` is a
comma-separated list of sha256 hex prefixes (8 characters or more).
"""

from __future__ import annotations

import os
import sys

from keysweep.scan import extract_hits
from keysweep.util.mask import display_text, mask_secret, sha256_hex


def decision(data: bytes, allow: str) -> tuple[int, str]:
    """Return ``(exit code, stderr message)`` for one prompt body."""
    if not data.strip():
        return 0, ""
    blocked: list[str] = []
    for hit in extract_hits(data):
        digest = sha256_hex(hit.value)
        if _allowed(digest, allow):
            continue
        masked = mask_secret(display_text(hit.value), kind=hit.rule.kind)
        raw = display_text(hit.value)
        if raw and raw in masked:
            masked = f"*** (len {len(hit.value)})"
        blocked.append(f"{hit.rule.provider} {hit.rule.kind} ({masked})")
    if not blocked:
        return 0, ""
    shown = "; ".join(blocked[:5])
    message = (
        f"keysweep blocked this prompt: it contains {shown}. "
        "Put the key in a .env file or a credential store and mention the variable name, "
        "not the value. Allow a known value by setting KEYSWEEP_HOOK_ALLOW to its sha256."
    )
    return 2, message


def _allowed(digest: str, allow: str) -> bool:
    for token in allow.split(","):
        item = token.strip().lower()
        if len(item) < 8:
            continue
        if any(character not in "0123456789abcdef" for character in item):
            continue
        if digest.startswith(item):
            return True
    return False


def main() -> int:
    """Read the hook payload from stdin and maybe block it."""
    raw = sys.stdin.buffer.read(1_000_000)
    code, message = decision(raw, os.environ.get("KEYSWEEP_HOOK_ALLOW", ""))
    if message:
        print(message, file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
