"""pre-commit scanner. Prints masks only and exits 1 when a staged blob matches."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from keysweep.scan import extract_hits
from keysweep.util.mask import display_text, mask_secret

_MAX = 15 * 1024 * 1024


def main() -> int:
    """Scan the index. A clean index exits 0."""
    root = _toplevel()
    blocked: list[str] = []
    for name in _staged(root):
        data = _blob(root, name)
        if data is None or len(data) > _MAX:
            continue
        for hit in extract_hits(data):
            masked = mask_secret(display_text(hit.value), kind=hit.rule.kind)
            raw = display_text(hit.value)
            if raw and raw in masked:
                masked = f"*** (len {len(hit.value)})"
            blocked.append(f"{name}: {hit.rule.provider} {hit.rule.kind} ({masked})")
            break
    if not blocked:
        return 0
    print("keysweep: refusing this commit.", file=sys.stderr)
    for line in blocked[:10]:
        print(f"  {line}", file=sys.stderr)
    print("Put the secret in .env and commit the variable name.", file=sys.stderr)
    return 1


def _toplevel() -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print("keysweep: not inside a git repository", file=sys.stderr)
        raise SystemExit(2)
    return Path(result.stdout.strip())


def _staged(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z"],
        check=False,
        capture_output=True,
        cwd=root,
    )
    if result.returncode != 0:
        print(result.stderr.decode("utf-8", "replace"), file=sys.stderr)
        raise SystemExit(2)
    return [name for name in result.stdout.decode("utf-8", "replace").split("\0") if name]


def _blob(root: Path, name: str) -> bytes | None:
    result = subprocess.run(
        ["git", "show", f":{name}"],
        check=False,
        capture_output=True,
        cwd=root,
    )
    if result.returncode != 0:
        return None
    return result.stdout


if __name__ == "__main__":
    sys.exit(main())
