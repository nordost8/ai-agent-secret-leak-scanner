"""Claude Code plugin entry for the prompt guard.

Stdlib only. The keysweep package is loaded from ``${CLAUDE_PLUGIN_ROOT}/src``.
If that import fails, the prompt is allowed.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable


def _hook_main() -> Callable[[], int]:
    root = os.environ.get("CLAUDE_PLUGIN_ROOT", "")
    if root:
        src = os.path.join(root, "src")
        if src not in sys.path:
            sys.path.insert(0, src)
    from keysweep.hook import main

    return main


def main() -> int:
    """Run the guard, or allow the prompt when keysweep cannot be imported."""
    try:
        hook_main = _hook_main()
    except Exception as exc:
        print(f"keysweep prompt guard unavailable: {exc}", file=sys.stderr)
        return 0
    return hook_main()


if __name__ == "__main__":
    sys.exit(main())
