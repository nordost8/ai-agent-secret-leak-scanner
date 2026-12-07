"""Where agents and editors persist secrets, and what must never be redacted.

History-scope redaction follows ``safe_to_redact``, not the category name.
Downloads are scanned and tagged, but they are not safe to rewrite by default.
Operating-system tags are informational: every glob is tried on every host so
a copied tree still matches.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from keysweep.util import paths as pathutil

Category = Literal["transcript", "history", "config", "credential-store"]

MAX_SIZE = 15 * 1024 * 1024

SKIP_DIR_NAMES = frozenset(
    {
        "node_modules",
        "site-packages",
        "dist-packages",
        "pkgs",
        "objects",
        ".rustup",
        "registry",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".turbo",
        "GPUCache",
        "Code Cache",
        "Cache",
        "CacheStorage",
        "ShaderCache",
        "GrShaderCache",
        "Service Worker",
        ".gradle",
        ".m2",
        "trustedroots",
        "shared_proto_db",
        "store",
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node-compile-cache",
        "pnpm-store",
        ".egg-info",
    }
)

SKIP_EXT = frozenset(
    """
    .mp4 .mkv .mov .webm .avi .mp3 .wav .flac .ogg .m4a .png .jpg .jpeg .gif
    .webp .avif .ico .psd .glb .gltf .fbx .obj .blend .blend1 .hdr .exr .ktx2
    .safetensors .ckpt .pt .pth .bin .onnx .gguf .npy .npz .h5 .parquet .iso
    .img .qcow2 .deb .appimage .so .o .a .pyc .wasm .ttf .otf .woff .woff2
    .pdf .zip .gz .xz .zst .7z .tar .rar .jar .whl .dll .exe .pack .idx .mo
    """.split()
)

# Heavy or binary trees. Also listed on the KEEP list when they hold live secrets.
_HOME_SKIP = (
    "google-cloud-sdk",
    ".dotnet",
    ".local/share/Steam",
    ".local/share/containers",
    ".nvm",
    ".cache",
    ".local/share/pnpm",
    ".rustup",
    ".cargo",
    ".npm",
    ".local/share/Trash",
    ".local/share/uv",
    "snap",
    ".config/google-chrome",
    ".config/chromium",
    ".config/microsoft-edge",
    ".config/BraveSoftware",
    ".config/vivaldi",
    ".config/opera",
    ".mozilla",
    ".vscode/extensions",
    ".cursor/extensions",
    ".local/share/cursor/extensions",
    "Library/Caches",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Application Support/Chromium",
)

_SYSTEM_PREFIXES = (
    "/etc",
    "/opt",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/snap",
    "/System",
    "/Library",
)

# Live credential stores and trees whose bytes must not be rewritten.
_KEEP_FILES = (
    ".claude/.credentials.json",
    ".docker/config.json",
    ".git-credentials",
    ".netrc",
    ".pgpass",
    ".gemini/oauth_creds.json",
    ".gemini/google_accounts.json",
    ".cline/data/secrets.json",
)

_KEEP_PREFIXES = (
    ".config/gcloud",
    ".ssh",
    ".config/gh",
    ".docker",
    ".local/share/keyrings",
    ".gnupg",
    ".password-store",
    ".vscode/extensions",
    ".cursor/extensions",
    ".local/share/cursor/extensions",
    ".npm/_cacache",
    ".cache",
    ".cargo/registry",
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".config/microsoft-edge",
    ".config/BraveSoftware",
    ".config/vivaldi",
    "snap",
    "Library/Keychains",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Application Support/Chromium",
    ".cline/data/secrets.json",
)

_LEVELDB_PARTS = frozenset({"leveldb", "indexeddb"})


@dataclass(frozen=True)
class Location:
    """One catalog entry."""

    id: str
    glob: str
    agent: str
    category: Category
    safe_to_redact: bool
    regex: re.Pattern[str]
    anchor: str | None


def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Translate a slash-separated glob (``**`` crosses directories)."""
    out: list[str] = ["^"]
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            out.append("(?:.*/)?")
            index += 3
            continue
        if pattern.startswith("**", index):
            out.append(".*")
            index += 2
            continue
        char = pattern[index]
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        index += 1
    out.append("$")
    return re.compile("".join(out))


def _anchor(pattern: str) -> str | None:
    if pattern.startswith("**"):
        return None
    if "**" in pattern:
        return pattern.split("**", 1)[0].rstrip("/")
    parent = str(Path(pattern).parent)
    return "" if parent == "." else parent


def _location(
    loc_id: str,
    glob: str,
    agent: str,
    category: Category,
    safe_to_redact: bool,
) -> Location:
    return Location(
        id=loc_id,
        glob=glob,
        agent=agent,
        category=category,
        safe_to_redact=safe_to_redact,
        regex=_glob_regex(glob),
        anchor=_anchor(glob),
    )


def _catalog() -> tuple[Location, ...]:
    """Specific globs come before the directory that contains them."""
    rows: list[tuple[str, str, str, Category, bool]] = [
        ("claude-projects", ".claude/projects/**/*.jsonl", "claude-code", "transcript", True),
        ("claude-history", ".claude/history.jsonl", "claude-code", "history", True),
        ("claude-file-history", ".claude/file-history/**", "claude-code", "history", True),
        ("claude-todos", ".claude/todos/**", "claude-code", "history", True),
        ("claude-shell", ".claude/shell-snapshots/**", "claude-code", "history", True),
        (
            "claude-credentials",
            ".claude/.credentials.json",
            "claude-code",
            "credential-store",
            False,
        ),
        ("claude-settings-home", ".claude/settings*.json", "claude-code", "config", False),
        ("claude-settings-repo", "**/.claude/settings*.json", "claude-code", "config", False),
        ("codex-sessions", ".codex/sessions/**", "codex", "transcript", True),
        ("codex-history", ".codex/history.jsonl", "codex", "history", True),
        ("codex-other", ".codex/**", "codex", "config", False),
        (
            "cursor-transcripts",
            ".cursor/projects/**/agent-transcripts/**",
            "cursor",
            "transcript",
            True,
        ),
        ("cursor-chats", ".cursor/chats/**/store.db", "cursor", "history", True),
        ("cursor-agent-share", ".local/share/cursor-agent/**", "cursor", "transcript", True),
        ("cursor-history", ".config/Cursor/User/History/**", "cursor", "history", True),
        (
            "cursor-vscdb",
            ".config/Cursor/User/workspaceStorage/**/*.vscdb",
            "cursor",
            "history",
            True,
        ),
        (
            "cursor-history-mac",
            "Library/Application Support/Cursor/User/History/**",
            "cursor",
            "history",
            True,
        ),
        (
            "cursor-vscdb-mac",
            "Library/Application Support/Cursor/User/workspaceStorage/**/*.vscdb",
            "cursor",
            "history",
            True,
        ),
        ("vscode-history", ".config/Code/User/History/**", "vscode", "history", True),
        (
            "vscode-vscdb",
            ".config/Code/User/workspaceStorage/**/*.vscdb",
            "vscode",
            "history",
            True,
        ),
        (
            "vscode-insiders-history",
            ".config/Code - Insiders/User/History/**",
            "vscode",
            "history",
            True,
        ),
        (
            "vscode-history-mac",
            "Library/Application Support/Code/User/History/**",
            "vscode",
            "history",
            True,
        ),
        (
            "vscode-vscdb-mac",
            "Library/Application Support/Code/User/workspaceStorage/**/*.vscdb",
            "vscode",
            "history",
            True,
        ),
        ("windsurf-history", ".config/Windsurf/User/History/**", "windsurf", "history", True),
        (
            "windsurf-vscdb",
            ".config/Windsurf/User/workspaceStorage/**/*.vscdb",
            "windsurf",
            "history",
            True,
        ),
        (
            "windsurf-history-mac",
            "Library/Application Support/Windsurf/User/History/**",
            "windsurf",
            "history",
            True,
        ),
        ("windsurf-codeium", ".codeium/windsurf/**", "windsurf", "config", False),
        ("cline", ".cline/**", "cline", "config", False),
        ("grok-sessions", ".grok/sessions/**", "grok", "transcript", True),
        ("gemini", ".gemini/**", "gemini-cli", "config", False),
        ("aider-chat", "**/.aider.chat.history.md", "aider", "history", True),
        ("aider-input", "**/.aider.input.history", "aider", "history", True),
        ("continue-sessions", ".continue/sessions/**", "continue", "transcript", True),
        ("continue-other", ".continue/**", "continue", "config", False),
        ("copilot", ".copilot/**", "copilot", "config", False),
        ("copilot-config", ".config/github-copilot/**", "copilot", "config", False),
        ("bash-history", ".bash_history", "shell", "history", True),
        ("zsh-history", ".zsh_history", "shell", "history", True),
        ("zhistory", ".zhistory", "shell", "history", True),
        ("sh-history", ".sh_history", "shell", "history", True),
        ("fish-history", ".local/share/fish/fish_history", "shell", "history", True),
        ("python-history", ".python_history", "shell", "history", True),
        ("node-history", ".node_repl_history", "shell", "history", True),
        ("irb-history", ".irb_history", "shell", "history", True),
        ("psql-history", ".psql_history", "shell", "history", True),
        ("mysql-history", ".mysql_history", "shell", "history", True),
        ("sqlite-history", ".sqlite_history", "shell", "history", True),
        ("jupyter-checkpoints", "**/.ipynb_checkpoints/**", "jupyter", "history", True),
        ("ipython-history", ".ipython/**/history.sqlite", "jupyter", "history", True),
        ("jupyter-config", ".jupyter/**", "jupyter", "config", False),
        ("downloads", "Downloads/**", "downloads", "history", False),
    ]
    return tuple(_location(*row) for row in rows)


CATALOG: tuple[Location, ...] = _catalog()


def home_dir() -> Path:
    """Return the active home directory."""
    return pathutil.user_home()


def relative_to_home(path: Path, home: Path) -> str | None:
    """Return a posix path relative to ``home``, or None when it is outside."""
    try:
        rel = path.resolve().relative_to(home.resolve())
    except (OSError, ValueError):
        return None
    text = rel.as_posix()
    return "" if text == "." else text


def match_location(path: Path, home: Path | None = None) -> Location | None:
    """Return the first catalog entry that matches ``path``."""
    base = home if home is not None else home_dir()
    rel = relative_to_home(path, base)
    if rel is None or rel == "":
        return None
    for loc in CATALOG:
        if loc.regex.match(rel):
            return loc
    return None


def _under(path_text: str, root_text: str) -> bool:
    return path_text == root_text or path_text.startswith(root_text + os.sep)


def skip_dir(path: Path, home: Path | None = None) -> bool:
    """Return True when a walk should not descend into ``path``."""
    if path.name in SKIP_DIR_NAMES or path.name.endswith(".egg-info"):
        return True
    try:
        text = str(path)
    except ValueError:
        return True
    for prefix in _SYSTEM_PREFIXES:
        if _under(text, prefix):
            return True
    base = home if home is not None else home_dir()
    for rel in _HOME_SKIP:
        if _under(text, str(base / rel)):
            return True
    return False


def skip_file(path: Path) -> bool:
    """Return True when ``path`` has a skipped extension."""
    return path.suffix.lower() in SKIP_EXT


def is_kept(path: Path, home: Path | None = None) -> bool:
    """Return True when redaction must leave ``path`` untouched."""
    try:
        text = str(path.resolve())
    except OSError:
        text = str(path)
    for prefix in _SYSTEM_PREFIXES:
        if _under(text, prefix):
            return True
    parts = {part.lower() for part in path.parts}
    if parts & _LEVELDB_PARTS:
        return True
    if path.suffix.lower() == ".ldb" or path.name.lower().endswith(".ldb"):
        return True
    base = home if home is not None else home_dir()
    rel = relative_to_home(path, base)
    if rel is None:
        return False
    if rel in _KEEP_FILES:
        return True
    for prefix in _KEEP_PREFIXES:
        if rel == prefix or rel.startswith(prefix + "/"):
            return True
    return False


def safe_to_redact(path: Path, home: Path | None = None) -> bool:
    """Return True when history scope may edit ``path``."""
    if is_kept(path, home):
        return False
    loc = match_location(path, home)
    return loc is not None and loc.safe_to_redact
