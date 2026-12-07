"""Install and remove the prompt guard, the git hook, and the weekly timer."""

from __future__ import annotations

import json
import shlex
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from keysweep.audit.runner import Runner, output_text
from keysweep.errors import KeysweepError
from keysweep.runs import save_scan
from keysweep.scan import scan_paths
from keysweep.util.jsonio import (
    as_dict,
    as_list,
    as_str,
    parse_json,
    read_json_object,
    write_private_json,
)
from keysweep.util.paths import state_root, user_home

HOOK_COMMAND = "python3 -m keysweep.hook"
GIT_MARKER = "keysweep-guard"
TIMER_NAME = "keysweep-scan.timer"
SERVICE_NAME = "keysweep-scan.service"


def settings_path(home: Path | None = None) -> Path:
    """Return ``~/.claude/settings.json`` for the active home."""
    base = home if home is not None else user_home()
    return base / ".claude" / "settings.json"


def merge_claude_settings(
    data: dict[str, object], command: str = HOOK_COMMAND
) -> dict[str, object]:
    """Add the UserPromptSubmit hook without dropping other hooks or keys."""
    hooks = dict(as_dict(data.get("hooks")))
    events: list[object] = list(as_list(hooks.get("UserPromptSubmit")))
    if _has_command(events, command):
        data["hooks"] = hooks
        hooks["UserPromptSubmit"] = events
        return data
    events.append({"hooks": [{"type": "command", "command": command}]})
    hooks["UserPromptSubmit"] = events
    data["hooks"] = hooks
    return data


def remove_claude_hook(data: dict[str, object], command: str = HOOK_COMMAND) -> dict[str, object]:
    """Remove only the keysweep prompt hook."""
    hooks = dict(as_dict(data.get("hooks")))
    kept_events: list[object] = []
    for event in as_list(hooks.get("UserPromptSubmit")):
        group = dict(as_dict(event))
        kept = [
            dict(as_dict(hook))
            for hook in as_list(group.get("hooks"))
            if as_str(as_dict(hook).get("command")) != command
        ]
        if kept:
            group["hooks"] = kept
            kept_events.append(group)
    if kept_events:
        hooks["UserPromptSubmit"] = kept_events
    else:
        hooks.pop("UserPromptSubmit", None)
    data["hooks"] = hooks
    return data


def install_claude(home: Path | None = None) -> str:
    """Merge the hook into Claude settings. An existing file is copied aside first."""
    path = settings_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, object] = {}
    if path.is_file():
        data = _read_settings(path)
        if _has_command(as_list(as_dict(data.get("hooks")).get("UserPromptSubmit")), HOOK_COMMAND):
            return f"claude hook already present in {path}"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        backup = path.with_name(f"settings.json.bak-{stamp}")
        shutil.copy2(path, backup)
    merge_claude_settings(data)
    _write_settings(path, data)
    return f"claude hook installed in {path}"


def uninstall_claude(home: Path | None = None) -> str:
    """Remove the keysweep hook. Other hooks stay."""
    path = settings_path(home)
    if not path.is_file():
        return "claude settings file is absent"
    data = _read_settings(path)
    remove_claude_hook(data)
    _write_settings(path, data)
    return f"claude hook removed from {path}"


def claude_status(home: Path | None = None) -> str:
    """Return installed or absent."""
    path = settings_path(home)
    if not path.is_file():
        return "absent"
    try:
        data = _read_settings(path)
    except KeysweepError:
        return "unreadable"
    events = as_list(as_dict(data.get("hooks")).get("UserPromptSubmit"))
    return "installed" if _has_command(events, HOOK_COMMAND) else "absent"


def render_git_hook(python: str | None = None) -> str:
    """pre-commit script that chains a previous hook, then scans the index."""
    interpreter = python or sys.executable
    return (
        "#!/bin/sh\n"
        f"# {GIT_MARKER} pre-commit\n"
        "set -eu\n"
        'chain="$(dirname "$0")/pre-commit.keysweep-chain"\n'
        'if [ -x "$chain" ]; then\n'
        '  "$chain" "$@" || exit $?\n'
        "fi\n"
        f"exec {shlex.quote(interpreter)} -m keysweep.githook\n"
    )


def install_git(repo: Path) -> str:
    """Install the pre-commit hook, keeping an existing hook as a chain."""
    hooks = _hooks_dir(repo)
    target = hooks / "pre-commit"
    chain = hooks / "pre-commit.keysweep-chain"
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
        if GIT_MARKER not in text:
            if chain.exists():
                raise KeysweepError(f"{chain} already exists; refusing to overwrite it")
            target.rename(chain)
            mode = chain.stat().st_mode | 0o111
            chain.chmod(mode)
    target.write_text(render_git_hook(), encoding="utf-8")
    target.chmod(0o755)
    return f"git hook installed in {target}"


def uninstall_git(repo: Path) -> str:
    """Remove the keysweep hook and restore a chained hook when one exists."""
    hooks = _hooks_dir(repo)
    target = hooks / "pre-commit"
    chain = hooks / "pre-commit.keysweep-chain"
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
        if GIT_MARKER not in text:
            return "pre-commit is not a keysweep hook"
        target.unlink()
    if chain.exists():
        chain.rename(target)
        return f"restored {target}"
    return "git hook removed"


def git_status(repo: Path) -> str:
    """Return installed, absent, or not-a-repo."""
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        return "not-a-repo"
    target = git_dir / "hooks" / "pre-commit"
    if not target.is_file():
        return "absent"
    text = target.read_text(encoding="utf-8", errors="replace")
    return "installed" if GIT_MARKER in text else "other"


def render_service(python: str | None = None) -> str:
    """User service that runs an agents-only scan at idle priority."""
    interpreter = python or sys.executable
    return (
        "[Unit]\n"
        "Description=keysweep weekly agents-only scan\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "Nice=19\n"
        "IOSchedulingClass=idle\n"
        f"ExecStart={interpreter} -m keysweep guard run-timer\n"
    )


def render_timer() -> str:
    """Weekly persistent user timer."""
    return (
        "[Unit]\n"
        "Description=Weekly keysweep agents-only scan\n"
        "\n"
        "[Timer]\n"
        "OnCalendar=weekly\n"
        "Persistent=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def systemd_user_dir(home: Path) -> Path:
    """Return the systemd user unit directory."""
    return home / ".config" / "systemd" / "user"


def install_timer(home: Path, runner: Runner) -> str:
    """Write the user units and enable the timer when systemctl exists."""
    directory = systemd_user_dir(home)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / SERVICE_NAME).write_text(render_service(), encoding="utf-8")
    (directory / TIMER_NAME).write_text(render_timer(), encoding="utf-8")
    if runner.which("systemctl") is None:
        return "timer units written; systemctl is not available, so the timer was not enabled"
    reload = runner.run(["systemctl", "--user", "daemon-reload"], timeout=30)
    enabled = runner.run(
        ["systemctl", "--user", "enable", "--now", TIMER_NAME],
        timeout=30,
    )
    if enabled.returncode != 0:
        detail = output_text(enabled)[-240:] or output_text(reload)[-240:]
        return f"timer units written; systemctl enable failed: {detail}"
    return f"timer enabled ({directory / TIMER_NAME})"


def uninstall_timer(home: Path, runner: Runner) -> str:
    """Disable the timer and delete the unit files."""
    if runner.which("systemctl") is not None:
        runner.run(["systemctl", "--user", "disable", "--now", TIMER_NAME], timeout=30)
    directory = systemd_user_dir(home)
    for name in (SERVICE_NAME, TIMER_NAME):
        path = directory / name
        if path.is_file():
            path.unlink()
    if runner.which("systemctl") is not None:
        runner.run(["systemctl", "--user", "daemon-reload"], timeout=30)
    return "timer removed"


def timer_status(home: Path) -> str:
    """Return installed when both unit files exist."""
    directory = systemd_user_dir(home)
    service = directory / SERVICE_NAME
    timer = directory / TIMER_NAME
    if service.is_file() and timer.is_file():
        return "installed"
    return "absent"


def timer_run(runner: Runner | None = None) -> int:
    """Scan agent locations and notify when new critical or high secrets appear."""
    home = user_home()
    result = scan_paths([home], home=home, agents_only=True)
    save_scan(result, agents_only=True, command=["guard", "run-timer"])
    current = {item.sha256 for item in result.findings if item.risk in {"critical", "high"}}
    previous = _load_seen()
    fresh = current - previous
    _save_seen(current)
    if not fresh:
        return 0
    message = (
        f"{len(fresh)} new live-looking secret(s) in agent transcripts. "
        "Run keysweep report. Values are not in this notification."
    )
    _notify(runner, message)
    return 1


def _notify(runner: Runner | None, message: str) -> None:
    active = runner
    if active is None:
        from keysweep.audit.runner import default_runner

        active = default_runner()
    if active.which("notify-send"):
        active.run(
            ["notify-send", "--app-name", "keysweep", "keysweep", message],
            timeout=10,
        )
        return
    print(message, file=sys.stderr)


def _seen_path() -> Path:
    directory = state_root() / "guard"
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    return directory / "seen.json"


def _load_seen() -> set[str]:
    path = _seen_path()
    if not path.is_file():
        return set()
    try:
        data = read_json_object(path)
    except OSError:
        return set()
    return {as_str(item) for item in as_list(data.get("sha256")) if as_str(item)}


def _save_seen(digests: set[str]) -> None:
    payload: dict[str, object] = {"sha256": sorted(digests)}
    write_private_json(_seen_path(), payload)


def _hooks_dir(repo: Path) -> Path:
    hooks = repo / ".git" / "hooks"
    if not hooks.is_dir():
        raise KeysweepError(f"{repo} is not a git repository")
    return hooks


def _read_settings(path: Path) -> dict[str, object]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeysweepError(f"cannot read {path}: {exc}") from exc
    parsed = parse_json(text)
    if not isinstance(parsed, dict):
        raise KeysweepError(f"{path} is not a JSON object; refusing to rewrite it")
    return as_dict(parsed)


def _write_settings(path: Path, data: dict[str, object]) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)


def _has_command(events: list[object], command: str) -> bool:
    for event in events:
        for hook in as_list(as_dict(event).get("hooks")):
            if as_str(as_dict(hook).get("command")) == command:
                return True
    return False


def format_status(home: Path, repo: Path) -> str:
    """One status block for the three guards."""
    lines = [
        f"claude-hook: {claude_status(home)}",
        f"git-hook: {git_status(repo)}",
        f"timer: {timer_status(home)}",
    ]
    return "\n".join(lines) + "\n"
