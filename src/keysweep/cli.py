"""Command line."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import cast

from keysweep import __version__
from keysweep.audit import audit_exit, format_report, run_audit
from keysweep.audit.options import AuditOptions
from keysweep.audit.progress import format_progress, progress_path, read_progress, write_progress
from keysweep.audit.runner import Runner, default_runner, output_text
from keysweep.errors import KeysweepError
from keysweep.export import export_run
from keysweep.passwords import format_passwords, scan_passwords
from keysweep.redact import apply_plan, build_plan, format_plan, restore_backup
from keysweep.report import format_scan_text, render_html, render_markdown, write_csv, write_xlsx
from keysweep.runs import (
    create_run,
    format_run_line,
    list_runs,
    load_findings,
    load_meta,
    resolve_run,
    save_findings,
    save_scan,
)
from keysweep.scan import scan_paths
from keysweep.util import paths
from keysweep.util.dyn import module_available
from keysweep.util.jsonio import as_int, write_private_json
from keysweep.util.paths import state_root
from keysweep.util.priority import become_idle
from keysweep.verify import verify_findings

_UNIT_NAME = re.compile(r"keysweep-audit-[0-9]{8}T[0-9]{6}")


def _want_idle(disabled: bool) -> bool:
    if disabled or os.environ.get("KEYSWEEP_IDLE") == "0":
        return False
    return True


def _password(*, confirm: bool) -> str:
    env = os.environ.get("KEYSWEEP_PASSWORD")
    if env is not None:
        if len(env) < 8:
            raise KeysweepError("KEYSWEEP_PASSWORD must be at least 8 characters")
        return env
    first = getpass.getpass("Password: ")
    if confirm:
        second = getpass.getpass("Confirm password: ")
        if first != second:
            raise KeysweepError("passwords do not match")
    if len(first) < 8:
        raise KeysweepError("password must be at least 8 characters")
    return first


def _progress(scanned: int, findings: int, path: Path) -> None:
    print(f"[keysweep] scanned={scanned} findings={findings} {path}", file=sys.stderr, flush=True)


def _state_from(args: argparse.Namespace) -> None:
    state = getattr(args, "state_dir", None)
    if isinstance(state, Path):
        os.environ["KEYSWEEP_STATE_DIR"] = str(state)


def cmd_scan(args: argparse.Namespace) -> int:
    """Walk paths and write a masked run."""
    _state_from(args)
    if _want_idle(bool(args.no_idle)):
        become_idle()
    home = paths.user_home()
    roots = [Path(item) for item in args.paths] if args.paths else [home]
    result = scan_paths(
        roots,
        home=home,
        agents_only=bool(args.agents_only),
        on_progress=_progress,
    )
    command = ["scan", *args.paths]
    if args.agents_only:
        command.append("--agents-only")
    run = save_scan(result, agents_only=bool(args.agents_only), command=command)
    if args.json:
        sys.stdout.write((run / "findings.json").read_text(encoding="utf-8"))
    else:
        sys.stdout.write(
            format_scan_text(result.findings, scanned=result.scanned_files, run_name=run.name)
        )
    return 1 if result.findings else 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Re-read secrets and ask each provider. Refresh tokens are not sent."""
    _state_from(args)
    run = resolve_run(args.run)
    findings = load_findings(run)
    verify_findings(findings)
    save_findings(run, findings, verified=True)
    counts = {"LIVE": 0, "DEAD": 0, "UNKNOWN": 0, "NOT_CHECKED": 0}
    for finding in findings:
        status = finding.status or "NOT_CHECKED"
        counts[status] = counts.get(status, 0) + 1
    summary = " ".join(f"{key}={value}" for key, value in counts.items())
    print(f"verified {run.name}  {summary}")
    if args.json:
        sys.stdout.write((run / "findings.json").read_text(encoding="utf-8"))
    actionable = any(item.status == "LIVE" and not item.noise for item in findings)
    return 1 if actionable else 0


def cmd_report(args: argparse.Namespace) -> int:
    """Write masked Markdown and HTML, plus optional CSV or XLSX."""
    _state_from(args)
    run = resolve_run(args.run)
    findings = load_findings(run)
    title = f"keysweep {run.name}"
    markdown = render_markdown(findings, title=title)
    page = render_html(findings, title=title)
    md_path = Path(args.md) if args.md else run / "report.md"
    html_path = Path(args.html) if args.html else run / "report.html"
    for path, text in ((md_path, markdown), (html_path, page)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
    if args.csv:
        write_csv(Path(args.csv), findings)
    if args.xlsx:
        write_xlsx(Path(args.xlsx), findings)
    if not args.quiet:
        sys.stdout.write(markdown)
    return 1 if findings else 0


def cmd_export(args: argparse.Namespace) -> int:
    """Write an encrypted zip that contains raw values."""
    _state_from(args)
    if not args.include_raw:
        raise KeysweepError("refusing to write raw values without --include-raw")
    run = resolve_run(args.run)
    findings = load_findings(run)
    password = _password(confirm=True)
    destination = Path(args.out) if args.out else state_root() / "exports" / f"{run.name}.zip"
    path, count = export_run(
        findings,
        destination,
        password,
        include_raw=True,
        copy_private_keys=bool(args.copy_private_keys),
    )
    print(f"wrote {path} rows={count}")
    return 0


def cmd_redact(args: argparse.Namespace) -> int:
    """Plan, apply, or restore redaction."""
    _state_from(args)
    if args.action == "restore":
        count = restore_backup(Path(args.backup), _password(confirm=False), yes=bool(args.yes))
        print(f"restored {count} file(s)")
        return 0
    run = resolve_run(args.run)
    findings = load_findings(run)
    home = paths.user_home()
    plan, secrets = build_plan(
        findings,
        home=home,
        scope=str(args.scope),
        delete_key_files=bool(args.delete_key_files),
    )
    rendered = format_plan(plan)
    if args.action == "plan":
        sys.stdout.write(rendered)
        return 1 if plan.files else 0
    if not args.yes:
        sys.stdout.write(rendered)
        raise KeysweepError("refusing to edit files without --yes")
    backup: Path | None = None
    password = ""
    if plan.backup_count:
        backup = Path(args.backup) if args.backup else state_root() / "backups" / f"{run.name}.zip"
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.parent.chmod(0o700)
        password = _password(confirm=True)
    written = apply_plan(plan, secrets, yes=True, password=password, backup_path=backup)
    sys.stdout.write(rendered)
    if written is not None:
        print(f"backup {written}")
    return 0 if plan.files else 0


def cmd_passwords(args: argparse.Namespace) -> int:
    """Search for password assignments, URL credentials, and needles."""
    _state_from(args)
    if _want_idle(bool(args.no_idle)):
        become_idle()
    home = paths.user_home()
    roots = [Path(item) for item in args.paths] if args.paths else [home]
    hits = scan_passwords(
        roots,
        home=home,
        needles=list(args.needle or []),
        needle_regexes=list(args.needle_regex or []),
    )
    run, run_id = create_run("passwords")
    payload: dict[str, object] = {
        "version": 1,
        "id": run_id,
        "kind": "passwords",
        "finding_count": len(hits),
        "hits": [hit.to_dict() for hit in hits],
    }
    write_private_json(run / "findings.json", payload)
    meta = load_meta(run)
    meta["kind"] = "passwords"
    meta["finding_count"] = len(hits)
    write_private_json(run / "run.json", meta)
    if args.json:
        sys.stdout.write((run / "findings.json").read_text(encoding="utf-8"))
    else:
        sys.stdout.write(format_passwords(hits))
    return 1 if hits else 0


def cmd_runs(args: argparse.Namespace) -> int:
    """List runs or show one masked summary."""
    _state_from(args)
    if args.action == "list":
        runs = list_runs()
        if not runs:
            print("no runs")
            return 0
        for run in runs:
            print(format_run_line(run))
        return 0
    run = resolve_run(args.run)
    print(format_run_line(run))
    findings = load_findings(run)
    meta = load_meta(run)
    sys.stdout.write(
        format_scan_text(
            findings,
            scanned=as_int(meta.get("scanned_files")),
            run_name=run.name,
        )
    )
    return 1 if findings else 0


def cmd_repos(args: argparse.Namespace) -> int:
    """Check git repositories for tracked or unignored secret files and remote tokens."""
    from keysweep.repos import scan_repos

    paths = cast("list[Path]", args.paths) or [Path.home()]
    report = scan_repos(paths)
    if bool(args.json):
        payload = {
            "repos": len(report.repos),
            "findings": [item.to_dict() for item in report.findings],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for item in report.findings:
            print(f"  [{item.severity}] {item.repo}")
            print(f"      {item.title}")
            print(f"      {item.detail}")
            print(f"      fix: {item.fix}")
        counts = {name: 0 for name in ("high", "medium", "low")}
        for item in report.findings:
            counts[item.severity] = counts.get(item.severity, 0) + 1
        print(
            f"repos={len(report.repos)} high={counts['high']} "
            f"medium={counts['medium']} low={counts['low']}"
        )
    return 1 if report.worst() in {"high", "medium"} else 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    """Report which optional tools are installed."""
    root = state_root()
    print(f"keysweep {__version__}")
    print(f"python {sys.version.split()[0]}")
    print(f"state {root}")
    print("openpyxl " + ("yes" if module_available("openpyxl") else "no"))
    print("pyzipper " + ("yes" if module_available("pyzipper") else "no"))
    print("7z " + (shutil.which("7z") or "no"))
    print("ionice " + (shutil.which("ionice") or "no"))
    for name in (
        "clamscan",
        "freshclam",
        "maldet",
        "loki",
        "rkhunter",
        "chkrootkit",
        "unhide",
        "osv-scanner",
        "ufw",
        "iptables",
        "docker",
        "ss",
        "systemd-run",
        "notify-send",
    ):
        print(f"{name} " + (shutil.which(name) or "no"))
    print("commands: scan verify report export redact passwords runs doctor sweep audit fix guard")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    """Run the host audit, or show, pause, or resume a detached one."""
    _state_from(args)
    action = getattr(args, "audit_action", None)
    if action == "status":
        data = read_progress()
        if data is None:
            print("no audit progress file")
            return 0
        sys.stdout.write(format_progress(data))
        return 0
    if action == "pause":
        return _signal_audit("STOP")
    if action == "resume":
        return _signal_audit("CONT")
    runner = default_runner()
    if args.detach:
        return _detach_audit(args, runner)
    if _want_idle(bool(args.no_idle)):
        become_idle()
    path = Path(args.progress_file) if args.progress_file else progress_path()
    existing = read_progress(path)
    unit = as_str_progress(existing)
    options = AuditOptions(
        home=paths.user_home(),
        root=bool(args.root),
        quick=bool(args.quick),
        progress_path=path,
        unit=unit,
    )
    findings = run_audit(runner, options)
    sys.stdout.write(format_report(findings, root=options.root, quick=options.quick))
    return audit_exit(findings)


def as_str_progress(data: dict[str, object] | None) -> str:
    """Return the unit name stored in a progress file."""
    if data is None:
        return ""
    unit = data.get("unit")
    return unit if isinstance(unit, str) else ""


def _detach_audit(args: argparse.Namespace, runner: Runner) -> int:
    if args.root:
        raise KeysweepError(
            "--root needs a terminal for the sudo password; do not combine it with --detach"
        )
    if runner.which("systemd-run") is None:
        raise KeysweepError("systemd-run is not available; run keysweep audit without --detach")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    unit = f"keysweep-audit-{stamp}"
    path = progress_path()
    write_progress(path, unit=unit, phase="starting", done=[], findings=[], finished=False)
    extra: list[str] = []
    if args.quick:
        extra.append("--quick")
    if args.no_idle:
        extra.append("--no-idle")
    command = [
        "systemd-run",
        "--user",
        "--collect",
        "--unit",
        unit,
        "--same-dir",
        "--property",
        "Nice=19",
        "--property",
        "IOSchedulingClass=idle",
    ]
    for key in ("KEYSWEEP_STATE_DIR", "KEYSWEEP_HOME"):
        value = os.environ.get(key)
        if value:
            command.extend(["--setenv", f"{key}={value}"])
    command.extend(
        [sys.executable, "-m", "keysweep", "audit", "--progress-file", str(path), *extra]
    )
    result = runner.run(command, timeout=30)
    if result.returncode != 0:
        raise KeysweepError("systemd-run failed: " + output_text(result)[-300:])
    print(f"started {unit}")
    print(f"progress {path}")
    print("keysweep audit status")
    print("keysweep audit pause")
    return 0


def _signal_audit(signal: str) -> int:
    data = read_progress()
    if data is None:
        raise KeysweepError("no audit progress file")
    finished = data.get("finished")
    if finished is True:
        raise KeysweepError("the last audit already finished")
    unit = as_str_progress(data)
    if _UNIT_NAME.fullmatch(unit) is None:
        raise KeysweepError("the progress file has no detached unit to signal")
    result = default_runner().run(
        ["systemctl", "--user", "kill", f"--signal={signal}", unit],
        timeout=20,
    )
    if result.returncode != 0:
        raise KeysweepError(output_text(result)[-300:] or f"could not signal {unit}")
    print(f"sent {signal} to {unit}")
    return 0


def cmd_fix(args: argparse.Namespace) -> int:
    """Print a fix and apply it only when --yes is present."""
    from keysweep.fix import apply_docker, apply_ufw, docker_plan, format_plan, ufw_plan

    action = str(args.fix_action)
    remove = bool(getattr(args, "remove", False))
    if action == "docker-lan-block":
        plan = docker_plan(remove=remove)
    elif action == "ufw-enable":
        plan = ufw_plan()
    else:
        raise KeysweepError(f"unknown fix {action}")
    sys.stdout.write(format_plan(plan))
    if not args.yes:
        raise KeysweepError("refusing to change the system without --yes")
    runner = default_runner()
    if action == "docker-lan-block":
        print(apply_docker(runner, remove=remove))
    else:
        print(apply_ufw(runner))
    return 0


def cmd_guard(args: argparse.Namespace) -> int:
    """Install, remove, or show the prompt guard, git hook, and weekly timer."""
    from keysweep import gitignore
    from keysweep.guard import (
        format_status,
        install_claude,
        install_git,
        install_timer,
        timer_run,
        uninstall_claude,
        uninstall_git,
        uninstall_timer,
    )

    action = str(args.guard_action)
    if action == "run-timer":
        return timer_run()
    home = paths.user_home()
    repo = Path(args.repo) if getattr(args, "repo", None) else Path.cwd()
    if action == "status":
        sys.stdout.write(format_status(home, repo))
        print(gitignore.status(home))
        return 0
    names = ("claude_hook", "git", "timer", "gitignore")
    selected = [name for name in names if getattr(args, name, False)]
    if not selected:
        raise KeysweepError("pass --claude-hook, --git, --timer, or --gitignore")
    runner = default_runner()
    if action == "install":
        if args.claude_hook:
            print(install_claude(home))
        if args.git:
            print(install_git(repo))
        if args.timer:
            print(install_timer(home, runner))
        if args.gitignore:
            print(gitignore.install(home))
        return 0
    if action == "uninstall":
        if args.claude_hook:
            print(uninstall_claude(home))
        if args.git:
            print(uninstall_git(repo))
        if args.timer:
            print(uninstall_timer(home, runner))
        if args.gitignore:
            print(gitignore.uninstall(home))
        return 0
    raise KeysweepError(f"unknown guard action {action}")


def cmd_sweep(args: argparse.Namespace) -> int:
    """Scan, optionally verify, write a report, and append a quick audit.

    Sweep never redacts. Verification runs only with ``--verify``.
    """
    _state_from(args)
    if _want_idle(bool(args.no_idle)):
        become_idle()
    home = paths.user_home()
    roots = [Path(item) for item in args.paths] if args.paths else [home]
    result = scan_paths(
        roots,
        home=home,
        agents_only=bool(args.agents_only),
        on_progress=_progress,
    )
    command = ["sweep", *args.paths]
    if args.agents_only:
        command.append("--agents-only")
    if args.verify:
        command.append("--verify")
    run = save_scan(result, agents_only=bool(args.agents_only), command=command)
    findings = result.findings
    if args.verify:
        findings = load_findings(run)
        verify_findings(findings)
        save_findings(run, findings, verified=True)
    markdown = render_markdown(findings, title=f"keysweep {run.name}")
    report_path = run / "report.md"
    report_path.write_text(markdown, encoding="utf-8")
    report_path.chmod(0o600)
    html_path = run / "report.html"
    html_path.write_text(render_html(findings, title=f"keysweep {run.name}"), encoding="utf-8")
    html_path.chmod(0o600)
    sys.stdout.write(format_scan_text(findings, scanned=result.scanned_files, run_name=run.name))
    audit_options = AuditOptions(home=home, root=bool(args.root), quick=not bool(args.full))
    audit_findings = run_audit(default_runner(), audit_options)
    sys.stdout.write(
        format_report(audit_findings, root=audit_options.root, quick=audit_options.quick)
    )
    print("sweep does not redact. Run keysweep redact plan to review edits.")
    if findings or audit_exit(audit_findings):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="keysweep",
        description="Find and clean workstation secrets.",
    )
    parser.add_argument("--version", action="version", version=f"keysweep {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="search for secrets")
    scan.add_argument("paths", nargs="*", help="roots to scan (default: home)")
    scan.add_argument("--agents-only", action="store_true", help="only agent and editor locations")
    scan.add_argument("--json", action="store_true", help="print the masked findings JSON")
    scan.add_argument("--no-idle", action="store_true", help="do not lower CPU and I/O priority")
    scan.add_argument("--state-dir", type=Path, help="override the state directory")
    scan.set_defaults(func=cmd_scan)

    verify = sub.add_parser("verify", help="check keys with each provider's read-only API")
    verify.add_argument("run", nargs="?", help="run id (default: latest)")
    verify.add_argument("--json", action="store_true")
    verify.add_argument("--state-dir", type=Path)
    verify.set_defaults(func=cmd_verify)

    report = sub.add_parser("report", help="write a masked report")
    report.add_argument("run", nargs="?", help="run id (default: latest)")
    report.add_argument("--md", type=Path)
    report.add_argument("--html", type=Path)
    report.add_argument("--csv", type=Path)
    report.add_argument("--xlsx", type=Path)
    report.add_argument("--quiet", action="store_true", help="do not print the markdown")
    report.add_argument("--state-dir", type=Path)
    report.set_defaults(func=cmd_report)

    export = sub.add_parser("export", help="write an encrypted inventory of raw values")
    export.add_argument("run", nargs="?", help="run id (default: latest)")
    export.add_argument(
        "--include-raw",
        action="store_true",
        help="required; puts raw values in the zip",
    )
    export.add_argument("--out", type=Path)
    export.add_argument("--copy-private-keys", action="store_true")
    export.add_argument("--state-dir", type=Path)
    export.set_defaults(func=cmd_export)

    redact = sub.add_parser("redact", help="plan, apply, or restore same-length redaction")
    redact_sub = redact.add_subparsers(dest="action", required=True)
    plan = redact_sub.add_parser("plan", help="show what would change")
    apply = redact_sub.add_parser("apply", help="redact after an encrypted backup")
    restore = redact_sub.add_parser("restore", help="restore files from a backup")
    for item in (plan, apply):
        item.add_argument("run", nargs="?", help="run id (default: latest)")
        item.add_argument("--scope", choices=("history", "all"), default="history")
        item.add_argument("--delete-key-files", action="store_true")
        item.add_argument("--state-dir", type=Path)
    apply.add_argument("--yes", action="store_true", help="required to edit files")
    apply.add_argument("--backup", type=Path, help="backup zip path")
    plan.add_argument("--backup", type=Path, help=argparse.SUPPRESS)
    plan.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)
    restore.add_argument("backup", type=Path)
    restore.add_argument("--yes", action="store_true", help="required to write files")
    restore.add_argument("--state-dir", type=Path)
    for item in (plan, apply, restore):
        item.set_defaults(func=cmd_redact)

    passwords = sub.add_parser("passwords", help="search for passwords and URL credentials")
    passwords.add_argument("paths", nargs="*")
    passwords.add_argument("--needle", action="append", help="literal string to search for")
    passwords.add_argument("--needle-regex", action="append", help="regex to search for")
    passwords.add_argument("--json", action="store_true")
    passwords.add_argument("--no-idle", action="store_true")
    passwords.add_argument("--state-dir", type=Path)
    passwords.set_defaults(func=cmd_passwords)

    runs = sub.add_parser("runs", help="list or show saved runs")
    runs_sub = runs.add_subparsers(dest="action", required=True)
    runs_list = runs_sub.add_parser("list", help="list runs")
    runs_show = runs_sub.add_parser("show", help="show one run")
    runs_show.add_argument("run", nargs="?", help="run id (default: latest)")
    for item in (runs_list, runs_show):
        item.add_argument("--state-dir", type=Path)
        item.set_defaults(func=cmd_runs)

    repos = sub.add_parser(
        "repos", help="git repos: tracked .env / settings.local.json, URL tokens"
    )
    repos.add_argument("paths", nargs="*", type=Path, help="roots to search (default: home)")
    repos.add_argument("--json", action="store_true")
    repos.set_defaults(func=cmd_repos)

    doctor = sub.add_parser("doctor", help="show which optional tools are installed")
    doctor.set_defaults(func=cmd_doctor)

    sweep = sub.add_parser("sweep", help="scan, optional verify, report, and a quick audit")
    sweep.add_argument("paths", nargs="*", help="roots to scan (default: home)")
    sweep.add_argument("--agents-only", action="store_true")
    sweep.add_argument("--verify", action="store_true", help="send keys to their providers")
    sweep.add_argument("--full", action="store_true", help="include ClamAV, maldet, and Loki")
    sweep.add_argument("--root", action="store_true")
    sweep.add_argument("--no-idle", action="store_true")
    sweep.add_argument("--state-dir", type=Path)
    sweep.set_defaults(func=cmd_sweep)

    audit = sub.add_parser("audit", help="malware, persistence, and exposure checks")
    audit.add_argument(
        "audit_action",
        nargs="?",
        choices=("status", "pause", "resume"),
        help="status, pause, or resume a detached audit",
    )
    audit.add_argument("--root", action="store_true", help="sudo prompts in the terminal")
    audit.add_argument("--quick", action="store_true", help="skip ClamAV, maldet, and Loki")
    audit.add_argument("--detach", action="store_true", help="systemd-run --user")
    audit.add_argument("--no-idle", action="store_true")
    audit.add_argument("--state-dir", type=Path)
    audit.add_argument("--progress-file", type=Path, help=argparse.SUPPRESS)
    audit.set_defaults(func=cmd_audit)

    fix = sub.add_parser("fix", help="print and, with --yes, apply a hardening change")
    fix_sub = fix.add_subparsers(dest="fix_action", required=True)
    docker = fix_sub.add_parser("docker-lan-block", help="drop Docker ports on physical interfaces")
    docker.add_argument("--yes", action="store_true")
    docker.add_argument("--remove", action="store_true")
    docker.set_defaults(func=cmd_fix)
    ufw = fix_sub.add_parser("ufw-enable", help="deny incoming, allow outgoing, enable ufw")
    ufw.add_argument("--yes", action="store_true")
    ufw.set_defaults(func=cmd_fix)

    guard = sub.add_parser("guard", help="install prompt, git, and timer guards")
    guard_sub = guard.add_subparsers(dest="guard_action", required=True)
    for name in ("install", "uninstall"):
        item = guard_sub.add_parser(name)
        item.add_argument("--claude-hook", action="store_true")
        item.add_argument("--git", action="store_true")
        item.add_argument("--timer", action="store_true")
        item.add_argument("--gitignore", action="store_true", help="global git ignore block")
        item.add_argument("--repo", type=Path)
        item.set_defaults(func=cmd_guard)
    guard_status = guard_sub.add_parser("status")
    guard_status.add_argument("--repo", type=Path)
    guard_status.set_defaults(func=cmd_guard)
    guard_run = guard_sub.add_parser("run-timer", help="scan agent files and notify on new secrets")
    guard_run.set_defaults(func=cmd_guard)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run keysweep and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if not callable(func):
        parser.print_help()
        return 2
    handler = cast(Callable[[argparse.Namespace], int], func)
    try:
        return handler(args)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 2
    except KeysweepError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
