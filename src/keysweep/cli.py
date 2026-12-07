"""Command line for the phase A commands.

Audit, fix, and guard are not part of this build.
"""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import cast

from keysweep import __version__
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

    doctor = sub.add_parser("doctor", help="show which optional tools are installed")
    doctor.set_defaults(func=cmd_doctor)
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
