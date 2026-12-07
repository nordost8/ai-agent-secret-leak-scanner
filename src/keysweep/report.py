"""Masked Markdown, HTML, CSV, and optional XLSX reports."""

from __future__ import annotations

import csv
import html
from pathlib import Path

from keysweep.errors import KeysweepError
from keysweep.models import Finding
from keysweep.util.dyn import attr, call, load_symbol, method, module_available

_GROUPS = (
    ("live_critical", "Live critical"),
    ("live", "Live"),
    ("not_checked", "Not checked"),
    ("unknown", "Unknown"),
    ("noise", "Public or noise"),
    ("dead", "Dead"),
)

_COLUMNS = (
    "group",
    "status",
    "risk",
    "provider",
    "name",
    "kind",
    "masked",
    "sha256",
    "account",
    "scopes",
    "info",
    "vars",
    "file_count",
    "locations",
    "rotate_url",
)


def group_of(finding: Finding) -> str:
    """Return the report group id for ``finding``."""
    if finding.noise:
        return "noise"
    if finding.status == "LIVE" and finding.risk == "critical":
        return "live_critical"
    if finding.status == "LIVE":
        return "live"
    if finding.status == "DEAD":
        return "dead"
    if finding.status == "NOT_CHECKED" or finding.status is None:
        return "not_checked"
    return "unknown"


def _locations(finding: Finding, limit: int = 12) -> str:
    rows: list[str] = []
    for hit in finding.files[:limit]:
        tag = hit.agent or hit.category or "file"
        rows.append(f"{tag}: {hit.path}")
    extra = len(finding.files) - limit
    if extra > 0:
        rows.append(f"+{extra} more")
    return " | ".join(rows)


def row_for(finding: Finding) -> list[str]:
    """Return one masked table row."""
    return [
        group_of(finding),
        finding.status or "NOT_CHECKED",
        finding.risk,
        finding.provider,
        finding.name,
        finding.kind,
        finding.masked,
        finding.sha256,
        finding.account,
        finding.scopes,
        finding.info,
        ", ".join(finding.vars),
        str(len(finding.files)),
        _locations(finding),
        finding.rotate_url,
    ]


def _grouped(findings: list[Finding]) -> list[tuple[str, str, list[Finding]]]:
    buckets: dict[str, list[Finding]] = {key: [] for key, _title in _GROUPS}
    for finding in findings:
        buckets[group_of(finding)].append(finding)
    ordered: list[tuple[str, str, list[Finding]]] = []
    for key, title in _GROUPS:
        items = buckets[key]
        if items:
            items.sort(key=lambda item: (item.provider, item.name, item.masked))
            ordered.append((key, title, items))
    return ordered


def render_markdown(findings: list[Finding], *, title: str = "keysweep report") -> str:
    """Render a masked Markdown report."""
    lines = [f"# {title}", "", f"Findings: {len(findings)}", ""]
    if not findings:
        lines.append("No secrets recorded in this run.")
        lines.append("")
        return "\n".join(lines)
    for _key, heading, items in _grouped(findings):
        lines.append(f"## {heading} ({len(items)})")
        lines.append("")
        for finding in items:
            lines.append(f"### {finding.provider} — {finding.name}")
            lines.append("")
            lines.append(f"- Status: {finding.status or 'NOT_CHECKED'}")
            lines.append(f"- Risk: {finding.risk}")
            lines.append(f"- Masked: `{finding.masked}`")
            lines.append(f"- SHA-256: `{finding.sha256}`")
            if finding.account:
                lines.append(f"- Account: {finding.account}")
            if finding.scopes:
                lines.append(f"- Scopes: {finding.scopes}")
            if finding.info:
                lines.append(f"- Info: {finding.info}")
            if finding.vars:
                lines.append(f"- Variables: {', '.join(finding.vars)}")
            lines.append(f"- Files: {len(finding.files)}")
            for hit in finding.files[:8]:
                tag = hit.agent or "file"
                lines.append(f"  - {tag}: `{hit.path}`")
            if len(finding.files) > 8:
                lines.append(f"  - +{len(finding.files) - 8} more")
            if finding.rotate_url:
                lines.append(f"- Rotate: {finding.rotate_url}")
            lines.append("")
    return "\n".join(lines)


def render_html(findings: list[Finding], *, title: str = "keysweep report") -> str:
    """Render a self-contained masked HTML report."""
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>{html.escape(title)}</title>",
        "<style>",
        "body{font:16px/1.45 Georgia,serif;margin:2rem;color:#1c1915;background:#f7f4ee;}",
        "h1{font-family:ui-sans-serif,sans-serif;font-weight:600;letter-spacing:-.02em;}",
        "section{margin:1.5rem 0;padding:1rem 1.2rem;background:#fff;border:1px solid #e4ded2;}",
        "h2{font-family:ui-sans-serif,sans-serif;font-size:1.05rem;margin:0 0 .6rem;}",
        "article{border-top:1px solid #eee;padding:.7rem 0;}",
        "code{font-family:ui-monospace,monospace;font-size:.9em;}",
        "a{color:#7a2e1d;}",
        ".live_critical h2,.live h2{color:#7a1f1f;}",
        ".dead h2{color:#3d5c45;}",
        ".noise h2{color:#3d4f73;}",
        "</style>",
        "</head>",
        "<body>",
        f"<h1>{html.escape(title)}</h1>",
        f"<p>{len(findings)} finding(s). Values are masked.</p>",
    ]
    if not findings:
        parts.append("<p>No secrets recorded in this run.</p>")
    for key, heading, items in _grouped(findings):
        parts.append(f'<section class="{html.escape(key)}">')
        parts.append(f"<h2>{html.escape(heading)} ({len(items)})</h2>")
        for finding in items:
            parts.append("<article>")
            parts.append(
                "<h3>" + html.escape(finding.provider) + " — " + html.escape(finding.name) + "</h3>"
            )
            parts.append("<ul>")
            parts.append(f"<li>Status: {html.escape(finding.status or 'NOT_CHECKED')}</li>")
            parts.append(f"<li>Risk: {html.escape(finding.risk)}</li>")
            parts.append(f"<li>Masked: <code>{html.escape(finding.masked)}</code></li>")
            parts.append(f"<li>SHA-256: <code>{html.escape(finding.sha256)}</code></li>")
            if finding.account:
                parts.append(f"<li>Account: {html.escape(finding.account)}</li>")
            if finding.scopes:
                parts.append(f"<li>Scopes: {html.escape(finding.scopes)}</li>")
            if finding.info:
                parts.append(f"<li>Info: {html.escape(finding.info)}</li>")
            if finding.vars:
                parts.append(f"<li>Variables: {html.escape(', '.join(finding.vars))}</li>")
            parts.append(f"<li>Files: {len(finding.files)}</li>")
            for hit in finding.files[:8]:
                tag = hit.agent or "file"
                parts.append(
                    "<li>" + html.escape(tag) + ": <code>" + html.escape(hit.path) + "</code></li>"
                )
            if finding.rotate_url.startswith(("https://", "http://")):
                url = html.escape(finding.rotate_url, quote=True)
                label = html.escape(finding.rotate_url)
                parts.append(f'<li>Rotate: <a href="{url}">{label}</a></li>')
            parts.append("</ul></article>")
        parts.append("</section>")
    parts.append("</body></html>")
    return "\n".join(parts)


def write_csv(path: Path, findings: list[Finding]) -> None:
    """Write a masked CSV report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(_COLUMNS)
        for finding in findings:
            writer.writerow(row_for(finding))
    path.chmod(0o600)


def write_xlsx(path: Path, findings: list[Finding]) -> None:
    """Write a masked workbook. Requires the ``xlsx`` extra."""
    if not module_available("openpyxl"):
        raise KeysweepError("xlsx output needs the xlsx extra: pip install 'keysweep[xlsx]'")
    workbook_cls = load_symbol("openpyxl", "Workbook")
    workbook = call(workbook_cls)
    sheet = attr(workbook, "active")
    append = method(sheet, "append")
    call(append, list(_COLUMNS))
    for finding in findings:
        call(append, row_for(finding))
    path.parent.mkdir(parents=True, exist_ok=True)
    call(method(workbook, "save"), str(path))
    path.chmod(0o600)


def format_scan_text(findings: list[Finding], *, scanned: int, run_name: str) -> str:
    """Short masked scan summary for stdout."""
    lines = [
        f"scanned {scanned} file(s), {len(findings)} secret(s)",
        f"run {run_name}",
    ]
    for finding in findings:
        places = ", ".join(sorted({hit.agent for hit in finding.files if hit.agent})) or "path"
        variables = ",".join(finding.vars[:4])
        lines.append(
            f"{finding.rule_id}  {finding.provider}  {finding.masked}  "
            f"files={len(finding.files)}  where={places}"
            + (f"  vars={variables}" if variables else "")
        )
    return "\n".join(lines) + "\n"
