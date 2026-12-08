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


_HTML_STYLE = """
:root{--ink:#17202a;--muted:#5b6672;--line:#dde3e8;--bg:#f4f6f8;--card:#fff;
--crit:#b3261e;--high:#c2620a;--med:#8a6d00;--low:#4b5a68;--ok:#2f6b3f;}
*{box-sizing:border-box}
body{margin:0;padding:32px 40px;
font:14px/1.45 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
color:var(--ink);background:var(--bg)}
h1{font-size:20px;margin:0 0 4px;letter-spacing:-.01em}
.sub{color:var(--muted);margin:0 0 20px}
.tiles{display:flex;gap:12px;margin:0 0 22px;flex-wrap:wrap}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;
min-width:130px}
.tile b{display:block;font-size:22px;font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
section{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:0 0 18px;
overflow:hidden}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:0;
padding:10px 16px;border-bottom:1px solid var(--line)}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:12px;color:var(--muted);font-weight:600;padding:8px 16px;
border-bottom:1px solid var(--line)}
td{padding:9px 16px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace}
.where{color:var(--muted)}
.where div{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:560px}
.agent{display:inline-block;font-size:11px;padding:1px 7px;border-radius:9px;
background:#e8edf2;color:var(--ink);
margin-right:6px}
.risk{font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.risk.critical{color:var(--crit)}.risk.high{color:var(--high)}.risk.medium{color:var(--med)}.risk.low{color:var(--low)}
.status{font-size:12px;font-weight:600}
.status.LIVE,.status.LIVE_CRITICAL{color:var(--crit)}.status.DEAD{color:var(--ok)}
a{color:#1f5fa8;text-decoration:none}a:hover{text-decoration:underline}
footer{color:var(--muted);font-size:12px;margin-top:8px}
"""

_RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _short_path(path: str) -> str:
    home = str(Path.home())
    if home not in {"", "/"} and (path == home or path.startswith(home + "/")):
        return "~" + path[len(home) :]
    return path


def render_html(findings: list[Finding], *, title: str = "keysweep report") -> str:
    """Render a self-contained masked HTML report: one table row per secret."""
    files = {hit.path for finding in findings for hit in finding.files}
    agents = {hit.agent for finding in findings for hit in finding.files if hit.agent}
    live = sum(1 for finding in findings if (finding.status or "").startswith("LIVE"))
    critical = sum(1 for finding in findings if finding.risk == "critical")
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{html.escape(title)}</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        f"<h1>{html.escape(title)}</h1>",
        '<p class="sub">Values are masked: prefix, last four characters, length, and a '
        "SHA-256 to match against other runs. Raw secrets are only ever written to an "
        "encrypted export.</p>",
        '<div class="tiles">',
        f'<div class="tile"><b>{len(findings)}</b><span>secrets</span></div>',
        f'<div class="tile"><b>{critical}</b><span>critical</span></div>',
        f'<div class="tile"><b>{live}</b><span>verified live</span></div>',
        f'<div class="tile"><b>{len(files)}</b><span>files</span></div>',
        f'<div class="tile"><b>{len(agents)}</b><span>agents and editors</span></div>',
        "</div>",
    ]
    if not findings:
        parts.append("<p>No secrets recorded in this run.</p>")
    for key, heading, items in _grouped(findings):
        ordered = sorted(items, key=lambda f: (_RISK_ORDER.get(f.risk, 9), f.provider, f.name))
        parts.append(f'<section class="{html.escape(key)}">')
        parts.append(f"<h2>{html.escape(heading)} ({len(items)})</h2>")
        parts.append(
            "<table><thead><tr><th>Provider</th><th>Key</th><th>Risk</th><th>Status</th>"
            "<th>Where</th><th>Rotate</th></tr></thead><tbody>"
        )
        for finding in ordered:
            status = finding.status or "NOT_CHECKED"
            detail = [html.escape(finding.name)]
            if finding.vars:
                detail.append("<code>" + html.escape(", ".join(finding.vars)) + "</code>")
            if finding.account:
                detail.append(html.escape(finding.account))
            if finding.scopes:
                detail.append(html.escape(finding.scopes))
            if finding.info:
                detail.append(html.escape(finding.info))
            where = []
            for hit in finding.files[:4]:
                tag = f'<span class="agent">{html.escape(hit.agent)}</span>' if hit.agent else ""
                where.append(f"<div>{tag}<code>{html.escape(_short_path(hit.path))}</code></div>")
            if len(finding.files) > 4:
                where.append(f"<div>+{len(finding.files) - 4} more</div>")
            rotate = ""
            if finding.rotate_url.startswith(("https://", "http://")):
                url = html.escape(finding.rotate_url, quote=True)
                rotate = f'<a href="{url}">rotate</a>'
            parts.append(
                "<tr>"
                f"<td><b>{html.escape(finding.provider)}</b><br>{'<br>'.join(detail)}</td>"
                f'<td><code title="sha256 {html.escape(finding.sha256)}">'
                f"{html.escape(finding.masked)}</code></td>"
                f'<td><span class="risk {html.escape(finding.risk)}">'
                f"{html.escape(finding.risk)}</span></td>"
                f'<td><span class="status {html.escape(status)}">{html.escape(status)}</span></td>'
                f'<td class="where">{"".join(where)}</td>'
                f"<td>{rotate}</td>"
                "</tr>"
            )
        parts.append("</tbody></table></section>")
    parts.append(
        "<footer>Generated by keysweep. Run <code>keysweep verify</code> to check "
        "which keys are live, <code>keysweep redact plan</code> to clean copies.</footer>"
    )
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
