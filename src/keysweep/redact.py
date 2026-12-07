"""Same-length redaction with an encrypted backup of non-history files.

``plan`` only reads. ``apply`` writes nothing until the backup of every
non-history file has been created and read back. History files (agent
transcripts and editor history) are edited in place and are not copied into
the backup, because that copy would keep the secret.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from keysweep.archive import read_encrypted_zip, write_encrypted_zip
from keysweep.errors import KeysweepError
from keysweep.locations import is_kept, safe_to_redact
from keysweep.models import Finding
from keysweep.patterns import RULES_BY_ID
from keysweep.scan import reread_secret
from keysweep.util.jsonio import as_bool, as_dict, as_list, as_str, parse_json
from keysweep.util.mask import sha256_hex


def replacement(length: int) -> bytes:
    """Return a same-length ``REDACTED_`` marker."""
    base = b"REDACTED_"
    if length <= len(base):
        return base[:length]
    return base + (b"_" * (length - len(base)))


@dataclass
class PlannedFile:
    """A file the plan would change. No secret bytes."""

    path: str
    count: int
    backup: bool
    delete: bool


@dataclass
class RedactPlan:
    """Dry-run result."""

    scope: str
    files: list[PlannedFile] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    missing: int = 0

    @property
    def edit_count(self) -> int:
        return sum(1 for item in self.files if not item.delete)

    @property
    def backup_count(self) -> int:
        return sum(1 for item in self.files if item.backup)


def _in_scope(path: Path, home: Path, scope: str) -> bool:
    if is_kept(path, home):
        return False
    if scope == "history":
        return safe_to_redact(path, home)
    if scope == "all":
        return True
    raise KeysweepError("scope must be history or all")


def _should_delete(path: Path, home: Path, secrets: list[bytes]) -> bool:
    if path.suffix.lower() not in {".pem", ".key"}:
        return False
    rel = ""
    try:
        rel = path.resolve().relative_to(home.resolve()).as_posix()
    except (OSError, ValueError):
        rel = path.as_posix()
    if rel == ".ssh" or rel.startswith(".ssh/"):
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size <= 0 or size > 1_000_000:
        return False
    blob = b"\n".join(secrets)
    return blob.startswith(b"-----BEGIN") or b"PRIVATE KEY" in blob[:80]


def build_plan(
    findings: list[Finding],
    *,
    home: Path,
    scope: str,
    delete_key_files: bool = False,
) -> tuple[RedactPlan, dict[str, list[bytes]]]:
    """Read candidate files and describe the edits. Does not write."""
    if scope not in {"history", "all"}:
        raise KeysweepError("scope must be history or all")
    plan = RedactPlan(scope=scope)
    secrets_by_path: dict[str, list[bytes]] = {}
    for finding in findings:
        rule = RULES_BY_ID.get(finding.rule_id)
        if rule is None:
            continue
        raw = reread_secret(rule, [hit.path for hit in finding.files], finding.sha256)
        if raw is None:
            plan.missing += 1
            continue
        for hit in finding.files:
            path = Path(hit.path)
            if is_kept(path, home):
                if hit.path not in plan.kept:
                    plan.kept.append(hit.path)
                continue
            if not _in_scope(path, home, scope):
                continue
            bucket = secrets_by_path.setdefault(hit.path, [])
            if raw not in bucket:
                bucket.append(raw)
    for path_text in sorted(secrets_by_path):
        path = Path(path_text)
        values = secrets_by_path[path_text]
        try:
            data = path.read_bytes()
        except OSError:
            plan.missing += 1
            continue
        count = sum(data.count(value) for value in values)
        if count <= 0:
            plan.missing += 1
            continue
        delete = delete_key_files and finding_is_key_file(path, home, values)
        history = safe_to_redact(path, home)
        plan.files.append(
            PlannedFile(
                path=path_text,
                count=count,
                backup=not history,
                delete=delete,
            )
        )
    return plan, secrets_by_path


def finding_is_key_file(path: Path, home: Path, secrets: list[bytes]) -> bool:
    """Return True when the file itself is a stray private-key file."""
    return _should_delete(path, home, secrets)


def format_plan(plan: RedactPlan) -> str:
    """Render a plan without secret values."""
    lines = [
        f"scope: {plan.scope}",
        f"files to edit: {plan.edit_count}",
        f"files to delete: {sum(1 for item in plan.files if item.delete)}",
        f"backed up first: {plan.backup_count}",
        f"kept: {len(plan.kept)}",
        f"unreadable or gone: {plan.missing}",
    ]
    for item in plan.files:
        action = "delete" if item.delete else "edit"
        backup = " backup" if item.backup else ""
        lines.append(f"  {action}{backup}: {item.path} ({item.count})")
    for path in plan.kept:
        lines.append(f"  keep: {path}")
    return "\n".join(lines) + "\n"


def _manifest_entry(
    path: str, before: str, after: str, archive_name: str, backed_up: bool
) -> dict[str, object]:
    return {
        "path": path,
        "sha256_before": before,
        "sha256_after": after,
        "archive_name": archive_name,
        "backed_up": backed_up,
    }


def apply_plan(
    plan: RedactPlan,
    secrets_by_path: dict[str, list[bytes]],
    *,
    yes: bool,
    password: str,
    backup_path: Path | None,
) -> Path | None:
    """Back up non-history files, then redact or delete. Returns the backup path."""
    if not yes:
        raise KeysweepError("refusing to edit files without --yes")
    if not plan.files:
        return None
    backed = [item for item in plan.files if item.backup]
    archive: Path | None = None
    members: dict[str, bytes] = {}
    entries: list[dict[str, object]] = []
    if backed:
        if backup_path is None:
            raise KeysweepError("a backup path is required when non-history files change")
        for index, item in enumerate(backed, start=1):
            data = Path(item.path).read_bytes()
            name = f"files/{index:04d}"
            members[name] = data
            entries.append(_manifest_entry(item.path, sha256_hex(data), "", name, True))
        manifest = json.dumps({"version": 1, "files": entries}, indent=2).encode("utf-8")
        members["manifest.json"] = manifest
        write_encrypted_zip(backup_path, password, members)
        archive = backup_path
    after_entries: list[dict[str, object]] = []
    backed_names = {as_str(item["path"]): as_str(item["archive_name"]) for item in entries}
    for item in plan.files:
        path = Path(item.path)
        before = path.read_bytes()
        before_hash = sha256_hex(before)
        if item.delete:
            path.unlink()
            after_entries.append(
                _manifest_entry(
                    item.path,
                    before_hash,
                    "",
                    backed_names.get(item.path, ""),
                    item.backup,
                )
            )
            continue
        updated = before
        for secret in sorted(secrets_by_path.get(item.path, []), key=len, reverse=True):
            repl = replacement(len(secret))
            if len(repl) != len(secret):
                raise KeysweepError("replacement length mismatch; nothing further was planned")
            updated = updated.replace(secret, repl)
        if len(updated) != len(before):
            raise KeysweepError(f"refusing to change the length of {item.path}")
        if updated != before:
            with path.open("r+b") as handle:
                handle.seek(0)
                handle.write(updated)
                handle.truncate(len(updated))
        after_entries.append(
            _manifest_entry(
                item.path,
                before_hash,
                sha256_hex(updated),
                backed_names.get(item.path, ""),
                item.backup,
            )
        )
    if archive is not None:
        sidecar = archive.with_suffix(".manifest.json")
        sidecar.write_text(
            json.dumps({"version": 1, "files": after_entries}, indent=2) + "\n",
            encoding="utf-8",
        )
        sidecar.chmod(0o600)
    return archive


def restore_backup(archive: Path, password: str, *, yes: bool) -> int:
    """Write backed-up bytes back to their original paths. Returns the file count."""
    if not yes:
        raise KeysweepError("refusing to restore files without --yes")
    members = read_encrypted_zip(archive, password)
    raw = members.get("manifest.json")
    if raw is None:
        raise KeysweepError("archive has no manifest")
    data = as_dict(parse_json(raw))
    restored = 0
    for item in as_list(data.get("files")):
        entry = as_dict(item)
        if not as_bool(entry.get("backed_up"), True) and not as_str(entry.get("archive_name")):
            continue
        name = as_str(entry.get("archive_name"))
        dest_text = as_str(entry.get("path"))
        if not name or not dest_text:
            continue
        dest = Path(dest_text)
        if not dest.is_absolute() or ".." in dest.parts:
            raise KeysweepError("manifest path is not safe")
        blob = members.get(name)
        if blob is None:
            raise KeysweepError(f"archive is missing {name}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        restored += 1
    return restored
