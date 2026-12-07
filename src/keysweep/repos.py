"""Git repository hygiene: secrets that git would publish.

In November 2026 Apiiro reported real secrets in 1,122 public copies of
``.claude/settings.local.json``. Claude Code stores "don't ask again" command
approvals there, including any key pasted into an approved command, and the
file was often committed. This check looks at every git repository under the
given roots for:

* tracked files that usually hold secrets (``.claude/settings.local.json``,
  ``.env``, private keys, cloud credential files), rated by whether the
  scanner finds a secret in the working-tree copy;
* such files present but neither tracked nor ignored, so ``git add -A`` would
  commit them;
* credentials embedded in remote URLs (``https://user:token@host``).

Only ``git`` itself is run, read-only. History is not scanned.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from keysweep.locations import skip_dir
from keysweep.scan import extract_hits
from keysweep.util.mask import mask_secret

Severity = str

_RISKY_NAMES = frozenset(
    {
        "settings.local.json",
        "credentials.json",
        "service-account.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
    }
)
_RISKY_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks")
_CONFIG_ONLY = frozenset({".npmrc", ".pypirc", ".netrc"})
_BINARY_STORES = (".p12", ".pfx", ".keystore", ".jks")
_PUBLIC_BUNDLES = ("cacert", "ca-bundle", "ca-certificates", "chain", "fullchain", "root-ca")
_VENDORED = ("site-packages/", "node_modules/", "/.venv/", "/venv/", "vendor/")
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tpl", ".defaults")
_URL_CREDS = re.compile(r"^([a-z][a-z0-9+.-]*://)([^/@\s:]+)(?::([^/@\s]+))?@", re.IGNORECASE)
_MAX_DEPTH = 6
_READ_CAP = 2_000_000


@dataclass
class RepoFinding:
    """One problem in one repository."""

    severity: Severity
    repo: str
    title: str
    detail: str
    fix: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "repo": self.repo,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
        }


@dataclass
class RepoReport:
    """All findings plus the repositories that were looked at."""

    repos: list[str] = field(default_factory=list)
    findings: list[RepoFinding] = field(default_factory=list)

    def worst(self) -> str:
        order = ["high", "medium", "low", "info"]
        present = {item.severity for item in self.findings}
        for name in order:
            if name in present:
                return name
        return "none"


def is_risky(rel: str) -> bool:
    """Return True for a repo-relative path that usually holds a secret."""
    name = rel.rsplit("/", 1)[-1]
    if name.endswith(_TEMPLATE_SUFFIXES):
        return False
    lowered = name.lower()
    if any(marker in f"/{rel}" for marker in _VENDORED):
        return False
    if lowered.endswith(".pem") and any(marker in lowered for marker in _PUBLIC_BUNDLES):
        return False
    if name == "settings.local.json":
        return rel.endswith(".claude/settings.local.json")
    if name in _RISKY_NAMES:
        return True
    if name == ".env" or name.startswith(".env."):
        return True
    return name.endswith(_RISKY_SUFFIXES)


def find_repos(roots: list[Path], home: Path | None = None) -> Iterator[Path]:
    """Yield working-tree roots of git repositories under ``roots``."""
    seen: set[Path] = set()
    for root in roots:
        base = root.resolve()
        start_depth = len(base.parts)
        for directory, dirnames, _files in os.walk(base, followlinks=False):
            current = Path(directory)
            if (current / ".git").exists() and current not in seen:
                seen.add(current)
                yield current
            if len(current.parts) - start_depth >= _MAX_DEPTH:
                dirnames[:] = []
                continue
            dirnames[:] = [
                name for name in dirnames if name != ".git" and not skip_dir(current / name, home)
            ]


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"},
    )


def _secret_summary(path: Path) -> str:
    try:
        data = path.read_bytes()[:_READ_CAP]
    except OSError:
        return ""
    hits = extract_hits(data)
    if not hits:
        return ""
    names = sorted({hit.rule.name for hit in hits})
    first = hits[0]
    masked = mask_secret(first.value.decode("latin-1"), kind=first.rule.kind)
    return f"{len(hits)} secret(s): {', '.join(names[:4])}; e.g. {masked}"


def rate(rel: str, summary: str) -> str | None:
    """Severity for a risky file, or None when it is not worth reporting.

    A secret in the current copy is high. Binary key stores cannot be read by
    the scanner and stay medium, as do env and Claude settings files, which
    tend to have held secrets in earlier commits. A ``.pem`` or ``.key`` with
    no private key in it is low. Registry config files are only reported
    when they hold a token.
    """
    name = rel.rsplit("/", 1)[-1]
    if summary:
        return "high"
    if name in _CONFIG_ONLY:
        return None
    if name.endswith(_BINARY_STORES):
        return "medium"
    if name.endswith((".pem", ".key")):
        return "low"
    return "medium"


def _quiet_detail(rel: str) -> str:
    if rel.endswith(_BINARY_STORES):
        return "binary key store; keysweep cannot look inside it, assume it holds a private key"
    return "no known secret format in the current copy; check history too"


def check_repo(repo: Path) -> list[RepoFinding]:
    """Return findings for one repository."""
    label = str(repo)
    found: list[RepoFinding] = []
    listed = _git(repo, "ls-files", "-z")
    if listed.returncode != 0:
        return found
    tracked = [item for item in listed.stdout.split("\0") if item]
    for rel in tracked:
        if not is_risky(rel):
            continue
        summary = _secret_summary(repo / rel)
        severity = rate(rel, summary)
        if severity is None:
            continue
        found.append(
            RepoFinding(
                severity=severity,
                repo=label,
                title=f"tracked {rel}",
                detail=summary or _quiet_detail(rel),
                fix=f"git rm --cached '{rel}', add it to .gitignore, rotate anything it held",
            )
        )
    found.extend(_unignored(repo, set(tracked)))
    found.extend(_remote_credentials(repo))
    return found


def _unignored(repo: Path, tracked: set[str]) -> list[RepoFinding]:
    result = _git(repo, "ls-files", "-z", "--others", "--exclude-standard")
    if result.returncode != 0:
        return []
    found: list[RepoFinding] = []
    for rel in (item for item in result.stdout.split("\0") if item):
        if rel in tracked or not is_risky(rel):
            continue
        summary = _secret_summary(repo / rel)
        found.append(
            RepoFinding(
                severity="medium" if summary else "low",
                repo=str(repo),
                title=f"{rel} is not ignored",
                detail=(summary + "; " if summary else "") + "`git add -A` would commit it",
                fix=f"add '{rel}' to .gitignore (or run `keysweep guard install --gitignore`)",
            )
        )
    return found


def _remote_credentials(repo: Path) -> list[RepoFinding]:
    result = _git(repo, "remote", "-v")
    if result.returncode != 0:
        return []
    found: list[RepoFinding] = []
    reported: set[str] = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] in reported:
            continue
        matched = _URL_CREDS.match(parts[1])
        if matched is None or matched.group(3) is None:
            continue
        reported.add(parts[0])
        secret = matched.group(3)
        found.append(
            RepoFinding(
                severity="high",
                repo=str(repo),
                title=f"remote '{parts[0]}' URL contains a credential",
                detail=f"{matched.group(1)}{matched.group(2)}:{mask_secret(secret)}@…",
                fix="git remote set-url with a credential helper or SSH; rotate the token",
            )
        )
    return found


def scan_repos(roots: list[Path], home: Path | None = None) -> RepoReport:
    """Check every repository under ``roots``."""
    report = RepoReport()
    for repo in find_repos(roots, home):
        report.repos.append(str(repo))
        report.findings.extend(check_repo(repo))
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    report.findings.sort(key=lambda item: (order.get(item.severity, 9), item.repo, item.title))
    return report
