"""Browser and editor extension inventory.

A crypto wallet that shares a browser profile with an extension that has no
store verification file is reported. The extension ids below are the public
Chrome Web Store ids.
"""

from __future__ import annotations

import re
from pathlib import Path

from keysweep.audit.model import Finding, open_finding
from keysweep.audit.options import AuditOptions
from keysweep.audit.runner import Runner
from keysweep.util.jsonio import as_dict, as_str, parse_json

WALLET_IDS = frozenset(
    {
        "nkbihfbeogaeaoehlefnkodbefgpgknn",
        "bfnaelmomeimhlpmgjnjophhpkkoljpa",
        "fnjhmkhhmkbjkkabndcnnogagogbneec",
        "hnfanknocfeofbddgcijnmhnfnkdnaad",
        "dmkamcknogkgcdfhhbddcghachkejeap",
        "bhhhlbepdkbapadjdnnojkbgioiodbic",
        "egjidjbpglichdcondbcbdnbeeppgdph",
    }
)
_WALLET_NAME = re.compile(r"(?i)metamask|phantom|keplr|solflare|ronin|coinbase wallet")
_BROWSERS = (
    ".config/google-chrome",
    ".config/chromium",
    ".config/microsoft-edge",
    ".config/BraveSoftware/Brave-Browser",
)
_EDITORS = (
    ".vscode/extensions",
    ".cursor/extensions",
    ".local/share/cursor/extensions",
)


def run(runner: Runner, options: AuditOptions) -> list[Finding]:
    """Inventory extensions under the home directory. No network."""
    del runner
    findings: list[Finding] = []
    for relative in _BROWSERS:
        root = options.home / relative
        if not root.is_dir():
            continue
        for profile in _profiles(root):
            findings.extend(_profile(relative, profile))
    editor_count = 0
    for relative in _EDITORS:
        root = options.home / relative
        if not root.is_dir():
            continue
        editor_count += sum(1 for path in root.iterdir() if (path / "package.json").is_file())
    if editor_count:
        findings.append(
            open_finding(
                "info",
                "extensions",
                f"{editor_count} editor extension(s)",
                "vscode, cursor",
                "review extensions you do not recognize",
            )
        )
    return findings


def _profiles(root: Path) -> list[Path]:
    found: list[Path] = []
    try:
        children = list(root.iterdir())
    except OSError:
        return found
    for child in children:
        if child.name == "Default" or child.name.startswith("Profile "):
            if (child / "Extensions").is_dir():
                found.append(child)
    return found


def _profile(browser: str, profile: Path) -> list[Finding]:
    extensions = profile / "Extensions"
    wallets: list[str] = []
    sideloaded: list[str] = []
    total = 0
    try:
        entries = list(extensions.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.is_dir():
            continue
        total += 1
        name = _manifest_name(entry)
        if entry.name in WALLET_IDS or (name and _WALLET_NAME.search(name)):
            wallets.append(entry.name)
        if not _verified(entry):
            sideloaded.append(entry.name)
    findings: list[Finding] = []
    if total:
        findings.append(
            open_finding(
                "info",
                "extensions",
                f"{total} browser extension(s) in {browser} {profile.name}",
                f"wallets={len(wallets)} unverified={len(sideloaded)}",
                "review extensions you do not recognize",
            )
        )
    if wallets and sideloaded:
        others = [item for item in sideloaded if item not in wallets]
        if others:
            findings.append(
                open_finding(
                    "high",
                    "extensions",
                    "crypto wallet shares a profile with an unverified extension",
                    f"{browser} {profile.name}: wallet {wallets[0]} beside {others[0]}",
                    "move the wallet to its own browser profile and remove sideloaded extensions",
                )
            )
    return findings


def _verified(extension: Path) -> bool:
    try:
        versions = list(extension.iterdir())
    except OSError:
        return False
    for version in versions:
        if (version / "_metadata" / "verified_contents.json").is_file():
            return True
    return False


def _manifest_name(extension: Path) -> str:
    try:
        versions = list(extension.iterdir())
    except OSError:
        return ""
    for version in versions:
        manifest = version / "manifest.json"
        if not manifest.is_file():
            continue
        try:
            text = manifest.read_text(encoding="utf-8", errors="replace")[:100_000]
        except OSError:
            continue
        return as_str(as_dict(parse_json(text)).get("name"))
    return ""
