"""Physical network interfaces, detected from sysfs.

Names are not hardcoded. Virtual prefixes (bridges, veth, tunnels, container
NICs) are skipped. A remaining interface counts when it has a device symlink
or an ethernet type.
"""

from __future__ import annotations

from pathlib import Path

# Prefixes of interfaces that are not the host's uplink.
VIRTUAL_PREFIXES: tuple[str, ...] = (
    "br-",
    "cali",
    "cni",
    "docker",
    "dummy",
    "erspan",
    "flannel",
    "gre",
    "gretap",
    "ifb",
    "ip6gre",
    "ip6tnl",
    "kube",
    "podman",
    "sit",
    "tailscale",
    "tap",
    "tun",
    "vcan",
    "veth",
    "virbr",
    "vmnet",
    "vnet",
    "vboxnet",
    "vxlan",
    "wg",
    "zt",
)


def is_virtual_name(name: str) -> bool:
    """Return True for the loopback device and known virtual prefixes."""
    if name == "lo" or name == "." or name == "..":
        return True
    return any(name.startswith(prefix) for prefix in VIRTUAL_PREFIXES)


def shell_skip_pattern() -> str:
    """Return the shell ``case`` pattern used by the docker-lan-block script."""
    parts = ["lo"]
    parts.extend(prefix + "*" for prefix in VIRTUAL_PREFIXES)
    return "|".join(parts)


def _ethernet(entry: Path) -> bool:
    try:
        kind = (entry / "type").read_text(encoding="utf-8").strip()
    except OSError:
        return False
    return kind == "1"


def physical_interfaces(sysfs: Path = Path("/sys")) -> list[str]:
    """Return sorted uplink interface names under ``sysfs/class/net``."""
    root = sysfs / "class" / "net"
    if not root.is_dir():
        return []
    found: list[str] = []
    try:
        entries = list(root.iterdir())
    except OSError:
        return []
    for entry in entries:
        name = entry.name
        if is_virtual_name(name):
            continue
        try:
            has_device = (entry / "device").exists()
        except OSError:
            has_device = False
        if has_device or _ethernet(entry):
            found.append(name)
    found.sort()
    return found
