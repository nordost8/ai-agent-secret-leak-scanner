"""AES-256 zip archives via pyzipper, or the 7z command when it is installed.

The password is not written to disk. The 7z fallback places it in a process
argument, which other users on the machine can see. Prefer the zip extra.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import cast

from keysweep.errors import KeysweepError
from keysweep.util.dyn import call, load_symbol, method, module_attr, module_available


def _check_name(name: str) -> None:
    parts = Path(name).parts
    if not name or name.startswith("/") or "\\" in name or ".." in parts:
        raise KeysweepError("refusing an unsafe archive entry name")


def _check_members(members: Mapping[str, bytes]) -> None:
    if not members:
        raise KeysweepError("refusing to write an empty archive")
    for name in members:
        _check_name(name)


def have_encryptor() -> bool:
    """Return True when an encrypted zip can be written."""
    return module_available("pyzipper") or shutil.which("7z") is not None


def write_encrypted_zip(path: Path, password: str, members: Mapping[str, bytes]) -> None:
    """Write ``members`` and read them back before returning."""
    if len(password) < 8:
        raise KeysweepError("password must be at least 8 characters")
    _check_members(members)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    if module_available("pyzipper"):
        _write_pyzipper(path, password, members)
    elif shutil.which("7z"):
        _write_7z(path, password, members)
    else:
        raise KeysweepError("encrypted zip needs the zip extra (pyzipper) or the 7z command")
    opened = read_encrypted_zip(path, password)
    if set(opened) != set(members) or any(opened[name] != data for name, data in members.items()):
        path.unlink(missing_ok=True)
        raise KeysweepError("archive verification failed; nothing was kept")
    path.chmod(0o600)


def read_encrypted_zip(path: Path, password: str) -> dict[str, bytes]:
    """Read an archive written by :func:`write_encrypted_zip`."""
    if not password:
        raise KeysweepError("password is empty")
    if module_available("pyzipper"):
        return _read_pyzipper(path, password)
    if shutil.which("7z"):
        return _read_7z(path, password)
    raise KeysweepError("reading this archive needs pyzipper or the 7z command")


def _write_pyzipper(path: Path, password: str, members: Mapping[str, bytes]) -> None:
    aes = load_symbol("pyzipper", "AESZipFile")
    compression = module_attr("pyzipper", "ZIP_DEFLATED")
    encryption = module_attr("pyzipper", "WZ_AES")
    handle = call(aes, str(path), "w", compression=compression, encryption=encryption)
    try:
        call(method(handle, "setpassword"), password.encode("utf-8"))
        setter = cast(object, getattr(handle, "setencryption", None))
        if callable(setter):
            cast(Callable[..., object], setter)(encryption, nbits=256)
        for name, data in members.items():
            call(method(handle, "writestr"), name, data)
    finally:
        call(method(handle, "close"))


def _read_pyzipper(path: Path, password: str) -> dict[str, bytes]:
    aes = load_symbol("pyzipper", "AESZipFile")
    handle = call(aes, str(path))
    try:
        call(method(handle, "setpassword"), password.encode("utf-8"))
        names_obj = call(method(handle, "namelist"))
        if not isinstance(names_obj, list):
            raise KeysweepError("archive has no file list")
        out: dict[str, bytes] = {}
        for name in names_obj:
            if not isinstance(name, str):
                continue
            try:
                data = call(method(handle, "read"), name)
            except RuntimeError as exc:
                raise KeysweepError("bad password or corrupt archive") from exc
            if not isinstance(data, bytes):
                raise KeysweepError("archive entry is not bytes")
            out[name] = data
        return out
    finally:
        call(method(handle, "close"))


def _run_7z(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            args,
            cwd=cwd,
            check=False,
            capture_output=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeysweepError(f"7z failed: {exc.__class__.__name__}") from exc


def _write_7z(path: Path, password: str, members: Mapping[str, bytes]) -> None:
    with tempfile.TemporaryDirectory(prefix="keysweep-zip-") as tmp:
        root = Path(tmp)
        for name, data in members.items():
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        result = _run_7z(
            ["7z", "a", "-tzip", "-mem=AES256", "-y", "-p" + password, str(path), "."],
            cwd=root,
        )
    if result.returncode != 0:
        path.unlink(missing_ok=True)
        raise KeysweepError("7z could not create the archive")


def _read_7z(path: Path, password: str) -> dict[str, bytes]:
    with tempfile.TemporaryDirectory(prefix="keysweep-unzip-") as tmp:
        root = Path(tmp)
        result = _run_7z(["7z", "x", "-y", "-p" + password, "-o" + str(root), str(path)])
        if result.returncode != 0:
            raise KeysweepError("bad password or corrupt archive")
        out: dict[str, bytes] = {}
        for file in root.rglob("*"):
            if not file.is_file():
                continue
            rel = file.relative_to(root).as_posix()
            out[rel] = file.read_bytes()
        return out
