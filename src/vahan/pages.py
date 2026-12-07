"""Page bodies stay on this machine, compressed."""

import gzip
import os
import re
import shutil
import time
from pathlib import Path

_UID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _folder(directory: Path) -> Path:
    return directory / "pages"


def _uid_path(directory: Path, uid: str) -> Path:
    if not _UID.fullmatch(uid):
        raise ValueError(f"invalid page uid: {uid!r}")
    return _folder(directory) / f"{uid}.gz"


def save(directory: Path, uid: str, body: bytes) -> Path:
    folder = _folder(directory)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = _uid_path(directory, uid)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(gzip.compress(body, mtime=0))
    return path


def load(directory: Path, uid: str) -> bytes | None:
    try:
        path = _uid_path(directory, uid)
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        return gzip.decompress(path.read_bytes())
    except (OSError, EOFError, zlib_error()):
        return None


def zlib_error():
    import zlib

    return zlib.error


def delete(directory: Path, uid: str) -> bool:
    try:
        path = _uid_path(directory, uid)
    except ValueError:
        return False
    removed = False
    if path.exists():
        path.unlink(missing_ok=True)
        removed = True
    files_dir = _folder(directory) / f"{uid}.files"
    if files_dir.exists():
        shutil.rmtree(files_dir, ignore_errors=True)
        removed = True
    return removed


def list_stale(directory: Path, max_age_s: float) -> list[str]:
    folder = _folder(directory)
    if not folder.is_dir():
        return []
    cutoff = time.time() - max_age_s
    stale: list[str] = []
    for entry in folder.iterdir():
        if entry.is_file() and entry.name.endswith(".gz"):
            uid = entry.name[:-3]
            if _UID.fullmatch(uid) and entry.stat().st_mtime <= cutoff:
                stale.append(uid)
    return stale
