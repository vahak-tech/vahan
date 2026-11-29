"""Page bodies stay on this machine, compressed."""

import gzip
import os
from pathlib import Path


def save(directory: Path, uid: str, body: bytes) -> Path:
    folder = directory / "pages"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / f"{uid}.gz"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(gzip.compress(body, mtime=0))
    return path
