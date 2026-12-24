"""Streaming SHA-256 with an explicit size cap."""
from __future__ import annotations
import hashlib
from pathlib import Path


def sha256_file(path: str | Path, max_bytes: int | None = None, chunk_size: int = 1024 * 1024) -> str:
    target = Path(path)
    if max_bytes is not None and target.stat().st_size > max_bytes:
        raise ValueError(f"File exceeds configured hash limit ({max_bytes} bytes)")
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for block in iter(lambda: stream.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()
