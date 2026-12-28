"""Calcul d'empreintes en flux (aucune limite de mémoire)."""
from __future__ import annotations

import hashlib
from pathlib import Path


def file_hashes(path: str | Path, chunk: int = 1 << 20) -> dict[str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            md5.update(block)
            sha1.update(block)
            sha256.update(block)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
