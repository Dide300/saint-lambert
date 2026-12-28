"""Quarantaine : le fichier est retiré de son emplacement et stocké brouillé (impossible à ouvrir ou exécuter).

Stockage : %APPDATA%\\SaintLambert\\quarantine\\<id>.slq (contenu brouillé) + <id>.json (informations).
La restauration remet le fichier à sa place d'origine (ou à côté si un fichier du même nom existe).
"""
from __future__ import annotations

import hashlib
import os
import stat
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import APP_DIR, read_json, write_json

QUAR_DIR = APP_DIR / "quarantine"
_KEY = hashlib.sha256(b"Saint-Lambert, eveque de Liege").digest()   # brouillage, pas un chiffrement secret
_CHUNK = 1 << 20


@dataclass
class QuarantineItem:
    id: str
    original_path: str
    sha256: str
    size: int
    date: str
    reason: str
    source: str = "fichier"     # « fichier » ou « démarrage »

    @property
    def name(self) -> str:
        return Path(self.original_path).name


def _xor_block(block: bytes, offset: int) -> bytes:
    klen = len(_KEY)
    start = offset % klen
    key = (_KEY * (len(block) // klen + 2))[start:start + len(block)]
    n = len(block)
    return (int.from_bytes(block, "little") ^ int.from_bytes(key, "little")).to_bytes(n, "little")


def scramble(data: bytes) -> bytes:
    """Brouille / débrouille un contenu en mémoire (opération symétrique)."""
    return _xor_block(data, 0) if data else data


def _xor_stream(src: Path, dst: Path, hash_input: bool) -> str:
    """Copie src -> dst en brouillant/débrouillant (opération symétrique). Retourne le SHA-256 du contenu clair."""
    h = hashlib.sha256()
    offset = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while block := fi.read(_CHUNK):
            out = _xor_block(block, offset)
            fo.write(out)
            h.update(block if hash_input else out)
            offset += len(block)
    return h.hexdigest()


def _force_remove(p: Path) -> None:
    try:
        os.chmod(p, stat.S_IWRITE)
    except OSError:
        pass
    os.remove(p)


def quarantine_file(path: str | Path, reason: str, source: str = "fichier",
                    original_path: str | Path | None = None) -> QuarantineItem:
    """Met un fichier en quarantaine. Lève OSError si le fichier est verrouillé ou introuvable.

    original_path : emplacement à mémoriser s'il diffère de path (fichier déjà déplacé).
    """
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"Fichier introuvable : {src}")
    QUAR_DIR.mkdir(parents=True, exist_ok=True)
    qid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    data = QUAR_DIR / f"{qid}.slq"
    size = src.stat().st_size
    sha = _xor_stream(src, data, hash_input=True)
    try:
        _force_remove(src)
    except OSError:
        data.unlink(missing_ok=True)   # l'original est verrouillé : on n'en garde pas de copie
        raise
    item = QuarantineItem(qid, str(original_path or src), sha, size, time.strftime("%Y-%m-%d %H:%M:%S"), reason, source)
    write_json(QUAR_DIR / f"{qid}.json", asdict(item))
    return item


def list_items() -> list[QuarantineItem]:
    items = []
    if not QUAR_DIR.is_dir():
        return items
    for meta in QUAR_DIR.glob("*.json"):
        d = read_json(meta, None)
        if d and (QUAR_DIR / f"{d.get('id')}.slq").exists():
            try:
                items.append(QuarantineItem(**d))
            except TypeError:
                continue
    return sorted(items, key=lambda i: i.date, reverse=True)


def get(qid: str) -> QuarantineItem | None:
    d = read_json(QUAR_DIR / f"{qid}.json", None)
    return QuarantineItem(**d) if d else None


def restore(qid: str, dest_override: str | Path | None = None) -> Path:
    item = get(qid)
    if item is None:
        raise FileNotFoundError("Élément de quarantaine introuvable")
    dest = Path(dest_override or item.original_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        n = 1
        while (cand := dest.with_name(f"{dest.stem} (restauré {n}){dest.suffix}")).exists():
            n += 1
        dest = cand
    tmp = dest.with_name(dest.name + ".sl-restore")
    _xor_stream(QUAR_DIR / f"{qid}.slq", tmp, hash_input=False)
    os.replace(tmp, dest)
    delete(qid)
    return dest


def delete(qid: str) -> None:
    for ext in (".slq", ".json"):
        p = QUAR_DIR / f"{qid}{ext}"
        if p.exists():
            _force_remove(p)


def total_size() -> int:
    return sum(i.size for i in list_items())
