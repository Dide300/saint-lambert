"""Journal des événements marquants (une ligne JSON par événement), pour le rapport hebdomadaire.

Les alertes disparaissent une fois traitées : ce journal garde la trace de ce qui s'est passé.
Conservation : 180 jours.
"""
from __future__ import annotations

import json
import time

from .config import APP_DIR, FileLock

EVENTS_FILE = APP_DIR / "evenements.jsonl"
KEEP_DAYS = 180


def record(kind: str, title: str, **data) -> None:
    """kind : « alerte », « bilan », « usb », « logiciel », « blocage »…"""
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"t": time.time(), "kind": kind, "title": title, **data}, ensure_ascii=False)
        with FileLock("journal"):
            with EVENTS_FILE.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
    except OSError:
        pass        # le journal ne doit jamais empêcher la protection de fonctionner


def read(since: float = 0.0, until: float | None = None, kind: str | None = None) -> list[dict]:
    until = until or time.time() + 1
    out = []
    try:
        with EVENTS_FILE.open(encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if since <= float(e.get("t", 0)) < until and (kind is None or e.get("kind") == kind):
                    out.append(e)
    except OSError:
        return []
    return out


def trim(keep_days: int = KEEP_DAYS) -> int:
    """Retire les événements trop anciens. Retourne le nombre d'événements retirés."""
    limit = time.time() - keep_days * 86400
    with FileLock("journal"):
        try:
            lines = EVENTS_FILE.read_text(encoding="utf-8").splitlines()
        except OSError:
            return 0
        kept = []
        for line in lines:
            try:
                if float(json.loads(line).get("t", 0)) >= limit:
                    kept.append(line)
            except (json.JSONDecodeError, ValueError):
                continue
        if len(kept) != len(lines):
            EVENTS_FILE.write_text("".join(l + "\n" for l in kept), encoding="utf-8")
        return len(lines) - len(kept)
