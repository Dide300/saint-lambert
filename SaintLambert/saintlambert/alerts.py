"""Alertes en attente de décision (un fichier JSON par alerte, sans conflit entre processus).

La barre des tâches crée les alertes ; la fenêtre d'alertes les résout (quarantaine, autoriser,
désactiver…). Le bouclier reste rouge tant qu'une alerte attend.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

from .config import APP_DIR, read_json, write_json

ALERTS_DIR = APP_DIR / "alerts"


def _id_for(key: str) -> str:
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def add(kind: str, title: str, message: str, key: str, data: dict) -> bool:
    """Crée une alerte. kind = « file » ou « startup ». Retourne False si elle existe déjà."""
    ALERTS_DIR.mkdir(parents=True, exist_ok=True)
    aid = _id_for(f"{kind}|{key}")
    path = ALERTS_DIR / f"{aid}.json"
    if path.exists():
        return False
    write_json(path, {"id": aid, "kind": kind, "title": title, "message": message, "key": key,
                      "date": time.strftime("%Y-%m-%d %H:%M:%S"), "data": data})
    from . import journal
    extra = {}
    if kind == "file":
        extra = {"verdict": data.get("verdict", ""), "path": data.get("path", "")}
    elif kind == "network":
        extra = {"reason": data.get("reason", ""), "exe": data.get("exe", ""), "signed": data.get("signed", False)}
    elif kind == "clipboard":
        extra = {"reason": data.get("reason", ""), "executed": bool(data.get("executed"))}
    elif kind == "rmm":
        extra = {"tool": data.get("tool", "")}
    elif kind == "defender":
        extra = {"defender_kind": data.get("kind", ""), "name": data.get("name", ""), "path": data.get("path", "")}
    elif kind == "posture":
        extra = {"check": data.get("check", {}).get("id", ""), "status": data.get("check", {}).get("status", "")}
    journal.record("alerte", title, alert_kind=kind, message=message[:300], **extra)
    return True


def pending() -> list[dict]:
    if not ALERTS_DIR.is_dir():
        return []
    items = [read_json(p, None) for p in ALERTS_DIR.glob("*.json")]
    return sorted((i for i in items if i), key=lambda a: a.get("date", ""))


def count() -> int:
    return len(list(ALERTS_DIR.glob("*.json"))) if ALERTS_DIR.is_dir() else 0


def resolve(aid: str) -> None:
    (ALERTS_DIR / f"{aid}.json").unlink(missing_ok=True)


def clear() -> None:
    for p in ALERTS_DIR.glob("*.json") if ALERTS_DIR.is_dir() else []:
        p.unlink(missing_ok=True)


def signature() -> tuple:
    """Petite empreinte de l'état (pour savoir si la liste a changé sans tout relire)."""
    if not ALERTS_DIR.is_dir():
        return ()
    return tuple(sorted(p.name for p in ALERTS_DIR.glob("*.json")))


def path_of(aid: str) -> Path:
    return ALERTS_DIR / f"{aid}.json"
