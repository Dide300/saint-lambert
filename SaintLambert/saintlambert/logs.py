"""Journal texte tournant + historique des rapports au format JSON Lines."""
from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler

from .config import APP_DIR

LOG_FILE = APP_DIR / "saint-lambert.log"
REPORTS_FILE = APP_DIR / "rapports.jsonl"


def setup() -> logging.Logger:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("saintlambert")
    if not log.handlers:
        log.setLevel(logging.INFO)
        h = RotatingFileHandler(LOG_FILE, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
        log.addHandler(h)
    return log


def trim_reports(keep: int = 5000) -> int:
    """Garde les `keep` analyses les plus récentes de l'historique. Retourne le nombre de lignes retirées."""
    try:
        lines = REPORTS_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    if len(lines) <= keep:
        return 0
    REPORTS_FILE.write_text("".join(l + "\n" for l in lines[-keep:]), encoding="utf-8")
    return len(lines) - keep


def save_report(report_dict: dict) -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    with REPORTS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(report_dict, ensure_ascii=False) + "\n")
