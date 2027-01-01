"""Constantes et petites fonctions partagées par toutes les pages de la fenêtre de réglages."""
from __future__ import annotations

import os
import subprocess

from .. import APP_NAME, defender_control as dc
from ..paths import IS_WINDOWS
from ..widgets import AMBER, GREEN, OFF_GREY, RED

WINDOW_TITLE = f"{APP_NAME} — Réglages"
ABUSE_AUTH_URL = "https://auth.abuse.ch/"
LEVELS = [(dc.OFF, "Désactivé", OFF_GREY), (dc.AUDIT, "Audit", AMBER), (dc.ON, "Activé", GREEN)]
LEVEL_NAME = {dc.OFF: "Désactivé", dc.AUDIT: "Audit", dc.ON: "Activé", 6: "Avertir"}
VERDICT_COLORS = {"propre": GREEN, "suspect": AMBER, "malveillant": RED}

PAGES = [
    ("posture", "Bilan de sécurité"),
    ("backup", "Sauvegarde"),
    ("sl", "Saint-Lambert"),
    ("defender", "Defender"),
    ("asr", "Règles ASR"),
    ("lists", "Exclusions"),
    ("startup", "Démarrage"),
    ("privacy", "Caméra et micro"),
    ("network", "Navigation"),
    ("netwatch", "Réseau"),
    ("software", "Logiciels"),
    ("quarantine", "Quarantaine"),
    ("history", "Historique"),
    ("about", "À propos"),
]


def open_path(p) -> None:
    p = str(p)
    if IS_WINDOWS:
        os.startfile(p)  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["xdg-open", p])
