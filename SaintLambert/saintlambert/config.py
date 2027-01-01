"""Configuration persistante (%APPDATA%\\SaintLambert\\config.json).

Modifiée par la fenêtre de réglages ; la barre des tâches la relit automatiquement.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .paths import BUILTIN_RULES_DIR

APP_DIR = Path(os.environ.get("APPDATA") or (Path.home() / ".config")) / "SaintLambert"
CONFIG_FILE = APP_DIR / "config.json"
USER_RULES_DIR = APP_DIR / "rules"
COMMUNITY_RULES_DIR = APP_DIR / "rules_community"


def _downloads() -> str:
    return str(Path.home() / "Downloads")


DEFAULTS: dict = {
    # Clé gratuite : https://auth.abuse.ch/ (connexion, puis « Optional: Auth-Key »)
    "malwarebazaar_auth_key": "",
    "malwarebazaar_enabled": True,
    "yara_enabled": True,
    # Vos règles personnelles ; les règles de base livrées sont toujours chargées en plus
    "yara_rules_dir": str(USER_RULES_DIR),
    "yara_max_file_mb": 100,
    "watch_enabled": True,
    "watch_folders": [_downloads()],
    # Defender analyse déjà en temps réel ; activer pour une analyse explicite en plus
    "defender_scan_on_download": False,
    # Notifier aussi les fichiers propres (par défaut : silence si rien à signaler)
    "notify_clean": False,
    "hash_max_file_mb": 2048,
    # --- 1.2 : quarantaine, démarrage, mises à jour
    "auto_quarantine": False,          # True : les fichiers dangereux sont isolés sans demander
    "allowlist_sha256": [],            # fichiers que vous avez autorisés (plus jamais signalés)
    "persistence_watch": True,         # surveiller les programmes qui s'ajoutent au démarrage
    "persistence_interval_min": 5,
    "community_rules": True,           # règles YARA-Forge (sélection « core »), mises à jour chaque semaine
    "community_min_score": 60,         # en dessous de ce score, une règle communautaire est ignorée
    "auto_update_check": True,         # vérifier chaque jour si une nouvelle version est publiée
    "update_repo": "",                 # dépôt GitHub « propriétaire/nom » (renseigné automatiquement par la version publiée)
    # --- 1.3 : caméra et micro
    "privacy_watch": True,             # alerte quand un programme allume la caméra ou le micro
    "privacy_notify_all": False,       # prévenir aussi pour les programmes autorisés
    "privacy_allowed": [],             # « webcam|programme » / « microphone|programme » autorisés
    # --- 1.5 : bilan de sécurité
    "posture_watch": True,             # refaire le bilan toutes les 6 h et alerter si un point se dégrade
    "posture_interval_h": 6,
    # --- 1.6 : clés USB et logiciels obsolètes
    "usb_watch": True,                 # analyser automatiquement les clés USB et disques externes branchés
    "usb_defender_scan": True,         # + analyse Defender de toute la clé
    "usb_notify_clean": True,          # prévenir aussi quand la clé est saine
    "software_check": True,            # chercher chaque jour les logiciels à mettre à jour (winget)
    "software_ignored": [],            # identifiants winget à ne plus proposer
    # --- 1.7 : réseau et liens
    "network_watch": True,             # alerte quand un nouveau programme se connecte à Internet
    "network_only_unsigned": True,     # … seulement s'il n'est pas signé numériquement
    "network_threat_lists": True,      # comparer les connexions aux serveurs malveillants connus (abuse.ch)
    "network_ignored_ips": [],         # adresses signalées que vous avez choisi d'ignorer
    "urlhaus_enabled": True,           # vérifier le lien d'origine des téléchargements (URLhaus)
    # --- 1.9 : anti-intrusion
    "clipguard": True,                 # garde ClickFix : commande dangereuse copiée dans le presse-papiers
    "rmm_watch": True,                 # alerte quand un outil de prise en main à distance démarre
    "rmm_allowed": [],                 # outils autorisés (nom lisible, ex. « TeamViewer »)
    "defender_watch": True,            # exclusions ajoutées, protections coupées, détections de Defender
    "drivers_ack": {},
    "backup_repo_id": "",              # identifiant du dépôt de sauvegarde (sur le disque externe)
    "backup_sources": [],              # vide = Documents, Images, Bureau
    "backup_excludes": ["node_modules", "__pycache__", ".venv", "venv", ".tox", ".cache", ".pytest_cache",
                        "Thumbs.db", "desktop.ini", "~$*", "*.tmp", "*.part", "*.crdownload"],
    "backup_auto": True,               # sauvegarde au branchement du disque
    "backup_interval_h": 20,           # … si la dernière a plus de 20 heures
    "backup_reminder_days": 7,         # rappel si aucune sauvegarde depuis 7 jours (0 = jamais)
    "backup_keep": {"daily": 14, "weekly": 8, "monthly": 12},                 # versions confirmées « dernière version » (BIOS, pilotes graphiques)
    # --- 1.8 : rapport hebdomadaire
    "weekly_report": True,             # un rapport chaque semaine
    "report_weekday": 0,               # 0 = lundi … 6 = dimanche
    "report_hour": 9,
    "report_auto_open": True,          # l'ouvrir dans le navigateur dès qu'il est prêt
}


def _same_dir(a: str, b: Path) -> bool:
    try:
        return Path(a).resolve() == b.resolve()
    except OSError:
        return False


def load() -> dict:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    USER_RULES_DIR.mkdir(parents=True, exist_ok=True)
    cfg = dict(DEFAULTS)
    changed = not CONFIG_FILE.exists()
    if not changed:
        try:
            cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass
    # Migration v1.0 : le dossier de règles pointait vers les règles livrées
    if _same_dir(cfg.get("yara_rules_dir", ""), BUILTIN_RULES_DIR) or not cfg.get("yara_rules_dir"):
        cfg["yara_rules_dir"] = str(USER_RULES_DIR)
        changed = True
    if changed:
        save(cfg)
    return cfg


def save(cfg: dict) -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, CONFIG_FILE)   # écriture atomique : la barre des tâches ne lit jamais un fichier à moitié écrit


def read_json(path: Path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, data) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


class FileLock:
    """Verrou simple entre processus (barre des tâches / fenêtres) basé sur un fichier exclusif."""

    def __init__(self, name: str, timeout: float = 10.0):
        self.path = APP_DIR / f".{name}.lock"
        self.timeout = timeout
        self.fd = None

    def __enter__(self):
        import time
        APP_DIR.mkdir(parents=True, exist_ok=True)
        deadline = time.time() + self.timeout
        while True:
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                return self
            except FileExistsError:
                try:  # verrou abandonné (processus tué) : on le récupère après 30 s
                    if time.time() - self.path.stat().st_mtime > 30:
                        self.path.unlink(missing_ok=True)
                        continue
                except OSError:
                    pass
                if time.time() > deadline:
                    raise TimeoutError(f"Verrou {self.path.name} occupé")
                time.sleep(0.05)

    def __exit__(self, *exc):
        if self.fd is not None:
            os.close(self.fd)
        self.path.unlink(missing_ok=True)


def update(fn) -> dict:
    """Lit, modifie (fn(cfg)) et réenregistre la configuration sous verrou."""
    with FileLock("config"):
        cfg = load()
        fn(cfg)
        save(cfg)
        return cfg


def mtime() -> float:
    try:
        return CONFIG_FILE.stat().st_mtime
    except OSError:
        return 0.0
