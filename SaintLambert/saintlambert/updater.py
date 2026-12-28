"""Mises à jour : application (publications GitHub de votre dépôt) et règles YARA communautaires.

- Application : la dernière publication du dépôt est comparée à la version installée.
  L'installateur est téléchargé, son empreinte SHA-256 vérifiée, puis lancé en mode silencieux
  (une demande administrateur). Saint-Lambert redémarre tout seul après la mise à jour.
- Règles YARA-Forge (sélection « core », peu de faux positifs) : téléchargées chaque semaine,
  compilées à l'essai, et appliquées seulement si elles se chargent sans erreur.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

import requests

from . import __version__, build_info
from .config import APP_DIR, COMMUNITY_RULES_DIR, read_json, write_json
from .paths import FROZEN

API = "https://api.github.com/repos/{repo}/releases/latest"
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": f"SaintLambert/{__version__}"}
STATE_FILE = APP_DIR / "updates.json"
YARA_FORGE_REPO = "YARAHQ/yara-forge"
# Stockées BROUILLÉES : un fichier de règles YARA contient des extraits de vrais logiciels malveillants
# (c'est ce qu'il recherche) et Microsoft Defender le mettait en quarantaine.
RULES_FILE = COMMUNITY_RULES_DIR / "yara-forge-core.slr"
LEGACY_RULES_FILE = COMMUNITY_RULES_DIR / "yara-forge-core.yar"
RULES_MAX_AGE = 7 * 24 * 3600


def version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4]) or (0,)


def update_repo(cfg: dict) -> str:
    return (cfg.get("update_repo") or build_info.UPDATE_REPO or "").strip().strip("/")


def _state() -> dict:
    return read_json(STATE_FILE, {}) or {}


def _save_state(**kw) -> None:
    s = _state()
    s.update(kw)
    write_json(STATE_FILE, s)


def _latest(repo: str) -> dict:
    r = requests.get(API.format(repo=repo), headers=HEADERS, timeout=20)
    if r.status_code == 404:
        raise RuntimeError(f"Aucune version publiée trouvée pour {repo}")
    r.raise_for_status()
    return r.json()


# ================================================================ application
@dataclass
class AppUpdate:
    version: str
    installer_url: str
    sha256_url: str
    page_url: str
    notes: str


def check_app(cfg: dict) -> AppUpdate | None:
    """Retourne la mise à jour disponible, ou None si l'application est à jour."""
    repo = update_repo(cfg)
    if not repo:
        raise RuntimeError("Aucun dépôt GitHub configuré pour les mises à jour")
    rel = _latest(repo)
    version = str(rel.get("tag_name", "")).lstrip("vV")
    _save_state(app_checked=time.time())
    if version_tuple(version) <= version_tuple(__version__):
        return None
    exe = next((a for a in rel.get("assets", []) if re.match(r"SaintLambert-Setup-.*\.exe$", a.get("name", ""))), None)
    if not exe:
        raise RuntimeError(f"La version {version} ne contient pas d'installateur")
    sha = next((a for a in rel.get("assets", []) if a.get("name") == exe["name"] + ".sha256"), None)
    return AppUpdate(version, exe["browser_download_url"], sha["browser_download_url"] if sha else "",
                     rel.get("html_url", ""), (rel.get("body") or "")[:1500])


def download_installer(upd: AppUpdate, progress=None) -> Path:
    dest = Path(tempfile.gettempdir()) / f"SaintLambert-Setup-{upd.version}.exe"
    h = hashlib.sha256()
    with requests.get(upd.installer_url, headers={"User-Agent": HEADERS["User-Agent"]}, stream=True, timeout=60) as r:
        r.raise_for_status()
        total = int(r.headers.get("Content-Length", 0))
        done = 0
        with open(dest, "wb") as f:
            for chunk in r.iter_content(1 << 16):
                f.write(chunk)
                h.update(chunk)
                done += len(chunk)
                if progress and total:
                    progress(done, total)
    if upd.sha256_url:
        expected = requests.get(upd.sha256_url, headers={"User-Agent": HEADERS["User-Agent"]}, timeout=20).text.split()[0].lower()
        if expected != h.hexdigest():
            dest.unlink(missing_ok=True)
            raise RuntimeError("L'empreinte de l'installateur ne correspond pas : téléchargement rejeté")
    return dest


def install(installer: Path) -> None:
    """Lance l'installateur en mode silencieux (demande administrateur)."""
    if not FROZEN:
        raise RuntimeError("Version développeur : mettez à jour avec install.ps1")
    # Lancé SANS « runas » : l'installateur demande lui-même les droits administrateur, et peut ainsi
    # relancer Saint-Lambert ensuite avec les droits normaux de l'utilisateur (et non en administrateur).
    os.startfile(str(installer), "open", "/SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS")  # type: ignore[attr-defined]


def app_check_due(hours: int = 24) -> bool:
    return time.time() - float(_state().get("app_checked", 0)) > hours * 3600


# ================================================================ règles YARA communautaires
def rules_info() -> dict:
    return _state().get("rules", {})


def rules_due() -> bool:
    return not RULES_FILE.exists() or time.time() - float(rules_info().get("updated", 0)) > RULES_MAX_AGE


def _extract_rules(blob: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        names = [n for n in z.namelist() if n.lower().endswith((".yar", ".yara"))]
        if not names:
            raise RuntimeError("Archive de règles vide")
        names.sort(key=lambda n: z.getinfo(n).file_size, reverse=True)   # le fichier principal
        return z.read(names[0])


def install_rules(rules_text: bytes, version: str) -> int:
    """Compile les règles à l'essai EN MÉMOIRE, puis les enregistre brouillées. Retourne le nombre de règles."""
    import yara
    from .quarantine import scramble
    try:
        compiled = yara.compile(source=rules_text.decode("utf-8", errors="replace"))
    except yara.Error as e:
        raise RuntimeError(f"Règles rejetées (ne compilent pas) : {e}")
    count = sum(1 for _ in compiled)
    COMMUNITY_RULES_DIR.mkdir(parents=True, exist_ok=True)
    tmp = RULES_FILE.with_suffix(".tmp")
    tmp.write_bytes(scramble(rules_text))
    os.replace(tmp, RULES_FILE)
    LEGACY_RULES_FILE.unlink(missing_ok=True)
    _save_state(rules={"version": version, "updated": time.time(), "count": count})
    return count


def update_rules(force: bool = False) -> str:
    if not force and not rules_due():
        info = rules_info()
        return f"Règles communautaires à jour ({info.get('count', '?')} règles, version {info.get('version', '?')})"
    rel = _latest(YARA_FORGE_REPO)
    asset = next((a for a in rel.get("assets", [])
                  if "core" in a.get("name", "").lower() and a.get("name", "").lower().endswith(".zip")), None)
    if not asset:
        raise RuntimeError("Paquet de règles « core » introuvable dans la dernière publication YARA-Forge")
    r = requests.get(asset["browser_download_url"], headers={"User-Agent": HEADERS["User-Agent"]}, timeout=120)
    r.raise_for_status()
    version = str(rel.get("tag_name", ""))
    count = install_rules(_extract_rules(r.content), version)
    return f"Règles communautaires mises à jour : {count} règles (version {version})"
