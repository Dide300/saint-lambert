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


def cleanup_installers(max_age_s: float = 600, temp_dir: str | None = None) -> int:
    """Supprime les installateurs téléchargés lors des mises à jour précédentes (et les fichiers de résultat
    administrateur restés après un plantage). Retourne le nombre de fichiers supprimés.
    Un installateur encore en cours d'utilisation est verrouillé par Windows : il sera retiré au passage suivant."""
    tmp = Path(temp_dir or tempfile.gettempdir())
    now = time.time()
    n = 0
    for pattern in ("SaintLambert-Setup-*.exe", "saintlambert-*.json"):
        for p in tmp.glob(pattern):
            try:
                if now - p.stat().st_mtime < max_age_s:
                    continue            # tout juste téléchargé ou en cours d'utilisation
                p.unlink()
                n += 1
            except OSError:
                continue
    return n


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


# [ \t]* et non \s* : \s avalerait les lignes vides au-dessus de la règle et fausserait son numéro de ligne
_RULE_START = re.compile(r"^[ \t]*((private|global)[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.M)


def compile_tolerant(text: str, max_drops: int = 300):
    """Compile les règles ; une règle incompatible avec ce YARA (champ ou module absent) est écartée,
    au lieu de faire rejeter tout le paquet. Retourne (règles compilées, texte nettoyé, noms écartés)."""
    import yara
    dropped: list[str] = []
    for _ in range(max_drops + 1):
        try:
            return yara.compile(source=text), text, dropped
        except yara.SyntaxError as e:
            m = re.search(r"line (\d+)", str(e))
            if not m or len(dropped) >= max_drops:
                raise RuntimeError(f"Règles rejetées (ne compilent pas) : {e}")
            line_no = int(m.group(1))
            lines = text.split("\n")
            starts = [text.count("\n", 0, r.start()) for r in _RULE_START.finditer(text)]
            bounds = [(st, starts[i + 1] if i + 1 < len(starts) else len(lines)) for i, st in enumerate(starts)]
            culprit = next((b for b in bounds if b[0] <= line_no - 1 < b[1]), None)
            if culprit is None:
                raise RuntimeError(f"Règles rejetées (ne compilent pas) : {e}")
            to_drop = {culprit}
            # Champ inconnu de ce YARA : toutes les règles qui l'utilisent sont écartées d'un coup
            f = re.search(r'(?:invalid field name|undefined identifier) "([A-Za-z_][A-Za-z0-9_]*)"', str(e))
            if f:
                token = re.compile(r"\." + re.escape(f.group(1)) + r"\b")
                to_drop |= {b for b in bounds if token.search("\n".join(lines[b[0]:b[1]]))}
            removed = []
            for st, en in bounds:
                if (st, en) in to_drop:
                    m_name = _RULE_START.match(lines[st])
                    removed.append(m_name.group(3) if m_name else f"ligne {st + 1}")
            drop_lines = set()
            for st, en in to_drop:
                drop_lines.update(range(st, en))
            dropped.extend(removed)
            text = "\n".join(l for i, l in enumerate(lines) if i not in drop_lines)
    raise RuntimeError("Trop de règles incompatibles")


def install_rules(rules_text: bytes, version: str) -> int:
    """Compile les règles à l'essai EN MÉMOIRE (en écartant les règles incompatibles), puis les
    enregistre brouillées. Retourne le nombre de règles."""
    from .quarantine import scramble
    compiled, cleaned, dropped = compile_tolerant(rules_text.decode("utf-8", errors="replace"))
    count = sum(1 for _ in compiled)
    if count == 0:
        raise RuntimeError("Règles rejetées : aucune règle valide dans le paquet")
    COMMUNITY_RULES_DIR.mkdir(parents=True, exist_ok=True)
    tmp = RULES_FILE.with_suffix(".tmp")
    tmp.write_bytes(scramble(cleaned.encode("utf-8")))
    os.replace(tmp, RULES_FILE)
    LEGACY_RULES_FILE.unlink(missing_ok=True)
    _save_state(rules={"version": version, "updated": time.time(), "count": count, "dropped": dropped[:50],
                       "dropped_count": len(dropped)})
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
    n_drop = rules_info().get("dropped_count", 0)
    extra = f", {n_drop} incompatible(s) écartée(s)" if n_drop else ""
    return f"Règles communautaires mises à jour : {count} règles (version {version}{extra})"
