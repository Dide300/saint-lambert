"""Logiciels obsolètes : les mises à jour disponibles, via winget (le gestionnaire de paquets de Windows).

- winget tourne avec les droits de l'utilisateur. Quand un installateur a besoin des droits administrateur,
  Windows affiche lui-même la demande (mot de passe du compte administrateur sur un compte standard).
  Ne JAMAIS lancer winget « en tant qu'administrateur » depuis un autre compte : les logiciels installés
  pour un seul utilisateur iraient dans le profil de ce compte-là.
- winget n'a pas de sortie JSON pour cette commande : on lit son tableau. Les colonnes sont repérées
  d'après la ligne d'en-tête (quelle que soit la langue de Windows).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass

from .config import APP_DIR, read_json, write_json
from .paths import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"
LAST_FILE = APP_DIR / "software_last.json"
COMMON = ["--accept-source-agreements", "--disable-interactivity"]


@dataclass
class Package:
    name: str
    id: str
    version: str
    available: str
    source: str = ""

    @property
    def truncated(self) -> bool:
        return "…" in self.id or self.id.endswith("...")


DEMO_PACKAGES = [
    Package("Mozilla Firefox (x64 fr)", "Mozilla.Firefox.fr", "133.0.3", "134.0", "winget"),
    Package("7-Zip 24.08 (x64)", "7zip.7zip", "24.08", "24.09", "winget"),
    Package("Docker Desktop", "Docker.DockerDesktop", "4.37.1", "4.37.2", "winget"),
]


# ================================================================ lecture du tableau de winget
def _clean_lines(text: str) -> list[str]:
    # winget affiche une animation (« - \ | / ») réécrite avec \r : on ne garde que la fin de chaque ligne
    return [ln.split("\r")[-1].rstrip() for ln in text.replace("\r\n", "\n").split("\n")]


def parse_table(text: str) -> list[Package]:
    lines = _clean_lines(text)
    for i in range(1, len(lines)):
        if re.fullmatch(r"-{10,}", lines[i].strip()) and lines[i - 1].strip():
            header, start = lines[i - 1], i + 1
            break
    else:
        return []
    cols = [m.start() for m in re.finditer(r"\S+", header)]
    if len(cols) < 4:
        return []
    out = []
    for ln in lines[start:]:
        if not ln.strip() or len(ln) <= cols[3]:
            break                                   # fin du tableau (ligne vide ou phrase de conclusion)
        cells = [ln[a:b].strip() for a, b in zip(cols, cols[1:] + [None])]
        name, pid, version, available = cells[:4]
        if not pid or " " in pid or not available:
            break
        out.append(Package(name, pid, version, available, cells[4] if len(cells) > 4 else ""))
    return out


def winget_path() -> str | None:
    if not IS_WINDOWS:
        return None
    found = shutil.which("winget")
    if found:
        return found
    local = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe")
    return local if os.path.exists(local) else None


def _run(args: list[str], timeout: int) -> subprocess.CompletedProcess:
    exe = winget_path()
    if not exe:
        raise RuntimeError("winget est introuvable. Installez « Programme d'installation d'application » "
                           "depuis le Microsoft Store.")
    return subprocess.run([exe, *args], capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)


def _decode(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("cp850", errors="replace")


def list_upgrades(ignored: list[str] | None = None) -> list[Package]:
    """Logiciels qui ont une mise à jour (sans ceux que l'utilisateur a choisi d'ignorer)."""
    if DEMO:
        pkgs = list(DEMO_PACKAGES)
    else:
        try:
            p = _run(["upgrade", *COMMON], timeout=240)
        except subprocess.TimeoutExpired:
            raise RuntimeError("winget ne répond pas (délai dépassé)")
        pkgs = parse_table(_decode(p.stdout))
    ign = {i.lower() for i in ignored or []}
    pkgs = [k for k in pkgs if k.id.lower() not in ign]
    save_last(pkgs)
    return pkgs


def upgrade(pkg_id: str, name: str = "") -> tuple[bool, str]:
    """Met à jour un logiciel (installation silencieuse). Retourne (réussi, message)."""
    ok, msg = _upgrade(pkg_id)
    from . import journal
    journal.record("logiciel", name or pkg_id, id=pkg_id, ok=ok, message=msg)
    return ok, msg


def _upgrade(pkg_id: str) -> tuple[bool, str]:
    if DEMO:
        time.sleep(1)
        return True, "Mis à jour"
    try:
        p = _run(["upgrade", "--id", pkg_id, "--exact", "--silent", "--accept-package-agreements", *COMMON],
                 timeout=1800)
    except subprocess.TimeoutExpired:
        return False, "Délai dépassé (30 min)"
    if p.returncode == 0:
        return True, "Mis à jour"
    lines = [l for l in _clean_lines(_decode(p.stdout) + "\n" + _decode(p.stderr)) if l.strip()
             and not re.fullmatch(r"[\s\-\\|/█▒]+", l) and "%" not in l]
    return False, (lines[-1] if lines else f"Code {p.returncode}")[:200]


# ================================================================ dernier résultat (pour le bilan)
def save_last(pkgs: list[Package]) -> None:
    write_json(LAST_FILE, {"date": time.time(), "packages": [asdict(k) for k in pkgs]})


def load_last() -> tuple[list[Package], float] | None:
    d = read_json(LAST_FILE, None)
    if not d or "packages" not in d:
        return None
    return [Package(**k) for k in d["packages"]], float(d.get("date", 0))
