"""Analyse automatique des clés USB et disques externes, dès leur branchement.

- Détection : une nouvelle lettre de lecteur amovible (clé USB, carte SD) ou fixe (disque USB) qui apparaît
  pendant que Saint-Lambert tourne. Les lecteurs déjà présents au démarrage ne sont pas analysés.
- Recherche des pièges classiques des vers USB : autorun.inf, raccourcis qui lancent cmd/PowerShell/
  rundll32 (souvent à côté d'un dossier caché qui contient les vrais fichiers).
- Les programmes et scripts de la clé passent par l'analyseur habituel (heuristiques, MalwareBazaar, YARA).
- Puis une analyse Defender de toute la clé (option ; Defender isole lui-même ce qu'il trouve).
Rien n'est lancé depuis la clé : Saint-Lambert lit seulement les fichiers.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .paths import IS_WINDOWS

DRIVE_REMOVABLE, DRIVE_FIXED = 2, 3

# Fichiers capables d'exécuter quelque chose : ceux-là passent par l'analyseur
RISKY_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
             ".ps1", ".psm1", ".hta", ".lnk", ".dll", ".cpl", ".msi", ".msp", ".jar", ".reg", ".inf", ".sys",
             ".docm", ".xlsm", ".pptm", ".iso", ".img", ".vhd", ".vhdx", ".zip", ".rar", ".7z"}
LAUNCHERS = ("cmd.exe", "powershell", "pwsh", "rundll32", "wscript", "cscript", "mshta", "regsvr32",
             "certutil", "bitsadmin", "msiexec", "conhost")
SKIP_DIRS = {"system volume information", "$recycle.bin", "recycler"}


@dataclass
class Inspection:
    root: str
    files_seen: int = 0
    risky: list[Path] = field(default_factory=list)
    findings: list[tuple[str, str, str]] = field(default_factory=list)   # (chemin, gravité, détail)
    truncated: bool = False


# ================================================================ lecteurs
def drives() -> dict[str, int]:
    """Lettres de lecteur présentes → type Windows (2 = amovible, 3 = fixe, 4 = réseau, 5 = CD…)."""
    if not IS_WINDOWS:
        return {}
    import ctypes
    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    out = {}
    for i in range(26):
        if mask & (1 << i):
            letter = chr(65 + i)
            out[letter] = int(k32.GetDriveTypeW(f"{letter}:\\"))
    return out


def volume_label(letter: str) -> str:
    if not IS_WINDOWS:
        return ""
    import ctypes
    buf = ctypes.create_unicode_buffer(261)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(f"{letter}:\\", buf, 261, None, None, None, None, 0)
    return buf.value if ok else ""


class DriveWatcher:
    """Signale les lecteurs qui apparaissent. Un lecteur retiré puis rebranché est signalé à nouveau."""

    def __init__(self, initial: dict[str, int] | None = None, types=(DRIVE_REMOVABLE, DRIVE_FIXED)):
        self.types = types
        self.known = set((drives() if initial is None else initial).keys())

    def poll(self, current: dict[str, int] | None = None) -> list[str]:
        current = drives() if current is None else current
        new = [l for l, t in sorted(current.items()) if l not in self.known and t in self.types and l != "C"]
        self.known = set(current.keys())
        return new


# ================================================================ inspection
def _hidden(p: Path) -> bool:
    try:
        attrs = getattr(os.stat(p), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attrs & (stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM)) if attrs else p.name.startswith(".")


def lnk_launcher(p: Path, max_bytes: int = 65536) -> str:
    """Programme lancé par un raccourci, s'il fait partie des lanceurs détournés par les vers USB."""
    try:
        data = p.read_bytes()[:max_bytes]
    except OSError:
        return ""
    text = (data.decode("utf-16-le", errors="ignore") + " " + data.decode("latin-1", errors="ignore")).lower()
    for name in LAUNCHERS:
        if name in text:
            return name
    return ""


def _autorun_finding(p: Path) -> tuple[str, str]:
    try:
        text = p.read_text(encoding="latin-1", errors="ignore").lower()
    except OSError:
        text = ""
    if re.search(r"^\s*(open|shellexecute|shell\\[^=]*\\command)\s*=", text, re.M):
        return "élevée", "autorun.inf qui lance un programme : technique classique des virus USB"
    return "moyenne", "autorun.inf présent (ignoré par Windows récent, mais souvent laissé par un virus)"


def inspect(root: str | Path, max_depth: int = 4, max_files: int = 50000, max_risky: int = 300) -> Inspection:
    root = Path(root)
    res = Inspection(str(root))
    lnk_at_root, hidden_dirs = [], []
    stack = [(root, 0)]
    while stack:
        folder, depth = stack.pop()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for e in entries:
            p = Path(e.path)
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if p.name.lower() in SKIP_DIRS:
                    continue
                if depth == 0 and _hidden(p):
                    hidden_dirs.append(p)
                if depth < max_depth:
                    stack.append((p, depth + 1))
                continue
            res.files_seen += 1
            if res.files_seen > max_files:
                res.truncated = True
                stack.clear()
                break
            name = p.name.lower()
            if depth == 0 and name == "autorun.inf":
                sev, msg = _autorun_finding(p)
                res.findings.append((str(p), sev, msg))
            ext = p.suffix.lower()
            if ext == ".lnk":
                launcher = lnk_launcher(p)
                if launcher:
                    res.findings.append((str(p), "élevée", f"Raccourci qui lance {launcher} : technique des vers USB "
                                                           "(le raccourci imite un dossier ou un document)"))
                if depth == 0:
                    lnk_at_root.append(p)
            if ext in RISKY_EXT:
                if len(res.risky) < max_risky:
                    res.risky.append(p)
                else:
                    res.truncated = True
    if hidden_dirs and lnk_at_root:
        flagged = {f[0] for f in res.findings}
        for lnk in lnk_at_root:
            if str(lnk) not in flagged:
                res.findings.append((str(lnk), "moyenne", "Raccourci à la racine à côté d'un dossier caché "
                                                          f"({hidden_dirs[0].name}) : vérifiez avant d'ouvrir"))
    return res
