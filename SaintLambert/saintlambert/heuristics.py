"""Heuristiques rapides sur le nom et l'en-tête des fichiers, et origine (Mark-of-the-Web)."""
from __future__ import annotations

import sys
from pathlib import Path

EXECUTABLE_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".wsh", ".hta", ".ps1", ".msi", ".msp", ".lnk", ".cpl", ".jar", ".dll", ".iso", ".img",
}
DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp3", ".mp4", ".zip"}
DIRECTION_CHARS = {"‮", "‭", "‏", "‎", "⁦", "⁧", "⁨"}


def check_name(path: Path) -> list[tuple[str, str]]:
    """Retourne une liste (sévérité, message)."""
    findings = []
    name = path.name
    suffixes = [s.lower() for s in path.suffixes]
    if any(c in name for c in DIRECTION_CHARS):
        findings.append(("élevée", "Caractère d'inversion d'écriture dans le nom (extension masquée)"))
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXT and suffixes[-2] in DECOY_EXT:
        findings.append(("élevée", f"Double extension trompeuse ({suffixes[-2]}{suffixes[-1]})"))
    if "     " in name and path.suffix.lower() in EXECUTABLE_EXT:
        findings.append(("moyenne", "Espaces multiples cachant l'extension"))
    return findings


def check_header(path: Path) -> list[tuple[str, str]]:
    findings = []
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return findings
    ext = path.suffix.lower()
    if head[:2] == b"MZ" and ext not in EXECUTABLE_EXT | {".sys", ".ocx", ".efi", ".drv", ".bin", ".node", ".pyd"}:
        findings.append(("élevée", f"Programme Windows déguisé en « {ext or 'sans extension'} »"))
    return findings


def origin(path: Path) -> str:
    """Lit le flux Zone.Identifier (URL de téléchargement) sous Windows."""
    if sys.platform != "win32":
        return ""
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as f:
            data = f.read()
    except OSError:
        return ""
    for key in ("HostUrl=", "ReferrerUrl="):
        for line in data.splitlines():
            if line.startswith(key):
                return line[len(key):].strip()
    return ""
