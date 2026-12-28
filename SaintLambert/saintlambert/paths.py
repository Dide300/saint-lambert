"""Emplacements des fichiers, en mode développement (venv) comme en mode installé (EXE)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))
IS_WINDOWS = sys.platform == "win32"

if FROZEN:
    # PyInstaller « onedir » : les données sont dans _internal (sys._MEIPASS)
    INSTALL_DIR = Path(sys.executable).resolve().parent
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", INSTALL_DIR))
    DEFENDER_SCRIPT = INSTALL_DIR / "Defender" / "Defender-Epure.ps1"
else:
    BUNDLE_DIR = Path(__file__).resolve().parent.parent          # dossier SaintLambert/
    INSTALL_DIR = BUNDLE_DIR
    DEFENDER_SCRIPT = BUNDLE_DIR.parent / "Defender" / "Defender-Epure.ps1"

BUILTIN_RULES_DIR = BUNDLE_DIR / "rules"
ICON_FILE = BUNDLE_DIR / "assets" / "saintlambert.ico"
LAUNCHER = BUNDLE_DIR / "SaintLambert.pyw"


def gui_command(*args: str) -> list[str]:
    """Commande qui lance l'application graphique (barre des tâches, réglages, analyse)."""
    if FROZEN:
        return [str(INSTALL_DIR / "SaintLambert.exe"), *args]
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe")
    return [str(pyw if pyw.exists() else py), str(LAUNCHER), *args]


def command_line(cmd: list[str]) -> str:
    return subprocess.list2cmdline(cmd)


def launch(*args: str) -> None:
    """Lance une autre fenêtre de l'application dans un processus séparé."""
    flags = 0x00000008 if IS_WINDOWS else 0  # DETACHED_PROCESS
    subprocess.Popen(gui_command(*args), cwd=str(INSTALL_DIR), creationflags=flags, close_fds=True)
