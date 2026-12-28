"""Démarrage avec Windows (clé Run de l'utilisateur) et entrée « Envoyer vers »."""
from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

from .paths import ICON_FILE, INSTALL_DIR, IS_WINDOWS, command_line, gui_command

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "Saint-Lambert"
CREATE_NO_WINDOW = 0x08000000


def _appdata() -> Path:
    return Path(os.environ.get("APPDATA", Path.home()))


def _legacy_startup_link() -> Path:
    """Raccourci créé par l'ancien install.ps1 (version 1.0)."""
    return _appdata() / "Microsoft/Windows/Start Menu/Programs/Startup/Saint-Lambert.lnk"


def sendto_link() -> Path:
    return _appdata() / "Microsoft/Windows/SendTo/Saint-Lambert - analyser.lnk"


# ---------------------------------------------------------------- démarrage automatique
def autostart_enabled() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, RUN_VALUE)
            return True
    except OSError:
        return _legacy_startup_link().exists()


def set_autostart(on: bool) -> None:
    if not IS_WINDOWS:
        return
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        if on:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, command_line(gui_command()))
        else:
            try:
                winreg.DeleteValue(k, RUN_VALUE)
            except OSError:
                pass
    _legacy_startup_link().unlink(missing_ok=True)  # évite un double démarrage


# ---------------------------------------------------------------- Envoyer vers
def sendto_enabled() -> bool:
    return sendto_link().exists()


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def set_sendto(on: bool) -> None:
    link = sendto_link()
    if not on:
        link.unlink(missing_ok=True)
        return
    if not IS_WINDOWS:
        return
    cmd = gui_command("scan-gui")
    icon = str(ICON_FILE) if ICON_FILE.exists() else r"%SystemRoot%\System32\shell32.dll,77"
    script = (
        f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut({_ps_quote(str(link))});"
        f"$s.TargetPath = {_ps_quote(cmd[0])};"
        f"$s.Arguments = {_ps_quote(command_line(cmd[1:]))};"
        f"$s.WorkingDirectory = {_ps_quote(str(INSTALL_DIR))};"
        f"$s.IconLocation = {_ps_quote(icon)};"
        f"$s.Description = 'Analyser avec Saint-Lambert';"
        "$s.Save()"
    )
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                   check=True, capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=60)
