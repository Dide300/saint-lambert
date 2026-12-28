"""Caméra et micro : qui les utilise, quand, et comment les couper.

Source : le journal d'accès tenu par Windows lui-même (CapabilityAccessManager\\ConsentStore),
le même qui alimente l'icône « caméra utilisée » de la barre des tâches. Lecture du registre
toutes les quelques secondes : aucun pilote, aucune charge.

Couper :
- Caméra : le périphérique est désactivé (une demande administrateur) ; plus aucun programme ne la voit.
- Micro : l'accès est refusé à toutes les applications et programmes de bureau (sans droits particuliers).
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import PureWindowsPath

from .paths import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"
STORE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
DEVICES = {"webcam": "caméra", "microphone": "micro"}


@dataclass
class Usage:
    device: str          # « webcam » ou « microphone »
    app_id: str          # nom du paquet ou chemin du programme (avec \\)
    desktop: bool        # programme de bureau classique (chemin connu)
    last_start: float    # horodatage Unix, 0 si jamais
    last_stop: float
    in_use: bool

    @property
    def key(self) -> str:
        return f"{self.device}|{self.app_id.lower()}"

    @property
    def name(self) -> str:
        if self.desktop:
            return PureWindowsPath(self.app_id).name
        return self.app_id.split("_")[0]          # Microsoft.WindowsCamera_8wekyb3d8bbwe -> Microsoft.WindowsCamera

    @property
    def device_label(self) -> str:
        return DEVICES.get(self.device, self.device)


def _filetime(v) -> float:
    try:
        v = int(v)
    except (TypeError, ValueError):
        return 0.0
    if v <= 0:
        return 0.0
    return (v - 116444736000000000) / 10_000_000   # FILETIME (100 ns depuis 1601) -> Unix


# ================================================================ lecture du journal Windows
def _read_key(hive, path: str):
    import winreg
    try:
        return winreg.OpenKey(hive, path)
    except OSError:
        return None


def _values(key) -> dict:
    import winreg
    out, i = {}, 0
    while True:
        try:
            name, val, _ = winreg.EnumValue(key, i)
        except OSError:
            return out
        out[name] = val
        i += 1


def _subkeys(key) -> list[str]:
    import winreg
    out, i = [], 0
    while True:
        try:
            out.append(winreg.EnumKey(key, i))
        except OSError:
            return out
        i += 1


def _scan_device(device: str) -> list[Usage]:
    import winreg
    seen: dict[str, Usage] = {}
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        root = _read_key(hive, f"{STORE}\\{device}")
        if root is None:
            continue
        with root:
            for sub in _subkeys(root):
                if sub == "NonPackaged":
                    np_key = _read_key(hive, f"{STORE}\\{device}\\NonPackaged")
                    if np_key is None:
                        continue
                    with np_key:
                        for app in _subkeys(np_key):
                            k = _read_key(hive, f"{STORE}\\{device}\\NonPackaged\\{app}")
                            if k is None:
                                continue
                            with k:
                                v = _values(k)
                            _add(seen, Usage(device, app.replace("#", "\\"), True,
                                             _filetime(v.get("LastUsedTimeStart")), _filetime(v.get("LastUsedTimeStop")),
                                             False))
                else:
                    k = _read_key(hive, f"{STORE}\\{device}\\{sub}")
                    if k is None:
                        continue
                    with k:
                        v = _values(k)
                    _add(seen, Usage(device, sub, False, _filetime(v.get("LastUsedTimeStart")),
                                     _filetime(v.get("LastUsedTimeStop")), False))
    return list(seen.values())


def _add(seen: dict, u: Usage) -> None:
    if not u.last_start:
        return
    u.in_use = u.last_stop == 0 or u.last_stop < u.last_start
    prev = seen.get(u.key)
    if prev is None or u.last_start > prev.last_start:
        seen[u.key] = u


def _demo_usages() -> list[Usage]:
    now = time.time()
    return [
        Usage("microphone", r"C:\Users\Serge\AppData\Local\Discord\app-1.0.9200\Discord.exe", True, now - 3600, now - 3000, False),
        Usage("webcam", r"C:\Users\Serge\AppData\Local\Temp\svchost32.exe", True, now - 30, 0, True),
        Usage("microphone", "MicrosoftTeams_8wekyb3d8bbwe", False, now - 86400, now - 82000, False),
    ]


def usages() -> list[Usage]:
    """Toutes les utilisations connues de la caméra et du micro, la plus récente en premier."""
    if DEMO:
        return _demo_usages()
    if not IS_WINDOWS:
        return []
    out = []
    for dev in DEVICES:
        try:
            out += _scan_device(dev)
        except OSError:
            continue
    return sorted(out, key=lambda u: u.last_start, reverse=True)


class Watcher:
    """Détecte chaque nouvel allumage (comparaison avec le passage précédent)."""

    def __init__(self, reader=usages):
        self.reader = reader
        self.last: dict[str, float] | None = None

    def poll(self) -> list[Usage]:
        current = self.reader()
        started = []
        if self.last is None:                          # premier passage : seulement ce qui tourne maintenant
            started = [u for u in current if u.in_use]
        else:
            for u in current:
                if u.last_start > self.last.get(u.key, 0):
                    started.append(u)
        self.last = {u.key: u.last_start for u in current}
        return started


# ================================================================ autorisations Windows (sans droits)
def consent(device: str) -> dict:
    """État des interrupteurs Windows « applications » et « programmes de bureau » (Allow / Deny)."""
    if DEMO:
        return {"apps": "Allow", "desktop": "Allow"}
    if not IS_WINDOWS:
        return {"apps": "", "desktop": ""}
    import winreg
    res = {}
    for label, path in (("apps", f"{STORE}\\{device}"), ("desktop", f"{STORE}\\{device}\\NonPackaged")):
        k = _read_key(winreg.HKEY_CURRENT_USER, path)
        if k is None:
            res[label] = "Allow"
            continue
        with k:
            res[label] = str(_values(k).get("Value", "Allow"))
    return res


def set_consent(device: str, allow: bool) -> None:
    """Autorise ou refuse le périphérique pour toutes les applications ET tous les programmes de bureau."""
    if DEMO or not IS_WINDOWS:
        return
    import winreg
    v = "Allow" if allow else "Deny"
    for path in (f"{STORE}\\{device}", f"{STORE}\\{device}\\NonPackaged"):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
            winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, v)


# ================================================================ périphérique caméra (administrateur pour modifier)
_PS_CAMERAS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
@(Get-PnpDevice -Class Camera, Image -PresentOnly -ErrorAction SilentlyContinue |
  ForEach-Object { [pscustomobject]@{ Name = [string]$_.FriendlyName; Status = [string]$_.Status; Id = [string]$_.InstanceId } }) |
  ConvertTo-Json -Compress
"""


def cameras() -> list[dict]:
    """Webcams présentes : [{Name, Status ('OK' = activée), Id}]."""
    if DEMO:
        return [{"Name": "USB2.0 HD UVC WebCam", "Status": "OK", "Id": "USB\\VID_13D3"}]
    if not IS_WINDOWS:
        return []
    enc = base64.b64encode(_PS_CAMERAS.encode("utf-16-le")).decode()
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                           capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        d = json.loads(p.stdout.decode("utf-8", errors="replace") or "[]")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return []
    return d if isinstance(d, list) else [d]


def camera_enabled(cams: list[dict] | None = None) -> bool | None:
    cams = cameras() if cams is None else cams
    if not cams:
        return None
    return any(c.get("Status") == "OK" for c in cams)


def set_camera_enabled(on: bool) -> None:
    """Active ou désactive toutes les webcams (une demande administrateur)."""
    if DEMO:
        return
    from . import defender_control as dc
    verb = "Enable-PnpDevice" if on else "Disable-PnpDevice"
    results = dc.run_elevated([(f"{'Activer' if on else 'Désactiver'} la caméra",
                                f"Get-PnpDevice -Class Camera, Image -PresentOnly | {verb} -Confirm:$false")])
    bad = [r for r in results if not r.ok]
    if bad:
        raise RuntimeError(bad[0].message or "Échec")


def stop_program(exe_path: str) -> int:
    """Ferme le programme (s'il tourne avec vos droits). Retourne le nombre de processus arrêtés."""
    if DEMO or not IS_WINDOWS:
        return 1
    script = (f"$n = 0; Get-Process | Where-Object {{ $_.Path -eq '{exe_path.replace(chr(39), chr(39) * 2)}' }} | "
              "ForEach-Object { Stop-Process -Id $_.Id -Force; $n++ }; $n")
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
    try:
        return int(p.stdout.decode().strip() or 0)
    except ValueError:
        return 0
