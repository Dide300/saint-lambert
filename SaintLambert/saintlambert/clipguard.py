"""Garde ClickFix : repère les commandes dangereuses copiées dans le presse-papiers.

L'attaque ClickFix : une fausse page (« Je ne suis pas un robot », « mise à jour requise »…) copie en
cachette une commande dans le presse-papiers, puis demande de la coller dans Exécuter (Win+R) ou dans le
Terminal. Saint-Lambert lit le presse-papiers dès qu'il change (rien n'est envoyé nulle part) et prévient
AVANT que la commande soit collée. L'historique d'Exécuter (RunMRU) est aussi vérifié, au cas où.

Seules les combinaisons typiques d'une attaque déclenchent l'alerte (télécharger ET exécuter, commande
encodée, fenêtre cachée + Internet, etc.), pas les commandes PowerShell ordinaires.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .paths import IS_WINDOWS

MAX_LEN = 20000


@dataclass
class Verdict:
    dangerous: bool
    reason: str = ""


_URL = r"(https?://|\\\\[\w.-]+\\|ftp://)"
_FLAGS = re.I | re.S

RULES: list[tuple[str, str]] = [
    # Télécharger puis exécuter
    (r"\b(iex|invoke-expression)\b.*" + _URL + r"|" + _URL + r".*\|\s*(iex|invoke-expression)\b",
     "télécharge un script et l'exécute aussitôt (iex)"),
    (r"\b(irm|iwr|invoke-restmethod|invoke-webrequest|curl|wget)\b[^|]*\|\s*(iex|invoke-expression|powershell|pwsh|cmd|sh|bash)\b",
     "télécharge un script et l'exécute aussitôt"),
    (r"(downloadstring|downloadfile|downloaddata)\s*\(", "télécharge un programme (WebClient)"),
    (r"\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-(e|ec|en|enc|enco|encodedcommand)\s+[a-z0-9+/=]{16,}",
     "commande PowerShell encodée (cachée)"),
    (r"frombase64string\s*\(.*\b(iex|invoke-expression|invoke|load|start-process)\b", "déchiffre et exécute du code caché"),
    (r"\b(powershell|pwsh)(\.exe)?\b[^\n]*-(w|wi|win|window|windowstyle)\s+(h|hi|hid|hidden)\b.*" + _URL,
     "PowerShell en fenêtre cachée qui contacte Internet"),
    (r"\bmshta(\.exe)?\s+[\"']?(https?:|vbscript:|javascript:)", "mshta qui lance du code venu d'Internet"),
    (r"\b(regsvr32)(\.exe)?\b.*\s/i:\s*" + _URL, "regsvr32 qui charge du code venu d'Internet"),
    (r"\brundll32(\.exe)?\b.*(javascript:|" + _URL + r")", "rundll32 qui charge du code venu d'Internet"),
    (r"\bcertutil(\.exe)?\b.*-urlcache", "certutil utilisé pour télécharger un programme"),
    (r"\bbitsadmin(\.exe)?\b.*/transfer", "bitsadmin utilisé pour télécharger un programme"),
    (r"\bmsiexec(\.exe)?\b.*/(i|package)\s*" + _URL, "installe un programme directement depuis Internet"),
    (r"\b(cmd|cmd\.exe)\s*/[ck]\b.*\b(curl|wget|powershell|bitsadmin|certutil)\b.*" + _URL,
     "invite de commandes qui télécharge et lance un programme"),
    (r"\bconhost(\.exe)?\s+--headless\b", "lance une console invisible"),
    (r"\bnslookup\b.*\|\s*(iex|powershell|cmd|findstr)", "récupère une commande cachée dans le DNS"),
    (r"\bcmdkey\b.*/(add|generic).*&&.*\b(regsvr32|rundll32|msiexec|net\s+use)\b", "enregistre un accès puis lance du code distant"),
]

# Le commentaire de camouflage ajouté à la fin des commandes ClickFix (« # I am not a robot… »)
LURE = re.compile(r"[#;:]{1,2}\s*[^\n]{0,60}(not a robot|pas un robot|captcha|verification|vérification|verif(y|ied)|"
                  r"human|humain|cloudflare|ray id)", re.I)
SHELLY = re.compile(r"\b(powershell|pwsh|cmd|mshta|curl|wget|msiexec|rundll32|regsvr32|wscript|cscript|iex|irm|iwr)\b", re.I)


def check(text: str) -> Verdict:
    if not text:
        return Verdict(False)
    t = text[:MAX_LEN]
    for pattern, reason in RULES:
        if re.search(pattern, t, _FLAGS):
            return Verdict(True, reason)
    if LURE.search(t) and SHELLY.search(t):
        return Verdict(True, "commande déguisée en « vérification anti-robot » (technique ClickFix)")
    return Verdict(False)


# ================================================================ presse-papiers (Windows)
_user32 = _kernel32 = None


def _api():
    global _user32, _kernel32
    if _user32 is None:
        import ctypes
        from ctypes import wintypes
        _user32, _kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        _user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
        _user32.OpenClipboard.argtypes = [wintypes.HWND]
        _user32.GetClipboardData.restype = wintypes.HANDLE
        _user32.GetClipboardData.argtypes = [wintypes.UINT]
        _user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
        _user32.EmptyClipboard.restype = wintypes.BOOL
        _kernel32.GlobalLock.restype = ctypes.c_void_p
        _kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        _kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    return _user32, _kernel32


def sequence() -> int:
    if not IS_WINDOWS:
        return 0
    u, _ = _api()
    return int(u.GetClipboardSequenceNumber())


def read_text() -> str:
    """Texte du presse-papiers (vide si ce n'est pas du texte ou s'il est occupé)."""
    if not IS_WINDOWS:
        return ""
    import ctypes
    u, k = _api()
    CF_UNICODETEXT = 13
    if not u.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return ""
    for _ in range(3):
        if u.OpenClipboard(None):
            break
        import time
        time.sleep(0.05)
    else:
        return ""
    try:
        h = u.GetClipboardData(CF_UNICODETEXT)
        if not h:
            return ""
        p = k.GlobalLock(h)
        if not p:
            return ""
        try:
            return ctypes.wstring_at(p)[:MAX_LEN]
        finally:
            k.GlobalUnlock(h)
    finally:
        u.CloseClipboard()


def clear() -> bool:
    if not IS_WINDOWS:
        return True
    u, _ = _api()
    if not u.OpenClipboard(None):
        return False
    try:
        return bool(u.EmptyClipboard())
    finally:
        u.CloseClipboard()


class Watcher:
    """Signale une seule fois chaque nouvelle copie dangereuse."""

    def __init__(self):
        self.last_seq = sequence()
        self.last_hit = ""

    def poll(self) -> tuple[Verdict, str] | None:
        seq = sequence()
        if seq == self.last_seq:
            return None
        self.last_seq = seq
        text = read_text()
        v = check(text)
        if v.dangerous and text != self.last_hit:
            self.last_hit = text
            return v, text
        return None


# ================================================================ historique d'Exécuter (Win+R)
RUNMRU = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"


def runmru() -> dict[str, str]:
    if not IS_WINDOWS:
        return {}
    import winreg
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNMRU) as k:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if name != "MRUList" and isinstance(value, str):
                    out[name] = value[:-2] if value.endswith("\\1") else value
    except OSError:
        pass
    return out


class RunWatcher:
    def __init__(self, initial: dict | None = None):
        self.seen = dict(runmru() if initial is None else initial)

    def poll(self, current: dict | None = None) -> list[tuple[Verdict, str]]:
        cur = runmru() if current is None else current
        new = [v for k, v in cur.items() if self.seen.get(k) != v]
        self.seen = dict(cur)
        return [(check(cmd), cmd) for cmd in new if check(cmd).dangerous]
