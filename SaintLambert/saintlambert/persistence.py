"""Surveillance du démarrage : tout ce qui se lance tout seul avec Windows.

Sources : clés Run/RunOnce (utilisateur et machine), dossiers Démarrage, tâches planifiées
(hors \\Microsoft\\), services en démarrage automatique, extensions de navigateurs.

Premier passage : tout ce qui existe devient la référence (rien n'est signalé).
Ensuite, toute NOUVELLE entrée est signalée (et une entrée Run/Démarrage MODIFIÉE).
« Désactiver » est réversible depuis la page Démarrage des réglages.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import quarantine
from .config import APP_DIR, FileLock, read_json, write_json
from .paths import IS_WINDOWS

BASELINE_FILE = APP_DIR / "startup_baseline.json"
DISABLED_FILE = APP_DIR / "startup_disabled.json"
CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"

CATEGORY_LABELS = {
    "run": "Registre (Run)",
    "startup": "Dossier Démarrage",
    "task": "Tâche planifiée",
    "service": "Service",
    "extension": "Extension de navigateur",
}
OWN_NAMES = {"Saint-Lambert"}

_GUID = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", re.I)

# Éléments de Windows et de Microsoft Edge qui se recréent régulièrement : listés, jamais signalés
_TRUSTED_TASK_PATHS = ("\\softlanding\\",)                 # astuces / centre de notifications de Windows
_TRUSTED_RUN_PREFIXES = ("msedge_cleanup_", "msedgewebview_cleanup_", "microsoftedgeupdate")
_TRUSTED_RUN_DIRS = ("\\microsoft\\edge\\", "\\microsoft\\edgewebview\\", "\\microsoft\\edgeupdate\\",
                     "\\microsoft\\edgecore\\")


# Programmes de mise à jour d'Edge et de Chrome (tâches recréées à chaque version)
_TRUSTED_UPDATER_TASKS = ("microsoftedgeupdatetaskmachine", "microsoftedgeupdatetaskuser", "googleupdatertask",
                          "googleupdatetaskmachine", "googleupdatetaskuser")
_TRUSTED_UPDATER_DIRS = ("\\microsoft\\edgeupdate\\", "\\google\\googleupdater\\", "\\google\\update\\")


def normalize_key(key: str) -> str:
    """Remplace les identifiants {GUID} aléatoires par {*} : un renouvellement n'est pas un ajout."""
    return _GUID.sub("{*}", key.lower())


@dataclass
class Entry:
    key: str
    category: str
    name: str
    command: str
    location: str
    scope: str = "user"                       # « user » (sans droits) ou « machine » (administrateur)
    extra: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category)

    def __post_init__(self):
        self.key = normalize_key(self.key)

    @property
    def trusted_location(self) -> bool:
        """Éléments intégrés à Windows ou à Edge : listés, mais jamais signalés."""
        cmd = self.command.strip().strip('"').lower()
        if self.category == "service":
            windir = os.environ.get("SystemRoot", r"C:\Windows").lower()
            return cmd.startswith(windir) or cmd.startswith(r"\systemroot")
        if self.category in ("task", "service") and "\\windows\\system32\\driverstore\\filerepository\\" in cmd:
            return True                    # logiciel livré avec un pilote signé (ex. utilitaires ASUS)
        if self.category == "task":
            loc, name = self.location.lower(), self.name.lower()
            if any(p in loc for p in _TRUSTED_TASK_PATHS) and cmd.startswith("com {"):
                return True
            return name.startswith(_TRUSTED_UPDATER_TASKS) and any(d in cmd for d in _TRUSTED_UPDATER_DIRS)
        if self.category == "run" and "runonce" in self.location.lower() and self.scope == "machine" \
                and cmd.startswith("c:\\programdata\\package cache\\{") and "/burn.runonce" in self.command.lower():
            return True                    # fin d'installation après redémarrage (installateurs WiX/Burn : .NET, Intel…)
        if self.category == "run" and "runonce" in self.location.lower():
            name = self.name.lower()
            return name.startswith(_TRUSTED_RUN_PREFIXES) and any(d in cmd for d in _TRUSTED_RUN_DIRS)
        return False


# ================================================================ collecte
def _collect_run() -> list[Entry]:
    import winreg
    out = []
    specs = [
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "user"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "user"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "machine"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "machine"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "machine"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "machine"),
    ]
    for hive, hname, sub, scope in specs:
        try:
            k = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    name, value, vtype = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if name in OWN_NAMES or not isinstance(value, str):
                    continue
                out.append(Entry(f"run|{hname}\\{sub}|{name}".lower(), "run", name or "(par défaut)", value,
                                 f"{hname}\\{sub}", scope, {"hive": hname, "subkey": sub, "value_name": name,
                                                            "regtype": vtype}))
    return out


def _startup_dirs() -> list[tuple[Path, str]]:
    appdata = Path(os.environ.get("APPDATA", ""))
    progdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    return [(appdata / r"Microsoft\Windows\Start Menu\Programs\Startup", "user"),
            (progdata / r"Microsoft\Windows\Start Menu\Programs\StartUp", "machine")]


def _collect_startup() -> list[Entry]:
    out = []
    for d, scope in _startup_dirs():
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_file() and f.name.lower() != "desktop.ini" and f.stem not in OWN_NAMES:
                out.append(Entry(f"startup|{str(f).lower()}", "startup", f.name, str(f), str(d), scope))
    return out


_PS_TASKS_SERVICES = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$t = Get-ScheduledTask -ErrorAction SilentlyContinue |
  Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } |
  ForEach-Object {
    $a = @($_.Actions | ForEach-Object { if ($_.Execute) { ("$($_.Execute) $($_.Arguments)").Trim() } elseif ($_.ClassId) { "COM $($_.ClassId)" } })
    [pscustomobject]@{ Path = [string]$_.TaskPath; Name = [string]$_.TaskName; Cmd = ($a -join ' ; '); Author = [string]$_.Author }
  }
$s = Get-CimInstance Win32_Service -Filter "StartMode='Auto'" -ErrorAction SilentlyContinue |
  ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Display = [string]$_.DisplayName; Cmd = [string]$_.PathName } }
[pscustomobject]@{ Tasks = @($t); Services = @($s) } | ConvertTo-Json -Depth 4 -Compress
"""


def _collect_tasks_services() -> list[Entry]:
    import base64
    enc = base64.b64encode(_PS_TASKS_SERVICES.encode("utf-16-le")).decode()
    proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                          capture_output=True, timeout=120, creationflags=CREATE_NO_WINDOW)
    try:
        d = json.loads(proc.stdout.decode("utf-8", errors="replace") or "{}")
    except json.JSONDecodeError:
        return []
    out = []

    def as_list(v):
        return v if isinstance(v, list) else ([] if v is None else [v])

    for t in as_list(d.get("Tasks")):
        full = f"{t.get('Path', '')}{t.get('Name', '')}"
        out.append(Entry(f"task|{full.lower()}", "task", t.get("Name", ""), t.get("Cmd", "") or "",
                         t.get("Path", ""), "machine", {"task_path": t.get("Path", ""), "task_name": t.get("Name", ""),
                                                        "author": t.get("Author", "")}))
    for s in as_list(d.get("Services")):
        out.append(Entry(f"service|{s.get('Name', '').lower()}", "service", s.get("Display") or s.get("Name", ""),
                         s.get("Cmd", "") or "", "Services", "machine", {"service_name": s.get("Name", "")}))
    return out


def _chromium_name(ext_dir: Path) -> str:
    """Nom lisible d'une extension Chrome/Edge (gère les noms traduits __MSG_…__)."""
    versions = sorted((p for p in ext_dir.iterdir() if p.is_dir()), reverse=True)
    for v in versions:
        m = read_json(v / "manifest.json", None)
        if not m:
            continue
        name = str(m.get("name", ext_dir.name))
        if name.startswith("__MSG_") and name.endswith("__"):
            msg_key = name[6:-2]
            for loc in ("fr", m.get("default_locale", "en"), "en"):
                msgs = read_json(v / "_locales" / str(loc) / "messages.json", None) or {}
                for k, val in msgs.items():
                    if k.lower() == msg_key.lower():
                        return str(val.get("message", name))
        return name
    return ext_dir.name


def _collect_extensions() -> list[Entry]:
    out = []
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    browsers = {"Chrome": local / r"Google\Chrome\User Data", "Edge": local / r"Microsoft\Edge\User Data",
                "Brave": local / r"BraveSoftware\Brave-Browser\User Data"}
    for browser, root in browsers.items():
        if not root.is_dir():
            continue
        for profile in root.iterdir():
            ext_root = profile / "Extensions"
            if not (profile.name == "Default" or profile.name.startswith("Profile ")) or not ext_root.is_dir():
                continue
            for ext in ext_root.iterdir():
                if ext.is_dir() and ext.name != "Temp":
                    out.append(Entry(f"ext|{browser}|{profile.name}|{ext.name}".lower(), "extension",
                                     f"{_chromium_name(ext)} ({browser})", ext.name, f"{browser} — {profile.name}",
                                     "user", {"browser": browser}))
    ff = Path(os.environ.get("APPDATA", "")) / r"Mozilla\Firefox\Profiles"
    if ff.is_dir():
        for profile in ff.iterdir():
            data = read_json(profile / "extensions.json", None) or {}
            for a in data.get("addons", []):
                if a.get("type") != "extension" or a.get("location") != "app-profile":
                    continue
                name = (a.get("defaultLocale") or {}).get("name") or a.get("id", "?")
                out.append(Entry(f"ext|firefox|{profile.name}|{a.get('id')}".lower(), "extension",
                                 f"{name} (Firefox)", a.get("id", ""), f"Firefox — {profile.name}", "user",
                                 {"browser": "Firefox"}))
    return out


def _demo_entries() -> list[Entry]:
    return [
        Entry("run|hkcu\\software\\microsoft\\windows\\currentversion\\run|onedrive", "run", "OneDrive",
              r'"C:\Users\Serge\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background',
              r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
        Entry("run|hkcu\\software\\microsoft\\windows\\currentversion\\run|updater", "run", "WinUpdaterSvc",
              r"powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
              r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
        Entry("task|\\ollama-update", "task", "Ollama Update", r"C:\Users\Serge\AppData\Local\Programs\Ollama\ollama.exe update",
              "\\", "machine"),
        Entry("service|com.docker.service", "service", "Docker Desktop Service",
              r'"C:\Program Files\Docker\Docker\com.docker.service"', "Services", "machine"),
        Entry("ext|chrome|default|aapbdbdomjkkjkaonfhkkikfgjllcleb", "extension", "Google Traduction (Chrome)",
              "aapbdbdomjkkjkaonfhkkikfgjllcleb", "Chrome — Default"),
    ]


def collect(include_slow: bool = True) -> list[Entry]:
    if DEMO:
        return _demo_entries()
    if not IS_WINDOWS:
        return []
    entries = _collect_run() + _collect_startup() + _collect_extensions()
    if include_slow:
        entries += _collect_tasks_services()
    return entries


# ================================================================ référence et détection
def load_baseline() -> dict | None:
    b = read_json(BASELINE_FILE, None)
    if b is None:
        return None
    return {normalize_key(k): v for k, v in b.items()}   # références créées avant la normalisation


def _baseline_update(fn) -> dict:
    with FileLock("startup_baseline"):
        b = {normalize_key(k): v for k, v in (read_json(BASELINE_FILE, {}) or {}).items()}
        fn(b)
        write_json(BASELINE_FILE, b)
        return b


def check() -> tuple[list[Entry], bool]:
    """Compare l'état actuel à la référence. Retourne (entrées à signaler, référence_créée)."""
    current = collect()
    baseline = load_baseline()
    if baseline is None:
        _baseline_update(lambda b: b.update({e.key: e.command for e in current}))
        return [], True
    suspicious, silent = [], {}
    for e in current:
        known = baseline.get(e.key)
        if known is None:
            if e.trusted_location:
                silent[e.key] = e.command
            else:
                suspicious.append(e)
        elif known != e.command:
            if e.category in ("run", "startup") and not e.trusted_location:
                e.extra["previous_command"] = known
                suspicious.append(e)
            else:  # services/tâches/extensions mis à jour par leur éditeur : on suit sans alerter
                silent[e.key] = e.command
    if silent:
        _baseline_update(lambda b: b.update(silent))
    return suspicious, False


def allow(entry: Entry | dict) -> None:
    e = entry if isinstance(entry, Entry) else Entry(**entry)
    _baseline_update(lambda b: b.__setitem__(e.key, e.command))


def reset_baseline() -> int:
    current = collect()
    with FileLock("startup_baseline"):
        write_json(BASELINE_FILE, {e.key: e.command for e in current})
    return len(current)


# ================================================================ désactiver / réactiver
def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _elevated(label: str, command: str) -> None:
    from . import defender_control as dc
    results = dc.run_elevated([(label, command)])
    bad = [r for r in results if not r.ok]
    if bad:
        raise RuntimeError(bad[0].message or "Échec de la commande administrateur")


def _reg_path(hive: str, sub: str) -> str:
    return f"Registry::{'HKEY_CURRENT_USER' if hive == 'HKCU' else 'HKEY_LOCAL_MACHINE'}\\{sub}"


def disabled_list() -> list[dict]:
    return read_json(DISABLED_FILE, []) or []


def _record_disabled(e: Entry, **info) -> None:
    with FileLock("startup_disabled"):
        items = [i for i in disabled_list() if i.get("key") != e.key]
        items.append({**asdict(e), **info, "disabled_at": time.strftime("%Y-%m-%d %H:%M:%S")})
        write_json(DISABLED_FILE, items)


def disable(entry: Entry | dict) -> str:
    """Désactive une entrée de démarrage (de façon réversible). Retourne un message pour l'utilisateur."""
    e = entry if isinstance(entry, Entry) else Entry(**entry)
    if DEMO:
        _record_disabled(e)
        return f"« {e.name} » est désactivé."
    if e.category == "run":
        hive, sub, vname = e.extra["hive"], e.extra["subkey"], e.extra["value_name"]
        if hive == "HKCU":
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, vname)
        else:
            _elevated(f"Retirer {e.name} du démarrage",
                      f"Remove-ItemProperty -LiteralPath {_ps_quote(_reg_path(hive, sub))} -Name {_ps_quote(vname)}")
        _record_disabled(e)
    elif e.category == "startup":
        src = Path(e.command)
        if e.scope == "machine":   # dossier commun : déplacement en administrateur, puis quarantaine
            staging = APP_DIR / "quarantine" / f"staging-{int(time.time())}-{src.name}"
            staging.parent.mkdir(parents=True, exist_ok=True)
            _elevated(f"Retirer {e.name} du démarrage",
                      f"Move-Item -LiteralPath {_ps_quote(src)} -Destination {_ps_quote(staging)} -Force")
            item = quarantine.quarantine_file(staging, f"Démarrage : {e.name}", source="démarrage",
                                              original_path=src)
        else:
            item = quarantine.quarantine_file(src, f"Démarrage : {e.name}", source="démarrage")
        _record_disabled(e, quarantine_id=item.id)
    elif e.category == "task":
        tpath, tname = _ps_quote(e.extra.get("task_path") or "\\"), _ps_quote(e.extra.get("task_name") or e.name)
        _elevated(f"Désactiver la tâche {e.name}",
                  f"Disable-ScheduledTask -TaskPath {tpath} -TaskName {tname} | Out-Null")
        _record_disabled(e)
    elif e.category == "service":
        n = _ps_quote(e.extra.get("service_name", e.name))
        _elevated(f"Désactiver le service {e.name}",
                  f"Stop-Service -Name {n} -Force -ErrorAction SilentlyContinue; Set-Service -Name {n} -StartupType Disabled")
        _record_disabled(e)
    elif e.category == "extension":
        open_extensions_page(e.extra.get("browser", ""))
        return ("Les navigateurs ne permettent pas de retirer une extension de l'extérieur. "
                "La page des extensions est ouverte : supprimez-la là.")
    return f"« {e.name} » est désactivé. Vous pouvez le réactiver depuis Réglages → Démarrage."


def enable(key: str) -> str:
    items = disabled_list()
    rec = next((i for i in items if i.get("key") == key), None)
    if rec is None:
        raise KeyError("Entrée introuvable")
    e = Entry(**{k: rec[k] for k in ("key", "category", "name", "command", "location", "scope", "extra")})
    if not DEMO:
        if e.category == "run":
            hive, sub, vname = e.extra["hive"], e.extra["subkey"], e.extra["value_name"]
            if hive == "HKCU":
                import winreg
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, sub) as k:
                    winreg.SetValueEx(k, vname, 0, int(e.extra.get("regtype", 1)), e.command)
            else:
                ptype = "ExpandString" if int(e.extra.get("regtype", 1)) == 2 else "String"
                _elevated(f"Remettre {e.name} au démarrage",
                          f"New-ItemProperty -LiteralPath {_ps_quote(_reg_path(hive, sub))} -Name {_ps_quote(vname)} "
                          f"-Value {_ps_quote(e.command)} -PropertyType {ptype} -Force | Out-Null")
        elif e.category == "startup":
            qid = rec.get("quarantine_id")
            if e.scope == "machine":
                restored = quarantine.restore(qid, dest_override=APP_DIR / "quarantine" / f"restore-{Path(e.command).name}")
                _elevated(f"Remettre {e.name} au démarrage",
                          f"Move-Item -LiteralPath {_ps_quote(restored)} -Destination {_ps_quote(e.command)} -Force")
            else:
                quarantine.restore(qid)
        elif e.category == "task":
            tpath, tname = _ps_quote(e.extra.get("task_path") or "\\"), _ps_quote(e.extra.get("task_name") or e.name)
            _elevated(f"Réactiver la tâche {e.name}",
                      f"Enable-ScheduledTask -TaskPath {tpath} -TaskName {tname} | Out-Null")
        elif e.category == "service":
            n = _ps_quote(e.extra.get("service_name", e.name))
            _elevated(f"Réactiver le service {e.name}",
                      f"Set-Service -Name {n} -StartupType Automatic; Start-Service -Name {n} -ErrorAction SilentlyContinue")
    allow(e)
    with FileLock("startup_disabled"):
        write_json(DISABLED_FILE, [i for i in disabled_list() if i.get("key") != key])
    return f"« {e.name} » est réactivé."


def open_extensions_page(browser: str) -> None:
    pages = {"Chrome": ("chrome", "chrome://extensions/"), "Edge": ("msedge", "edge://extensions/"),
             "Brave": ("brave", "brave://extensions/"), "Firefox": ("firefox", "about:addons")}
    exe, url = pages.get(browser, ("", ""))
    if exe and IS_WINDOWS:
        try:
            subprocess.Popen(["cmd", "/c", "start", "", exe, url], creationflags=CREATE_NO_WINDOW)
        except OSError:
            pass
