"""Surveillance des attaques contre Defender, d'après le journal de Defender lui-même.

Premier geste de beaucoup de logiciels malveillants : ajouter une exclusion à Defender (« ne regarde pas
ce dossier ») ou couper une protection. Windows note chaque changement de réglage de Defender dans son
journal (événement 5007), ainsi que les détections (1116/1117), les protections coupées (5001, 5010,
5012) et les tentatives bloquées par la protection contre les falsifications (5013).

Saint-Lambert lit ce journal toutes les minutes (sans droits administrateur) et alerte. Les changements
faits par Saint-Lambert lui-même (boutons « Appliquer ») sont reconnus et ne déclenchent rien.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field

from .config import APP_DIR, read_json, write_json
from .paths import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"
LOG_NAME = "Microsoft-Windows-Windows Defender/Operational"
STATE_FILE = APP_DIR / "defender_watch.json"
OWN_MARK = APP_DIR / "defender_own_change.json"      # écrit quand Saint-Lambert modifie Defender
OWN_GRACE = 180                                      # secondes

EVENT_IDS = (1116, 1117, 1121, 1123, 5001, 5007, 5010, 5012, 5013)


@dataclass
class Event:
    record: int
    id: int
    time: str
    message: str


@dataclass
class Finding:
    kind: str            # « exclusion », « protection_off », « tamper_blocked », « detection », « blocked »
    title: str
    detail: str
    severity: str = "élevée"
    data: dict = field(default_factory=dict)


# ================================================================ interprétation (pure, testable)
_NEW = r"(?:new value|nouvelle valeur)\s*:\s*"
_EXCL = re.compile(_NEW + r"(HKLM\\SOFTWARE\\(?:Policies\\)?Microsoft\\Windows Defender\\Exclusions\\"
                   r"(Paths|Extensions|Processes|IpAddresses)\\(?P<item>[^=\r\n]+?))\s*=", re.I)
_OFF_KEYS = {
    "disablerealtimemonitoring": "la protection en temps réel",
    "disablebehaviormonitoring": "la surveillance des comportements",
    "disableioavprotection": "l'analyse des fichiers téléchargés",
    "disableonaccessprotection": "l'analyse à l'ouverture des fichiers",
    "disablescriptscanning": "l'analyse des scripts",
    "disableantispyware": "Defender tout entier",
    "disableantivirus": "l'antivirus",
    "spynetreporting": "la protection dans le cloud",
    "enablecontrolledfolderaccess": "la protection contre les rançongiciels",
    "enablenetworkprotection": "la protection réseau",
    "puaprotection": "le blocage des logiciels indésirables",
}
_KV = re.compile(_NEW + r"HKLM\\[^=\r\n]*\\(?P<key>[A-Za-z]+)\s*=\s*0x(?P<val>[0-9a-f]+)", re.I)
_ASR = re.compile(_NEW + r"HKLM\\[^\r\n]*\\ASR\\Rules\\(?P<guid>\{?[0-9a-f-]{36}\}?)\s*=\s*0x0\b", re.I)


def _field(msg: str, *names: str) -> str:
    for n in names:
        m = re.search(rf"^\s*{n}\s*:\s*(.+)$", msg, re.I | re.M)
        if m:
            return m.group(1).strip()
    return ""


LSASS_RULE = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"


def _rule_name(guid: str) -> str:
    try:
        from .defender_control import ASR_RULES
        return next((name for g, name, _, _ in ASR_RULES if g == guid), "")
    except Exception:
        return ""


def interpret(ev: Event) -> Finding | None:
    # Windows en français écrit « Chemin d’accès » avec une apostrophe typographique : on uniformise
    msg = (ev.message or "").replace("\u2019", "'").replace("\u00a0", " ")
    if ev.id == 5007:
        m = _EXCL.search(msg)
        if m:
            kind = {"paths": "dossier", "extensions": "type de fichier", "processes": "programme",
                    "ipaddresses": "adresse réseau"}[m.group(2).lower()]
            return Finding("exclusion", "Exclusion ajoutée à Defender",
                           f"Nouveau {kind} exclu de l'analyse : {m.group('item').strip()}",
                           data={"item": m.group("item").strip(), "type": m.group(2)})
        m = _ASR.search(msg)
        if m:
            return Finding("protection_off", "Règle de protection ASR désactivée",
                           f"La règle {m.group('guid')} a été désactivée.", data={"guid": m.group("guid")})
        m = _KV.search(msg)
        if m:
            key, val = m.group("key").lower(), int(m.group("val"), 16)
            label = _OFF_KEYS.get(key)
            turned_off = (key.startswith("disable") and val == 1) or (not key.startswith("disable") and val == 0)
            if label and turned_off:
                return Finding("protection_off", "Protection de Defender désactivée",
                               f"{label[0].upper() + label[1:]} vient d'être désactivée.", data={"key": key})
        return None
    if ev.id in (5001, 5010, 5012):
        what = {5001: "La protection en temps réel", 5010: "L'analyse des logiciels espions",
                5012: "L'analyse antivirus"}[ev.id]
        return Finding("protection_off", "Protection de Defender désactivée", f"{what} a été désactivée.")
    if ev.id == 5013:
        return Finding("tamper_blocked", "Tentative de désactiver Defender bloquée",
                       "La protection contre les falsifications a empêché une modification de Defender : un "
                       "programme a essayé de l'affaiblir. " + (_field(msg, "Value", "Valeur") or ""), "élevée")
    if ev.id in (1121, 1123):
        proc = _field(msg, "Process Name", "Nom du processus", "Nom de processus")
        target = _field(msg, "Path", "Chemin d'accès", "Chemin")
        rule = _field(msg, "ID").strip("{} ").lower()
        cmd = _field(msg, "Target Commandline", "Ligne de commande cible")
        if ev.id == 1121 and rule == LSASS_RULE and target:
            # Règle LSASS : « Nom du processus » est la cible (lsass.exe), « Chemin » est le programme fautif
            proc, target = target, proc
        if not proc and target.lower().endswith(".exe"):
            proc, target = target, ""
        name = re.split(r"[\\/]", proc)[-1] if proc else "un programme"
        svc = re.search(r"\s-s\s+(\S+)", cmd or "")
        if svc and name.lower() == "svchost.exe":
            name = f"{name} (service {svc.group(1)})"
        windows = proc.lower().startswith("c:\\windows\\")
        if ev.id == 1121:
            rname = _rule_name(rule)
            if rule == LSASS_RULE:
                title = f"Defender a empêché {name} de lire la mémoire des mots de passe (LSASS)"
            else:
                title = f"Defender a bloqué une action de {name} (règle ASR{' « ' + rname + ' »' if rname else ''})"
            detail = proc + (f"\nCible : {target}" if target else "")
            if windows:
                detail += "\nC'est un composant de Windows : blocage sans danger, noté dans l'historique."
        else:
            title = f"Protection anti-rançongiciel : {name} a été empêché de modifier vos dossiers"
            detail = proc + (f"\nFichier visé : {target}" if target else "")
        return Finding("blocked", title, detail, "moyenne",
                       data={"process": proc, "path": target, "event": ev.id, "rule": rule, "windows": windows,
                             "pattern": cfa_pattern(proc) if proc else ""})
    if ev.id in (1116, 1117):
        name = _field(msg, "Name", "Nom")
        path = re.sub(r"^(file|containerfile|process):_", "", _field(msg, "Path", "Chemin"), flags=re.I)
        action = _field(msg, "Action")
        return Finding("detection", f"Defender a détecté {name or 'une menace'}",
                       (f"{path}" if path else "") + (f" — action : {action}" if action else ""), "élevée",
                       data={"name": name, "path": path, "action": action, "event": ev.id})
    return None


_VOLATILE = re.compile(r"^([0-9a-f]{16,}|\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|"
                       r"(app-)?\d+(\.\d+){1,3}(-[\w.]+)?)$", re.I)


def cfa_pattern(exe: str) -> str:
    r"""Chemin à autoriser dans la protection anti-rançongiciel, avec * à la place des dossiers qui changent à chaque
    mise à jour (ex. Autodesk Fusion : ...\webdeploy\production\<empreinte>\Fusion360.exe)."""
    parts = re.split(r"([\\/])", exe)
    return "".join("*" if i % 2 == 0 and i < len(parts) - 1 and _VOLATILE.match(p) else p for i, p in enumerate(parts))


def allow_app(pattern: str) -> None:
    """Autorise un programme à modifier les dossiers protégés (une demande administrateur)."""
    from . import defender_control as dc
    q = "'" + pattern.replace("'", "''") + "'"
    res = dc.run_elevated([(f"Autoriser {pattern}", f"Add-MpPreference -ControlledFolderAccessAllowedApplications {q}")])
    bad = [r for r in res if not r.ok]
    if bad:
        raise RuntimeError(bad[0].message or "Échec de la commande administrateur")


def own_change_recent(now: float | None = None) -> bool:
    d = read_json(OWN_MARK, {}) or {}
    return (now or time.time()) - float(d.get("t", 0)) < OWN_GRACE


def mark_own_change() -> None:
    write_json(OWN_MARK, {"t": time.time()})


# ================================================================ lecture du journal
def _ps(script: str, timeout: int = 60) -> tuple[str, str]:
    enc = base64.b64encode(("[Console]::OutputEncoding = [Text.Encoding]::UTF8;" + script).encode("utf-16-le")).decode()
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    return p.stdout.decode("utf-8", errors="replace").strip(), p.stderr.decode("utf-8", errors="replace").strip()


def read_events(after_record: int = 0, since_hours: int = 24) -> list[Event]:
    if DEMO or not IS_WINDOWS:
        return []
    ids = ",".join(str(i) for i in EVENT_IDS)
    script = (f"$e = Get-WinEvent -FilterHashtable @{{LogName='{LOG_NAME}'; Id={ids}; "
              f"StartTime=(Get-Date).AddHours(-{since_hours})}} -ErrorAction Stop | "
              f"Where-Object {{ $_.RecordId -gt {int(after_record)} }} | Sort-Object RecordId | Select-Object -Last 200; "
              "ConvertTo-Json -InputObject @($e | ForEach-Object { @{ R = $_.RecordId; I = $_.Id; "
              "T = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); M = [string]$_.Message } }) -Compress")
    out, err = _ps(script)
    if not out:
        if "No events were found" in err or "Aucun événement" in err or "aucun" in err.lower():
            return []
        if err:
            raise PermissionError(err.splitlines()[0][:200])
        return []
    data = json.loads(out)
    data = data if isinstance(data, list) else [data]
    return [Event(int(d.get("R", 0)), int(d.get("I", 0)), d.get("T", ""), d.get("M", "")) for d in data]


def poll() -> list[tuple[Event, Finding]]:
    """Nouveaux événements depuis le dernier passage, interprétés. Le premier passage ne fait que se repérer."""
    st = read_json(STATE_FILE, {}) or {}
    first = "last" not in st
    events = read_events(int(st.get("last", 0)), since_hours=48)
    since = st.get("since", "")
    if first:
        write_json(STATE_FILE, {"last": max((e.record for e in events), default=0),
                                "since": time.strftime("%Y-%m-%d %H:%M:%S")})
        return []
    events = [e for e in events if e.time >= since]       # rien d'antérieur à l'installation
    if events:
        write_json(STATE_FILE, {"last": max(e.record for e in events), "since": since})
    own = own_change_recent()
    out = []
    for e in events:
        f = interpret(e)
        if f is None:
            continue
        if own and f.kind in ("exclusion", "protection_off"):
            continue                 # changement fait par Saint-Lambert lui-même
        out.append((e, f))
    return out
