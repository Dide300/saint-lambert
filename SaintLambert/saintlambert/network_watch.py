"""Surveillance réseau : quels programmes se connectent à Internet, et vers où.

- Les connexions TCP sont lues directement dans Windows (GetExtendedTcpTable), sans droits
  administrateur et sans lancer PowerShell toutes les 10 secondes.
- Apprentissage : pendant les premières 24 h, tous les programmes qui se connectent sont notés sans
  alerte. Ensuite, un NOUVEAU programme qui se connecte déclenche une alerte, par défaut seulement s'il
  n'est pas signé numériquement (les logiciels malveillants le sont rarement).
- Toute connexion vers un serveur de contrôle connu (ThreatFox, Feodo Tracker) déclenche une alerte.
- « Bloquer » crée une règle du pare-feu Windows (sortie bloquée pour ce programme), une demande
  administrateur ; « Débloquer » la retire.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from .config import APP_DIR, FileLock, read_json, write_json
from .paths import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"
BASELINE_FILE = APP_DIR / "network_baseline.json"
LEARNING_HOURS = 24
RULE_PREFIX = "Saint-Lambert — bloquer "

TRUSTED_DIRS = ("c:\\windows\\",)      # composants de Windows : jamais signalés


@dataclass
class Conn:
    pid: int
    exe: str            # chemin complet (vide si illisible : processus système ou d'un autre compte)
    remote: str
    port: int
    image: str = ""     # nom du programme quand le chemin complet est illisible (services de Windows…)

    @property
    def name(self) -> str:
        if self.exe:
            return PureWindowsPath(self.exe).name
        return f"{self.image} (système)" if self.image else f"processus {self.pid}"

    @property
    def destination(self) -> str:
        return f"[{self.remote}]:{self.port}" if ":" in self.remote else f"{self.remote}:{self.port}"


@dataclass
class Event:
    kind: str           # "new_program" ou "bad_ip"
    conn: Conn
    signed: bool = False
    publisher: str = ""
    intel: dict = field(default_factory=dict)


# ================================================================ lecture des connexions (Windows)
def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
                or a.is_reserved)


_exe_cache: dict[int, str] = {}


def exe_of(pid: int) -> str:
    if pid in _exe_cache:
        return _exe_cache[pid]
    path = ""
    if IS_WINDOWS and pid > 4:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
        if h:
            try:
                buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    path = buf.value
            finally:
                k32.CloseHandle(h)
    _exe_cache[pid] = path
    return path


def process_names() -> dict[int, str]:
    """Numéro de processus → nom du programme, pour TOUS les processus (même ceux d'autres comptes)."""
    if not IS_WINDOWS:
        return {}
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]
    k32 = ctypes.windll.kernel32
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)              # TH32CS_SNAPPROCESS
    out = {}
    if not snap or snap == wintypes.HANDLE(-1).value:
        return out
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out[int(e.th32ProcessID)] = e.szExeFile
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def _tcp_table(family: int) -> list[tuple[int, str, int]]:
    """(pid, adresse distante, port distant) des connexions établies."""
    import ctypes
    from ctypes import wintypes
    iphlp = ctypes.windll.iphlpapi
    size = wintypes.DWORD(0)
    TABLE = 4                                        # TCP_TABLE_OWNER_PID_CONNECTIONS
    iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TABLE, 0)
    buf = ctypes.create_string_buffer(size.value + 4096)
    size = wintypes.DWORD(len(buf))
    if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, TABLE, 0) != 0:
        return []
    raw = buf.raw
    n = struct.unpack_from("<I", raw, 0)[0]
    out = []
    if family == socket.AF_INET:
        for i in range(n):                           # MIB_TCPROW_OWNER_PID : 6 DWORD
            state, _la, _lp, ra, rp, pid = struct.unpack_from("<6I", raw, 4 + i * 24)
            if state == 5:                           # ESTABLISHED
                out.append((pid, socket.inet_ntoa(struct.pack("<I", ra)), socket.ntohs(rp & 0xFFFF)))
    else:
        for i in range(n):                           # MIB_TCP6ROW_OWNER_PID : 56 octets
            off = 4 + i * 56
            ra = raw[off + 24: off + 40]
            rp, state, pid = struct.unpack_from("<III", raw, off + 44)
            if state == 5:
                out.append((pid, socket.inet_ntop(socket.AF_INET6, ra), socket.ntohs(rp & 0xFFFF)))
    return out


DEMO_CONNS = [Conn(8123, r"C:\Program Files\Mozilla Firefox\firefox.exe", "151.101.1.140", 443),
              Conn(9012, r"C:\Users\Asus\AppData\Local\Temp\updater_x.exe", "185.220.101.7", 8080),
              Conn(4410, r"C:\Users\Asus\AppData\Local\Programs\Microsoft VS Code\Code.exe", "13.107.42.16", 443)]


def connections() -> list[Conn]:
    """Connexions établies vers Internet (adresses publiques seulement)."""
    if DEMO:
        return list(DEMO_CONNS)
    if not IS_WINDOWS:
        return []
    rows = _tcp_table(socket.AF_INET) + _tcp_table(socket.AF_INET6)
    live = {pid for pid, _, _ in rows}
    for pid in list(_exe_cache):                     # un numéro de processus peut être réutilisé
        if pid not in live:
            _exe_cache.pop(pid, None)
    seen, out = set(), []
    for pid, ip, port in rows:
        if not is_public(ip) or (pid, ip, port) in seen:
            continue
        seen.add((pid, ip, port))
        out.append(Conn(pid, exe_of(pid), ip.split("%")[0], port))
    if any(not c.exe for c in out):
        names = process_names()
        for c in out:
            if not c.exe:
                c.image = names.get(c.pid, "")
    return out


# ================================================================ signature numérique
def _ps(script: str, timeout: int = 60) -> str:
    enc = base64.b64encode(("[Console]::OutputEncoding = [Text.Encoding]::UTF8;" + script).encode("utf-16-le")).decode()
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    return p.stdout.decode("utf-8", errors="replace").strip()


def _q(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def signatures(paths: list[str]) -> dict[str, tuple[bool, str]]:
    """chemin → (signature valide, éditeur)."""
    if not paths:
        return {}
    if DEMO or not IS_WINDOWS:
        return {p: (("Temp" not in p), "Mozilla Corporation" if "firefox" in p.lower() else "") for p in paths}
    items = ", ".join(_q(p) for p in paths)
    script = (f"$r = foreach ($p in @({items})) {{ $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; "
              "$cn = ''; if ($s.SignerCertificate) { $cn = ($s.SignerCertificate.Subject -split ',' | "
              "Where-Object { $_ -match '^\\s*CN=' } | Select-Object -First 1) -replace '^\\s*CN=', '' -replace '\"', '' }; "
              "[pscustomobject]@{ P = $p; S = [string]$s.Status; N = $cn } }; ConvertTo-Json -InputObject @($r) -Compress")
    try:
        data = json.loads(_ps(script) or "[]")
    except (json.JSONDecodeError, OSError, subprocess.TimeoutExpired):
        return {}
    data = data if isinstance(data, list) else [data]
    return {d.get("P", ""): (d.get("S") == "Valid", d.get("N") or "") for d in data}


# ================================================================ programmes connus (apprentissage)
def load() -> dict:
    d = read_json(BASELINE_FILE, None)
    if not d:
        d = {"started": time.time(), "programs": {}}
        write_json(BASELINE_FILE, d)
    return d


def _update(fn) -> dict:
    with FileLock("network"):
        d = load()
        fn(d)
        write_json(BASELINE_FILE, d)
        return d


def learning(d: dict, now: float | None = None) -> bool:
    return (now or time.time()) - float(d.get("started", 0)) < LEARNING_HOURS * 3600


def trusted_location(exe: str) -> bool:
    """Composants de Windows et Saint-Lambert lui-même (pas signé numériquement)."""
    low = exe.lower()
    if low.startswith(TRUSTED_DIRS):
        return True
    try:
        from .paths import INSTALL_DIR
        return low.startswith(str(INSTALL_DIR).lower().rstrip("\\") + "\\")
    except Exception:
        return False


def decide(exe: str, known: dict, in_learning: bool, signed: bool, only_unsigned: bool) -> str:
    """« ignore » (déjà connu ou illisible), « learn » (noter sans alerte) ou « alert »."""
    if not exe or exe.lower() in known:
        return "ignore"
    if in_learning or trusted_location(exe):
        return "learn"
    if signed and only_unsigned:
        return "learn"
    return "alert"


def check(conns: list[Conn], only_unsigned: bool = True, intel: dict | None = None,
          alerted_ips: set | None = None, ignored_ips: list | set | None = None) -> list[Event]:
    """Compare les connexions aux programmes connus et aux listes de serveurs malveillants."""
    d = load()
    known = d.get("programs", {})
    in_learning = learning(d)
    events: list[Event] = []

    # 1. Serveurs de contrôle connus : alerte même pendant l'apprentissage
    from .threat_intel import lookup_ip
    ignored = set(ignored_ips or [])
    for c in conns:
        info = lookup_ip(c.remote, intel) if intel and c.remote not in ignored else None
        if info and (alerted_ips is None or (c.exe, c.remote) not in alerted_ips):
            k = known.get(c.exe.lower(), {}) if c.exe else {}
            events.append(Event("bad_ip", c, bool(k.get("signed")), k.get("publisher", ""), intel=info))
            if alerted_ips is not None:
                alerted_ips.add((c.exe, c.remote))

    # 2. Nouveaux programmes
    new = {}
    for c in conns:
        if c.exe and c.exe.lower() not in known and c.exe.lower() not in new:
            new[c.exe.lower()] = c
    if not new:
        return events
    sigs = signatures([c.exe for c in new.values() if not trusted_location(c.exe)])
    learned = {}
    for low, c in new.items():
        signed, pub = sigs.get(c.exe, (False, ""))
        if not pub and trusted_location(c.exe):
            pub = "Windows" if c.exe.lower().startswith(TRUSTED_DIRS) else "Saint-Lambert"
        verdict = decide(c.exe, known, in_learning, signed, only_unsigned)
        learned[low] = {"path": c.exe, "first": time.time(), "signed": signed, "publisher": pub,
                        "remote": f"{c.remote}:{c.port}", "alerted": verdict == "alert"}
        if verdict == "alert":
            events.append(Event("new_program", c, signed, pub))
    _update(lambda dd: dd.setdefault("programs", {}).update(learned))
    return events


def forget(exe: str) -> None:
    _update(lambda d: d.get("programs", {}).pop(exe.lower(), None))


def programs() -> list[dict]:
    return sorted(load().get("programs", {}).values(), key=lambda p: -float(p.get("first", 0)))


def restart_learning() -> None:
    _update(lambda d: d.update(started=time.time()))


# ================================================================ pare-feu
def rule_name(exe: str) -> str:
    return (RULE_PREFIX + PureWindowsPath(exe).name)[:200]


def block_steps(exe: str) -> list[tuple[str, str]]:
    name = rule_name(exe)
    return [(f"Bloquer {PureWindowsPath(exe).name}",
             f"Get-NetFirewallRule -DisplayName {_q(name)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule; "
             f"New-NetFirewallRule -DisplayName {_q(name)} -Direction Outbound -Program {_q(exe)} -Action Block "
             f"-Profile Any -Description 'Créée par Saint-Lambert' | Out-Null")]


def unblock_steps(exe: str) -> list[tuple[str, str]]:
    return [(f"Débloquer {PureWindowsPath(exe).name}",
             f"Get-NetFirewallRule -DisplayName {_q(rule_name(exe))} -ErrorAction SilentlyContinue | Remove-NetFirewallRule")]


def block(exe: str) -> None:
    from . import defender_control as dc
    bad = [r for r in dc.run_elevated(block_steps(exe)) if not r.ok]
    if bad:
        raise RuntimeError(bad[0].message or "Échec de la commande administrateur")
    _update(lambda d: d.setdefault("programs", {}).setdefault(exe.lower(), {"path": exe, "first": time.time()})
            .update(blocked=True))
    from . import journal
    journal.record("blocage", PureWindowsPath(exe).name, exe=exe)


def unblock(exe: str) -> None:
    from . import defender_control as dc
    bad = [r for r in dc.run_elevated(unblock_steps(exe)) if not r.ok]
    if bad:
        raise RuntimeError(bad[0].message or "Échec de la commande administrateur")
    _update(lambda d: d.get("programs", {}).get(exe.lower(), {}).update(blocked=False))


def allow(exe: str) -> None:
    _update(lambda d: d.setdefault("programs", {}).setdefault(exe.lower(), {"path": exe, "first": time.time()})
            .update(allowed=True, alerted=False))
