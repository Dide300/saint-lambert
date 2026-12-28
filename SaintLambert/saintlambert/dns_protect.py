"""DNS4EU : résolveur DNS financé par l'Union européenne, qui refuse les sites malveillants et frauduleux.

- Appliqué aux cartes réseau physiques (Wi-Fi, Ethernet), en IPv4 ET IPv6 (sinon l'IPv6 de la box
  contournerait le filtre). Les cartes virtuelles (Docker, WSL, VPN) ne sont pas touchées.
- DNS chiffré (DoH) enregistré pour les adresses DNS4EU ; Windows l'utilise automatiquement.
- La configuration d'origine est sauvegardée avant le premier changement ; « Box » la rétablit.
- Après application, la résolution est testée ; en cas d'échec, Saint-Lambert propose de revenir en arrière.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
from dataclasses import dataclass, field

from .config import APP_DIR, read_json, write_json
from .paths import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"
BACKUP_FILE = APP_DIR / "dns_backup.json"

PROFILES = {
    "protective": {
        "label": "DNS4EU — protection",
        "v4": ["86.54.11.1", "86.54.11.201"],
        "v6": ["2a13:1001::86:54:11:1", "2a13:1001::86:54:11:201"],
        "doh": "https://protective.joindns4.eu/dns-query",
    },
    "noads": {
        "label": "DNS4EU — protection + anti-pub",
        "v4": ["86.54.11.13", "86.54.11.213"],
        "v6": ["2a13:1001::86:54:11:13", "2a13:1001::86:54:11:213"],
        "doh": "https://noads.joindns4.eu/dns-query",
    },
}


@dataclass
class Adapter:
    name: str
    description: str
    index: int
    status: str
    v4: list[str] = field(default_factory=list)
    v6: list[str] = field(default_factory=list)
    static4: str = ""         # serveurs DNS fixés à la main (vide = donnés par la box)
    static6: str = ""

    @property
    def connected(self) -> bool:
        return self.status.lower() == "up"

    @property
    def mode(self) -> str:
        return detect_mode(self.v4)


def detect_mode(v4: list[str]) -> str:
    """« protective », « noads » ou « box » (tout autre DNS : box/fournisseur ou réglage manuel)."""
    servers = {s.strip() for s in v4 if s.strip()}
    if not servers:
        return "box"
    for key, prof in PROFILES.items():
        if servers <= set(prof["v4"]):
            return key
    return "box"


def _ps(script: str, timeout: int = 60) -> str:
    enc = base64.b64encode(("[Console]::OutputEncoding = [Text.Encoding]::UTF8;" + script).encode("utf-16-le")).decode()
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    return p.stdout.decode("utf-8", errors="replace").strip()


_READ = r"""
$out = foreach ($a in Get-NetAdapter -Physical -ErrorAction SilentlyContinue) {
  $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
  $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
  $r4 = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)" -ErrorAction SilentlyContinue
  $r6 = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$($a.InterfaceGuid)" -ErrorAction SilentlyContinue
  [pscustomobject]@{ Name = [string]$a.Name; Desc = [string]$a.InterfaceDescription; Index = [int]$a.ifIndex;
    Status = [string]$a.Status; V4 = $v4; V6 = $v6; Static4 = [string]$r4.NameServer; Static6 = [string]$r6.NameServer }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""


def _as_list(v) -> list:
    if v is None:
        return []
    return [str(x) for x in (v if isinstance(v, list) else [v]) if x]


def adapters() -> list[Adapter]:
    if DEMO:
        return [Adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201", 12, "Up", ["192.168.1.1"], ["fe80::1"]),
                Adapter("Ethernet", "Realtek PCIe GbE", 7, "Disconnected", [], [])]
    if not IS_WINDOWS:
        return []
    try:
        data = json.loads(_ps(_READ) or "[]")
    except (json.JSONDecodeError, OSError, subprocess.TimeoutExpired):
        return []
    data = data if isinstance(data, list) else [data]
    return [Adapter(d.get("Name", ""), d.get("Desc", ""), int(d.get("Index", 0)), d.get("Status", ""),
                    _as_list(d.get("V4")), _as_list(d.get("V6")), d.get("Static4") or "", d.get("Static6") or "")
            for d in data]


def current_mode(ads: list[Adapter] | None = None) -> str:
    ads = adapters() if ads is None else ads
    connected = [a for a in ads if a.connected] or ads
    modes = {a.mode for a in connected}
    return modes.pop() if len(modes) == 1 else "mixte"


# ================================================================ commandes (exécutées en administrateur)
def _q(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def apply_steps(profile: str, ads: list[Adapter]) -> list[tuple[str, str]]:
    prof = PROFILES[profile]
    servers = ", ".join(_q(s) for s in prof["v4"] + prof["v6"])
    steps = [(f"DNS4EU sur « {a.name} »", f"Set-DnsClientServerAddress -InterfaceIndex {a.index} -ServerAddresses @({servers})")
             for a in ads]
    for ip in prof["v4"] + prof["v6"]:
        steps.append((f"DNS chiffré pour {ip}",
                      f"if (Get-DnsClientDohServerAddress -ServerAddress {_q(ip)} -ErrorAction SilentlyContinue) "
                      f"{{ Set-DnsClientDohServerAddress -ServerAddress {_q(ip)} -DohTemplate {_q(prof['doh'])} "
                      f"-AllowFallbackToUdp $true -AutoUpgrade $true }} else {{ Add-DnsClientDohServerAddress "
                      f"-ServerAddress {_q(ip)} -DohTemplate {_q(prof['doh'])} -AllowFallbackToUdp $true -AutoUpgrade $true }}"))
    steps.append(("Activer le DNS chiffré automatique",
                  "New-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters' "
                  "-Name EnableAutoDoh -Value 2 -PropertyType DWord -Force | Out-Null"))
    steps.append(("Vider le cache DNS", "Clear-DnsClientCache"))
    return steps


def restore_steps(ads: list[Adapter], backup: dict) -> list[tuple[str, str]]:
    steps = []
    for a in ads:
        saved = backup.get(str(a.index)) or backup.get(a.name) or {}
        static = [s for s in (saved.get("static4", "") + "," + saved.get("static6", "")).replace(" ", ",").split(",")
                  if s.strip() and detect_mode([s]) == "box"]
        if static:   # serveurs fixés à la main avant Saint-Lambert : on les remet
            steps.append((f"DNS d'origine sur « {a.name} »", f"Set-DnsClientServerAddress -InterfaceIndex {a.index} "
                                                             f"-ServerAddresses @({', '.join(_q(s) for s in static)})"))
        else:        # cas habituel : DNS donnés automatiquement par la box
            steps.append((f"DNS automatiques (box) sur « {a.name} »",
                          f"Set-DnsClientServerAddress -InterfaceIndex {a.index} -ResetServerAddresses"))
    steps.append(("Vider le cache DNS", "Clear-DnsClientCache"))
    return steps


def save_backup(ads: list[Adapter]) -> None:
    """Sauvegarde la configuration d'origine (une seule fois, avant le premier passage à DNS4EU)."""
    if BACKUP_FILE.exists():
        return
    write_json(BACKUP_FILE, {str(a.index): {"name": a.name, "static4": a.static4, "static6": a.static6,
                                            "v4": a.v4, "v6": a.v6} for a in ads if a.mode == "box"})


def set_mode(mode: str) -> list:
    """Applique « box », « protective » ou « noads » (une demande administrateur)."""
    from . import defender_control as dc
    ads = adapters()
    if not ads and not DEMO:
        raise RuntimeError("Aucune carte réseau physique trouvée")
    if mode == "box":
        steps = restore_steps(ads, read_json(BACKUP_FILE, {}) or {})
    else:
        save_backup(ads)
        steps = apply_steps(mode, ads)
    results = dc.run_elevated(steps)
    if mode == "box" and all(r.ok for r in results):
        BACKUP_FILE.unlink(missing_ok=True)
    return results


def test_resolution() -> bool:
    """Vérifie qu'Internet répond toujours (deux domaines courants)."""
    if DEMO:
        return True
    if not IS_WINDOWS:
        return False
    out = _ps("$ok = 0; foreach ($d in 'europa.eu', 'wikipedia.org') { try { Resolve-DnsName $d -DnsOnly "
              "-QuickTimeout -ErrorAction Stop | Out-Null; $ok++ } catch {} }; $ok", timeout=30)
    try:
        return int(out or 0) >= 1
    except ValueError:
        return False
