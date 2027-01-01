"""Bilan de sécurité de Windows : les protections du système, vérifiées d'un coup d'œil.

Tout est lu SANS droits administrateur (registre, WMI, Centre de sécurité, historique Windows Update),
pour que le bilan fonctionne aussi depuis un compte standard. Les corrections, elles, passent soit par
la page Windows concernée, soit par une seule demande administrateur.

La barre des tâches refait le bilan toutes les 6 heures et crée une alerte si un point qui était
correct se dégrade (pare-feu coupé, Defender désactivé, DNS4EU remplacé…) : c'est souvent le signe
qu'un programme a touché aux réglages de sécurité.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .config import APP_DIR, FileLock, read_json, write_json
from .paths import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"
LAST_FILE = APP_DIR / "posture_last.json"

OK, WARN, BAD, UNKNOWN = "ok", "warn", "bad", "unknown"
STATUS_LABEL = {OK: "Correct", WARN: "À améliorer", BAD: "À corriger", UNKNOWN: "Inconnu"}

# Points surveillés par la barre des tâches : une dégradation crée une alerte.
WATCHED = ("defender", "firewall", "uac", "hvci", "secureboot", "bitlocker", "smartscreen", "dns", "remote", "hijack")

ORDER = ("defender", "updates", "software", "drivers", "firewall", "uac", "account", "remote", "lockout", "hvci", "lsa",
         "secureboot", "bitlocker", "smartscreen", "dns", "hijack")


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    action: str = ""          # identifiant pour fix() ; vide = rien à faire depuis Saint-Lambert
    action_label: str = ""
    action2: str = ""         # second bouton facultatif (ex. « C'est la dernière version »)
    action2_label: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    date: float = 0.0
    windows: str = ""

    @property
    def known(self) -> list[Check]:
        return [c for c in self.checks if c.status != UNKNOWN]

    @property
    def score(self) -> tuple[int, int]:
        return sum(1 for c in self.known if c.status == OK), len(self.known)

    def get(self, cid: str) -> Check | None:
        return next((c for c in self.checks if c.id == cid), None)


# ================================================================ lecture (sans droits administrateur)
_READ = r"""
$ErrorActionPreference = 'SilentlyContinue'
function RegV($p, $n) { try { (Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop).$n } catch { $null } }
$r = @{}
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$r.edition = RegV $cv 'EditionID'; $r.product = RegV $cv 'ProductName'
$r.display_version = RegV $cv 'DisplayVersion'; $r.build = RegV $cv 'CurrentBuild'; $r.ubr = RegV $cv 'UBR'

# Defender
$mp = Get-MpComputerStatus
if ($mp) { $r.defender = @{ mode = [string]$mp.AMRunningMode; realtime = [bool]$mp.RealTimeProtectionEnabled;
  tamper = [bool]$mp.IsTamperProtected; sig_age = [int]$mp.AntivirusSignatureAge } }
$r.av_products = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [string]$_.displayName })
$r.fw_products = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { [string]$_.displayName })

# Intégrité de la mémoire (HVCI) et protection LSA
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
if ($dg) { $r.hvci_running = [bool](@($dg.SecurityServicesRunning) -contains 2) }
$r.hvci_enabled = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
$r.lsa_ppl = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
$r.lsa_ppl_boot = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPLBoot'

# Démarrage sécurisé
$r.firmware = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
$r.secureboot = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'

# BitLocker / chiffrement de l'appareil (lecture possible sans droits via l'Explorateur)
try { $r.bitlocker = (New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}

# Pare-feu
$r.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name = [string]$_.Name; enabled = [string]$_.Enabled } })
if ($r.firewall.Count -eq 0) {
  $fp = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
  $r.firewall = @(foreach ($n in 'DomainProfile', 'StandardProfile', 'PublicProfile') {
    @{ name = $n; enabled = [string](RegV "$fp\$n" 'EnableFirewall') } })
}

# Contrôle des comptes (UAC) et type de compte
$sp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$r.uac = @{ lua = RegV $sp 'EnableLUA'; admin = RegV $sp 'ConsentPromptBehaviorAdmin';
  user = RegV $sp 'ConsentPromptBehaviorUser'; secure = RegV $sp 'PromptOnSecureDesktop' }
$r.user_is_admin = [bool]((whoami /groups) -match 'S-1-5-32-544')

# SmartScreen
$r.smartscreen = RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
$r.smartscreen_policy = RegV 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'

# Accès à distance et ports ouverts à tout le réseau
$r.rdp_deny = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$r.ra_allow = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
$sv = Get-Service sshd -ErrorAction SilentlyContinue; if ($sv) { $r.sshd = [string]$sv.Status }
$r.listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' } |
  ForEach-Object { @{ port = [int]$_.LocalPort; name = [string](Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } })
$na = @(net accounts 2>$null) | Where-Object { $_ -match '^\s*(Lockout threshold|Seuil de verrouillage)' } | Select-Object -First 1
if ($na) { $r.lockout = ($na -split ':', 2)[1].Trim() }

# Détournement de connexion : fichier hosts, proxy
$r.hosts = @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
  Where-Object { $_ -match '^\s*[^#\s]' } | ForEach-Object { ($_ -split '#', 2)[0].Trim() })
$is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$r.proxy = @{ enable = RegV $is 'ProxyEnable'; server = [string](RegV $is 'ProxyServer'); pac = [string](RegV $is 'AutoConfigURL') }
$r.winhttp = (@(netsh winhttp show proxy 2>$null) -join ' ').Trim()

# Windows Update : dernière mise à jour installée (hors signatures Defender), redémarrage, pause
try {
  $h = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $h.GetTotalHistoryCount()
  if ($n -gt 0) {
    $last = $h.QueryHistory(0, [Math]::Min($n, 200)) | Where-Object {
      $_.ResultCode -eq 2 -and $_.Operation -eq 1 -and $_.Title -notmatch '2267602|Defender|Intelligence|Antivirus' } |
      Sort-Object Date -Descending | Select-Object -First 1
    if ($last) { $r.wu_last = $last.Date.ToString('yyyy-MM-ddTHH:mm:ssZ'); $r.wu_last_title = [string]$last.Title }
  }
} catch {}
$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf) { $r.hotfix_last = $hf.InstalledOn.ToUniversalTime().ToString('o') }
$r.reboot_pending = [bool](Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$r.wu_paused_until = RegV 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime'

# Pilotes : proposés par Windows Update (dernière recherche faite par Windows, sans aller sur Internet),
# pilotes graphiques, BIOS
try {
  $se = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $se.Online = $false
  $r.wu_drivers = @($se.Search("IsInstalled=0 and Type='Driver' and IsHidden=0").Updates | ForEach-Object { [string]$_.Title })
} catch {}
$r.gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { @{ name = [string]$_.Name; version = [string]$_.DriverVersion;
  vendor = [string]$_.AdapterCompatibility; date = $(if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { '' }) } })
$b = Get-CimInstance Win32_BIOS
if ($b) { $r.bios = @{ version = [string]$b.SMBIOSBIOSVersion; date = $(if ($b.ReleaseDate) { $b.ReleaseDate.ToString('yyyy-MM-dd') } else { '' }) } }
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs) { $r.maker = [string]$cs.Manufacturer; $r.model = [string]$cs.Model }

ConvertTo-Json -InputObject $r -Depth 4 -Compress
"""

DEMO_RAW = {
    "edition": "Core", "product": "Windows 11 Famille", "display_version": "25H2", "build": "26200", "ubr": 7462,
    "defender": {"mode": "Normal", "realtime": True, "tamper": True, "sig_age": 0},
    "av_products": ["Windows Defender"], "fw_products": [],
    "hvci_running": False, "hvci_enabled": 0, "lsa_ppl": 2, "firmware": 2, "secureboot": 1, "bitlocker": 8,
    "firewall": [{"name": "Domain", "enabled": "True"}, {"name": "Private", "enabled": "True"},
                 {"name": "Public", "enabled": "True"}],
    "uac": {"lua": 1, "admin": 5, "user": 3, "secure": 1}, "user_is_admin": False, "smartscreen": "Warn",
    "wu_last": "2026-12-10T18:00:00Z", "reboot_pending": False, "dns_mode": "protective",
    "rdp_deny": 1, "ra_allow": 0, "listen": [{"port": 135, "name": "svchost"}, {"port": 445, "name": "System"}],
    "lockout": "10", "hosts": ["127.0.0.1 kubernetes.docker.internal"], "proxy": {"enable": 0, "server": "", "pac": ""},
    "winhttp": "Paramètres actuels du proxy WinHTTP : Accès direct (aucun serveur proxy).",
    "software": {"count": 3, "names": ["Mozilla Firefox", "7-Zip", "Docker Desktop"]},
    "wu_drivers": [], "maker": "ASUSTeK COMPUTER INC.", "model": "TUF Gaming FX706LI_FX706LI",
    "gpus": [{"name": "Intel(R) UHD Graphics", "version": "31.0.101.2146", "vendor": "Intel Corporation",
              "date": "2026-11-20"},
             {"name": "NVIDIA GeForce GTX 1650 Ti", "version": "32.0.16.1062", "vendor": "NVIDIA", "date": "2026-10-02"}],
    "bios": {"version": "FX706LI.310", "date": "2022-06-15"},
    "drivers_ack": {"bios": "FX706LI.310"},
}


def _ps(script: str, timeout: int = 90) -> str:
    enc = base64.b64encode(("[Console]::OutputEncoding = [Text.Encoding]::UTF8;" + script).encode("utf-16-le")).decode()
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    return p.stdout.decode("utf-8", errors="replace").strip()


def read_raw(with_dns: bool = True) -> dict:
    if DEMO:
        return dict(DEMO_RAW)
    if not IS_WINDOWS:
        return {}
    try:
        raw = json.loads(_ps(_READ) or "{}")
    except (json.JSONDecodeError, OSError, subprocess.TimeoutExpired):
        raw = {}
    try:
        from . import software
        last = software.load_last()
        if last is not None:
            raw["software"] = {"count": len(last[0]), "names": [k.name for k in last[0]][:5], "date": last[1]}
    except Exception:
        pass
    try:
        from . import config as _cfg
        raw["drivers_ack"] = _cfg.load().get("drivers_ack") or {}
    except Exception:
        pass
    if with_dns:
        try:
            from . import dns_protect
            ads = dns_protect.adapters()
            if ads:
                raw["dns_mode"] = dns_protect.current_mode(ads)
        except Exception:
            pass
    return raw


# ================================================================ évaluation (pure, testable partout)
def _int(v, default=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _parse_date(s) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _days_since(d: datetime, now: datetime) -> int:
    return max(0, (now - d).days)


def _is_home(raw: dict) -> bool:
    return str(raw.get("edition") or "").lower().startswith("core")


def _defender(raw: dict) -> Check:
    t = "Antivirus (Microsoft Defender)"
    d = raw.get("defender")
    if not d:
        others = [p for p in raw.get("av_products") or [] if "defender" not in p.lower()]
        if others:
            return Check("defender", t, WARN, f"Defender ne répond pas ; antivirus déclaré : {', '.join(others)}.")
        return Check("defender", t, UNKNOWN, "État de Defender illisible.")
    if str(d.get("mode", "")).lower() not in ("normal", ""):
        return Check("defender", t, BAD, f"Defender n'est pas l'antivirus actif (mode « {d.get('mode')} »).",
                     "open:windowsdefender://threat", "Ouvrir")
    if not d.get("realtime"):
        return Check("defender", t, BAD, "La protection en temps réel est COUPÉE.",
                     "open:windowsdefender://threatsettings", "Ouvrir")
    if not d.get("tamper"):
        return Check("defender", t, WARN, "La protection contre les falsifications est désactivée : un programme "
                     "malveillant pourrait couper Defender.", "open:windowsdefender://threatsettings", "Ouvrir")
    age = _int(d.get("sig_age"), 0)
    if age >= 3:
        return Check("defender", t, WARN, f"Signatures vieilles de {age} jours.", "signatures", "Mettre à jour")
    return Check("defender", t, OK, "Temps réel actif, protection contre les falsifications active, signatures à jour.")


def _updates(raw: dict, now: datetime) -> Check:
    t = "Mises à jour Windows"
    ver = " ".join(str(x) for x in (raw.get("display_version"), f"build {raw.get('build')}.{raw.get('ubr')}"
                                    if raw.get("build") else "") if x)
    dates = [d for d in (_parse_date(raw.get("wu_last")), _parse_date(raw.get("hotfix_last"))) if d]
    paused = _parse_date(raw.get("wu_paused_until"))
    action = ("open:ms-settings:windowsupdate", "Ouvrir Windows Update")
    if paused and paused > now:
        return Check("updates", t, WARN, f"Mises à jour EN PAUSE jusqu'au {paused.astimezone().strftime('%d/%m/%Y')}. "
                     f"Windows {ver}.".strip(), *action)
    if not dates:
        return Check("updates", t, UNKNOWN, f"Date de la dernière mise à jour inconnue. Windows {ver}.".strip(), *action)
    days = _days_since(max(dates), now)
    when = "aujourd'hui" if days == 0 else "hier" if days == 1 else f"il y a {days} jours"
    if raw.get("reboot_pending"):
        return Check("updates", t, WARN, f"Redémarrage en attente pour terminer une mise à jour (dernière : {when}).",
                     *action)
    if days > 60:
        return Check("updates", t, BAD, f"Aucune mise à jour installée depuis {days} jours. Windows {ver}.", *action)
    if days > 35:
        return Check("updates", t, WARN, f"Dernière mise à jour {when} (Microsoft en publie une par mois). "
                     f"Windows {ver}.", *action)
    return Check("updates", t, OK, f"Dernière mise à jour installée {when}. Windows {ver}.".strip())


def _software(raw: dict) -> Check:
    t = "Logiciels à jour"
    sw = raw.get("software")
    act = ("page:software", "Voir")
    if not sw:
        return Check("software", t, UNKNOWN, "Pas encore vérifié (page Logiciels).", "page:software", "Vérifier")
    n = int(sw.get("count", 0))
    if n == 0:
        return Check("software", t, OK, "Tous les logiciels suivis par winget sont à jour.")
    names = ", ".join(sw.get("names", [])[:3]) + ("…" if n > 3 else "")
    return Check("software", t, WARN, f"{n} logiciel{'s' if n > 1 else ''} à mettre à jour : {names}. Les failles "
                 "des logiciels non mis à jour sont la première porte d'entrée des attaques.", *act)


GPU_MAX_DAYS = 730          # pilote graphique de plus de 2 ans
BIOS_MAX_DAYS = 3 * 365     # BIOS de plus de 3 ans
VIRTUAL_GPU = re.compile(r"microsoft basic|remote|virtual|parsec|displaylink|citrix|vmware|hyper-v|idd|spacedesk", re.I)
GPU_SITES = (("nvidia", "https://www.nvidia.com/fr-fr/software/nvidia-app/", "Application NVIDIA"),
             ("intel", "https://www.intel.com/content/www/us/en/support/detect.html", "Intel Driver & Support Assistant"),
             ("amd", "https://www.amd.com/fr/support/download/drivers.html", "AMD Software"),
             ("advanced micro", "https://www.amd.com/fr/support/download/drivers.html", "AMD Software"))
BIOS_SITES = (("asus", "https://www.asus.com/fr/support/download-center/", "MyASUS / site ASUS"),
              ("lenovo", "https://pcsupport.lenovo.com/", "Lenovo Vantage / site Lenovo"),
              ("hewlett", "https://support.hp.com/be-fr/drivers", "HP Support Assistant"),
              ("hp", "https://support.hp.com/be-fr/drivers", "HP Support Assistant"),
              ("dell", "https://www.dell.com/support/home/fr-be", "Dell SupportAssist"),
              ("acer", "https://www.acer.com/be-fr/support/drivers-and-manuals", "site Acer"),
              ("micro-star", "https://www.msi.com/support/download", "MSI Center"),
              ("msi", "https://www.msi.com/support/download", "MSI Center"),
              ("gigabyte", "https://www.gigabyte.com/fr/Support", "site Gigabyte"),
              ("microsoft", "ms-settings:windowsupdate", "Windows Update (Surface)"))


def _site(name: str, table) -> tuple[str, str] | None:
    n = (name or "").lower()
    for key, url, label in table:
        if re.search(rf"\b{re.escape(key)}", n):
            return url, label
    return None


def _fmt_date(d: datetime) -> str:
    return d.strftime("%d/%m/%Y")


def _age(days: int) -> str:
    return f"{days // 365} an{'s' if days >= 730 else ''}" if days >= 365 else f"{days // 30} mois"


def _drivers(raw: dict, now: datetime) -> Check:
    """Pilotes proposés par Windows Update, pilote graphique trop ancien, BIOS très ancien.
    Saint-Lambert ne peut pas connaître la dernière version de chaque fabricant : il se fie à l'âge. Une version
    confirmée « dernière version » par l'utilisateur n'est plus signalée (tant qu'elle ne change pas)."""
    t = "Pilotes et BIOS"
    if not any(k in raw for k in ("wu_drivers", "gpus", "bios")):
        return Check("drivers", t, UNKNOWN, "Pilotes illisibles.")
    ack = raw.get("drivers_ack") or {}
    ack_gpu = ack.get("gpu") or {}
    problems: list[str] = []
    fine: list[str] = []
    action = ("", "")
    to_ack: dict = {}

    pending = [x for x in raw.get("wu_drivers") or [] if x]
    if pending:
        names = ", ".join(pending[:2]) + ("…" if len(pending) > 2 else "")
        problems.append(f"{len(pending)} pilote{'s' if len(pending) > 1 else ''} proposé{'s' if len(pending) > 1 else ''}"
                        f" par Windows Update : {names}.")
        action = ("open:ms-settings:windowsupdate-optionalupdates", "Ouvrir Windows Update")
    elif "wu_drivers" in raw:
        fine.append("aucun pilote en attente dans Windows Update")

    for g in raw.get("gpus") or []:
        name = str(g.get("name") or "").strip()
        if not name or VIRTUAL_GPU.search(name):
            continue
        d = _parse_date(g.get("date"))
        short = re.sub(r"\((R|TM)\)", "", name).strip()
        if not d:
            continue
        days = _days_since(d, now)
        if days > GPU_MAX_DAYS and ack_gpu.get(name) != g.get("version"):
            problems.append(f"pilote graphique {short} du {_fmt_date(d)} ({_age(days)}) : les pilotes graphiques "
                            "reçoivent régulièrement des correctifs de sécurité.")
            site = _site(f"{g.get('vendor')} {name}", GPU_SITES)
            if site and not action[0]:
                action = ("open:" + site[0], site[1])
            to_ack.setdefault("gpu", {})[name] = g.get("version")
        else:
            fine.append(f"{short} du {_fmt_date(d)}")

    b = raw.get("bios") or {}
    bd = _parse_date(b.get("date"))
    if bd:
        days = _days_since(bd, now)
        ver = b.get("version") or "?"
        if days > BIOS_MAX_DAYS and ack.get("bios") != b.get("version"):
            problems.append(f"BIOS {ver} du {_fmt_date(bd)} ({_age(days)}) : vérifiez chez le fabricant s'il existe "
                            "une version plus récente (elle corrige des failles du processeur).")
            site = _site(raw.get("maker", ""), BIOS_SITES)
            if site and not action[0]:
                action = ("open:" + site[0], site[1])
            to_ack["bios"] = b.get("version")
        else:
            fine.append(f"BIOS {ver}" + (" (dernière version confirmée)" if ack.get("bios") == b.get("version")
                                          and days > BIOS_MAX_DAYS else f" du {_fmt_date(bd)}"))

    if not problems:
        txt = "; ".join(fine) or "rien à signaler"
        return Check("drivers", t, OK, txt[0].upper() + txt[1:] + ".")
    detail = " ".join(p[0].upper() + p[1:] for p in problems)
    n_ack = len(to_ack.get("gpu") or {}) + (1 if to_ack.get("bios") else 0)
    ack2 = ("ack:" + json.dumps(to_ack, ensure_ascii=False),
            "Ce sont les dernières versions" if n_ack > 1 else "C'est la dernière version") if to_ack else ("", "")
    if not action[0] and ack2[0]:
        action, ack2 = ack2, ("", "")
    return Check("drivers", t, WARN, detail, action[0], action[1], ack2[0], ack2[1])


def ack_drivers(versions: dict) -> None:
    """Retient les versions confirmées « dernière version » (BIOS, pilotes graphiques)."""
    from . import config as _cfg

    def upd(c):
        a = dict(c.get("drivers_ack") or {})
        if versions.get("bios"):
            a["bios"] = versions["bios"]
        if versions.get("gpu"):
            a["gpu"] = {**(a.get("gpu") or {}), **versions["gpu"]}
        c["drivers_ack"] = a
    _cfg.update(upd)


# Ports d'accès à distance qui ne devraient jamais écouter sur un PC personnel
REMOTE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "Bureau à distance", 5800: "VNC", 5900: "VNC", 5901: "VNC",
                5938: "TeamViewer", 7070: "AnyDesk"}
WINDOWS_LISTENERS = {"svchost", "lsass", "wininit", "services", "spoolsv", "system", "system idle process", ""}


def _remote(raw: dict) -> Check:
    t = "Accès à distance fermé"
    if "rdp_deny" not in raw and "listen" not in raw:
        return Check("remote", t, UNKNOWN, "État illisible.")
    fix = ("remote", "Fermer (administrateur)")
    rdp_on = _int(raw.get("rdp_deny"), 1) == 0
    ra_on = _int(raw.get("ra_allow"), 0) == 1
    ssh_on = str(raw.get("sshd", "")).lower() == "running"
    listen = raw.get("listen") or []
    risky = sorted({f"{REMOTE_PORTS[l['port']]} (port {l['port']}, {l.get('name') or '?'})"
                    for l in listen if l.get("port") in REMOTE_PORTS and not (l["port"] == 3389 and not rdp_on)})
    others = sorted({f"{l.get('name')} ({l['port']})" for l in listen
                     if str(l.get("name", "")).lower() not in WINDOWS_LISTENERS and l.get("port") not in REMOTE_PORTS
                     and not 49664 <= int(l.get("port", 0)) <= 49700})
    if rdp_on:
        return Check("remote", t, BAD, "Le Bureau à distance est ACTIVÉ : c'est la porte d'entrée n° 1 des attaques "
                     "par mots de passe devinés. Inutile sur un PC personnel.", *fix)
    if risky:
        return Check("remote", t, BAD, "Accès à distance ouvert sur le réseau : " + ", ".join(risky) + ".", *fix)
    if ra_on or ssh_on:
        what = " et ".join(x for x, on in (("l'Assistance à distance (utilisée dans les arnaques au faux support)", ra_on),
                                           ("le serveur SSH", ssh_on)) if on)
        return Check("remote", t, WARN, f"Activé : {what}.", *fix)
    note = f" Programmes joignables depuis le réseau local : {', '.join(others[:5])}." if others else ""
    return Check("remote", t, OK, "Bureau à distance et Assistance à distance désactivés, aucun accès à distance "
                 "ouvert." + note)


def _lockout(raw: dict) -> Check:
    t = "Verrouillage après mauvais mots de passe"
    v = str(raw.get("lockout") or "").strip()
    if not v:
        return Check("lockout", t, UNKNOWN, "Réglage illisible.")
    n = _int(v)
    if not n:
        return Check("lockout", t, WARN, "Aucun verrouillage : un programme peut essayer des milliers de mots de passe "
                     "sur les comptes de ce PC (dont l'administrateur).", "lockout", "Activer (administrateur)")
    return Check("lockout", t, OK, f"Un compte est bloqué temporairement après {n} mauvais mots de passe : deviner un "
                 "mot de passe devient impossible." if n <= 10 else f"Verrouillage après {n} essais.")


SENSITIVE = re.compile(r"(google|gmail|microsoft|windowsupdate|live\.com|office|outlook|apple|icloud|paypal|amazon|"
                       r"facebook|github|abuse\.ch|bank|banque|belfius|ing\.be|bnpparibas|kbc|argenta|itsme|myminfin|"
                       r"proximus|voo|orange|nextcloud|ovh|dns4eu|joindns4eu)", re.I)
HOSTS_OK = re.compile(r"(^|\s)(localhost|localhost\.localdomain|broadcasthost|host\.docker\.internal|"
                      r"gateway\.docker\.internal|kubernetes\.docker\.internal|[\w.-]+\.(local|localhost|internal|lan|test))(\s|$)",
                      re.I)
LOOPBACK = re.compile(r"^(127\.\d+\.\d+\.\d+|::1|0\.0\.0\.0)$")


def _hijack(raw: dict) -> Check:
    t = "Connexion non détournée"
    if "hosts" not in raw and "proxy" not in raw:
        return Check("hijack", t, UNKNOWN, "État illisible.")
    redirects, blocks = [], 0
    for line in raw.get("hosts") or []:
        parts = line.split()
        if len(parts) < 2:
            continue
        ip, names = parts[0], parts[1:]
        names = [n for n in names if not HOSTS_OK.search(" " + n + " ")]
        if not names:
            continue
        if LOOPBACK.match(ip):
            blocks += len(names)             # sites bloqués volontairement (anti-pub…)
        else:
            redirects += [(n, ip) for n in names]
    bad = [f"{n} → {ip}" for n, ip in redirects if SENSITIVE.search(n)]
    if bad:
        return Check("hijack", t, BAD, "Le fichier hosts redirige des sites importants vers une autre adresse : "
                     + ", ".join(bad[:4]) + ". Technique classique pour voler des identifiants.",
                     "open:notepad.exe C:\\Windows\\System32\\drivers\\etc\\hosts", "Voir le fichier")
    px = raw.get("proxy") or {}
    proxy = ""
    if _int(px.get("enable"), 0) == 1 and px.get("server"):
        proxy = f"proxy {px['server']}"
    elif px.get("pac"):
        proxy = f"configuration automatique {px['pac']}"
    wh = str(raw.get("winhttp") or "").lower()
    if wh and "direct" not in wh:
        proxy = (proxy + " ; " if proxy else "") + "proxy système (WinHTTP)"
    if proxy:
        return Check("hijack", t, WARN, f"Votre navigation passe par un intermédiaire : {proxy}. Normal en entreprise, "
                     "suspect sur un PC personnel.", "open:ms-settings:network-proxy", "Ouvrir")
    if redirects:
        return Check("hijack", t, WARN, "Le fichier hosts redirige : " + ", ".join(f"{n} → {ip}" for n, ip in redirects[:4])
                     + ". Vérifiez que vous l'avez fait vous-même.",
                     "open:notepad.exe C:\\Windows\\System32\\drivers\\etc\\hosts", "Voir le fichier")
    extra = f" ({blocks} site(s) bloqué(s) volontairement dans le fichier hosts)" if blocks else ""
    return Check("hijack", t, OK, "Aucun proxy imposé, fichier hosts normal" + extra + ".")


def _firewall(raw: dict) -> Check:
    t = "Pare-feu"
    profiles = raw.get("firewall") or []
    names = {"domain": "domaine", "domainprofile": "domaine", "private": "privé", "standardprofile": "privé",
             "public": "public", "publicprofile": "public"}
    known = [p for p in profiles if str(p.get("enabled", "")) != ""]
    if not known:
        return Check("firewall", t, UNKNOWN, "État du pare-feu illisible.")
    off = [names.get(str(p.get("name", "")).lower(), p.get("name", "")) for p in known
           if str(p.get("enabled")).lower() not in ("true", "1")]
    if not off:
        return Check("firewall", t, OK, "Pare-feu Windows actif sur les réseaux publics, privés et de domaine.")
    others = [p for p in raw.get("fw_products") or [] if "windows" not in p.lower()]
    if others:
        return Check("firewall", t, OK, f"Pare-feu Windows coupé ({', '.join(off)}), mais « {', '.join(others)} » "
                     "le remplace.")
    return Check("firewall", t, BAD, f"Pare-feu COUPÉ sur le réseau : {', '.join(off)}.", "firewall",
                 "Activer (administrateur)")


def _uac(raw: dict) -> Check:
    t = "Contrôle des comptes (UAC)"
    u = raw.get("uac") or {}
    lua, admin, secure = _int(u.get("lua")), _int(u.get("admin")), _int(u.get("secure"))
    if lua is None and admin is None:
        return Check("uac", t, UNKNOWN, "Réglage illisible.")
    if lua == 0:
        return Check("uac", t, BAD, "Le contrôle des comptes est DÉSACTIVÉ : tout programme s'exécute sans "
                     "demande. Un redémarrage sera nécessaire après correction.", "uac", "Réactiver (administrateur)")
    if admin == 0:
        return Check("uac", t, WARN, "Les administrateurs obtiennent les droits sans aucune demande.", "uac",
                     "Corriger (administrateur)")
    if secure == 0:
        return Check("uac", t, WARN, "La demande ne s'affiche pas sur le bureau sécurisé (écran assombri) : "
                     "un programme pourrait cliquer « Oui » à votre place.", "uac", "Corriger (administrateur)")
    return Check("uac", t, OK, "Actif : toute action administrateur demande une confirmation sur le bureau sécurisé.")


def _account(raw: dict) -> Check:
    t = "Compte utilisé au quotidien"
    if "user_is_admin" not in raw:
        return Check("account", t, UNKNOWN, "Type de compte inconnu.")
    if raw["user_is_admin"]:
        return Check("account", t, WARN, "Vous travaillez avec un compte administrateur. Un compte standard "
                     "(mot de passe admin demandé pour les installations) bloque beaucoup d'attaques.")
    return Check("account", t, OK, "Compte standard : les installations demandent le mot de passe administrateur.")


def _hvci(raw: dict) -> Check:
    t = "Intégrité de la mémoire"
    running, enabled = raw.get("hvci_running"), _int(raw.get("hvci_enabled"))
    act = ("open:windowsdefender://coreisolation", "Ouvrir l'isolation du noyau")
    if running:
        return Check("hvci", t, OK, "Active : les pilotes malveillants ne peuvent pas s'injecter dans le noyau.")
    if enabled == 1:
        return Check("hvci", t, WARN, "Activée, mais pas encore en fonction : redémarrez le PC.")
    if running is None and enabled is None:
        return Check("hvci", t, UNKNOWN, "État illisible.", *act)
    return Check("hvci", t, BAD, "Désactivée. Windows vérifie les pilotes incompatibles avant de l'activer "
                 "(redémarrage nécessaire).", *act)


def _lsa(raw: dict) -> Check:
    t = "Protection de l'autorité de sécurité locale (LSA)"
    v = _int(raw.get("lsa_ppl"))
    if v is None:
        v = _int(raw.get("lsa_ppl_boot"))
    if v in (1, 2):
        return Check("lsa", t, OK, "Active : les mots de passe en mémoire sont protégés contre les voleurs d'identifiants.")
    return Check("lsa", t, WARN, "Désactivée : un programme malveillant pourrait lire les identifiants en mémoire "
                 "(redémarrage nécessaire après activation).", "open:windowsdefender://coreisolation",
                 "Ouvrir l'isolation du noyau")


def _secureboot(raw: dict) -> Check:
    t = "Démarrage sécurisé (Secure Boot)"
    fw, sb = _int(raw.get("firmware")), _int(raw.get("secureboot"))
    if fw == 1:
        return Check("secureboot", t, BAD, "Le PC démarre en mode BIOS hérité : le démarrage sécurisé est impossible. "
                     "Le passage en UEFI se fait dans le BIOS (à préparer, ne pas improviser).")
    if sb == 1:
        return Check("secureboot", t, OK, "Actif : seul un système de démarrage signé peut se lancer (pas de bootkit).")
    if sb == 0:
        return Check("secureboot", t, BAD, "Désactivé. Il s'active dans le BIOS/UEFI du PC (sur ASUS : touche F2 "
                     "au démarrage → Security ou Boot → Secure Boot).")
    return Check("secureboot", t, UNKNOWN, "État illisible.")


BITLOCKER_STATES = {1: "on", 6: "on", 2: "off", 3: "encrypting", 4: "decrypting", 5: "suspended", 8: "waiting", 0: "none"}


def _bitlocker(raw: dict) -> Check:
    t = "Chiffrement du disque (BitLocker)"
    state = BITLOCKER_STATES.get(_int(raw.get("bitlocker"), -1))
    home = _is_home(raw)
    name = "le chiffrement de l'appareil" if home else "BitLocker"
    act = ("open:ms-settings:deviceencryption", "Ouvrir") if home else \
        ("open:control.exe /name Microsoft.BitLockerDriveEncryption", "Ouvrir BitLocker")
    key = " Gardez la clé de récupération : account.microsoft.com/devices/recoverykey."
    if state == "on":
        return Check("bitlocker", t, OK, f"Disque système chiffré : en cas de vol, vos fichiers restent illisibles.{key}")
    if state == "encrypting":
        return Check("bitlocker", t, OK, "Chiffrement en cours.")
    if state == "suspended":
        return Check("bitlocker", t, WARN, "Chiffrement SUSPENDU (souvent après une mise à jour du BIOS) : "
                     "la protection reprend au prochain redémarrage, sinon réactivez-la.", *act)
    if state == "waiting":
        return Check("bitlocker", t, WARN, f"Disque chiffré mais {name} n'est pas activé : la clé n'est protégée "
                     "par rien. Activez-le (connexion au compte Microsoft, qui garde la clé de secours).", *act)
    if state in ("off", "decrypting"):
        return Check("bitlocker", t, BAD, f"Disque système NON chiffré : un voleur lirait tous vos fichiers. Activez "
                     f"{name}.{key}", *act)
    if state == "none":
        return Check("bitlocker", t, WARN, "Ce disque ne peut pas être chiffré par Windows.")
    return Check("bitlocker", t, UNKNOWN, "État illisible.", *act)


def _smartscreen(raw: dict) -> Check:
    t = "SmartScreen (programmes et fichiers inconnus)"
    pol = _int(raw.get("smartscreen_policy"))
    v = str(raw.get("smartscreen") or "").lower()
    act = ("open:windowsdefender://appbrowser", "Ouvrir")
    if pol == 0 or v == "off":
        return Check("smartscreen", t, BAD, "Désactivé : les programmes téléchargés inconnus ne sont plus vérifiés.", *act)
    return Check("smartscreen", t, OK, "Actif : Windows prévient avant d'ouvrir un programme inconnu ou mal réputé.")


def _dns(raw: dict) -> Check:
    t = "Navigation protégée (DNS4EU)"
    mode = raw.get("dns_mode")
    if mode in ("protective", "noads"):
        extra = " avec anti-pub" if mode == "noads" else ""
        return Check("dns", t, OK, f"DNS4EU actif{extra} : les sites malveillants connus sont bloqués.")
    if mode is None:
        return Check("dns", t, UNKNOWN, "Configuration DNS illisible.")
    return Check("dns", t, WARN, "DNS de la box : aucun filtrage des sites dangereux." if mode == "box"
                 else "Configuration DNS différente selon la carte réseau.", "page:network", "Régler")


def evaluate(raw: dict, now: datetime | None = None) -> Report:
    now = now or datetime.now(timezone.utc)
    checks = [_defender(raw), _updates(raw, now), _software(raw), _drivers(raw, now), _firewall(raw), _uac(raw), _account(raw), _remote(raw),
              _lockout(raw), _hvci(raw), _lsa(raw), _secureboot(raw), _bitlocker(raw), _smartscreen(raw), _dns(raw),
              _hijack(raw)]
    product = str(raw.get("product") or "")
    if _int(raw.get("build"), 0) >= 22000:   # Windows 11 garde « Windows 10 » dans ProductName (registre jamais mis à jour)
        product = product.replace("Windows 10", "Windows 11")
    win = " ".join(str(x) for x in (product, raw.get("display_version")) if x)
    return Report(checks, time.time(), win)


def collect() -> Report:
    return evaluate(read_raw())


# ================================================================ corrections
FIREWALL_STEP = ("Activer le pare-feu", "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
REMOTE_STEPS = [
    ("Désactiver le Bureau à distance", "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
                                        "-Name fDenyTSConnections -Value 1 -Type DWord"),
    ("Fermer le Bureau à distance dans le pare-feu",
     "Disable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue"),
    ("Désactiver l'Assistance à distance", "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Remote "
                                           "Assistance' -Name fAllowToGetHelp -Value 0 -Type DWord"),
    ("Arrêter le serveur SSH", "if (Get-Service sshd -ErrorAction SilentlyContinue) { Stop-Service sshd -Force; "
                               "Set-Service sshd -StartupType Disabled }"),
]
LOCKOUT_STEPS = [("Verrouillage après 10 mauvais mots de passe",
                  "net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15 | Out-Null")]
UAC_STEPS = [
    ("Activer le contrôle des comptes", "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
                                        "\\Policies\\System' -Name EnableLUA -Value 1 -Type DWord"),
    ("Demande de confirmation pour les administrateurs",
     "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
     "-Name ConsentPromptBehaviorAdmin -Value 5 -Type DWord"),
    ("Bureau sécurisé", "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies"
                        "\\System' -Name PromptOnSecureDesktop -Value 1 -Type DWord"),
]


def _open(target: str) -> None:
    if not IS_WINDOWS:
        return
    if target.startswith("control.exe"):
        subprocess.Popen(target.split(" "), creationflags=CREATE_NO_WINDOW)
    elif target.startswith("notepad.exe"):
        subprocess.Popen(target.split(" ", 1))
    else:
        os.startfile(target)  # type: ignore[attr-defined]


def fix(action: str) -> str:
    """Exécute la correction proposée. Retourne un message pour l'utilisateur.
    Les actions « page:… » sont gérées par la fenêtre de réglages."""
    if action.startswith("open:"):
        if not DEMO:
            _open(action[5:])
        return "Page Windows ouverte : faites le réglage là, puis « Vérifier à nouveau »."
    if action.startswith("ack:"):
        ack_drivers(json.loads(action[4:]))
        return "Noté : cette version ne sera plus signalée (sauf si elle change)."
    if action == "signatures":
        from . import defender
        r = defender.update_signatures()
        return r.detail or "Signatures mises à jour."
    if action in ("firewall", "uac", "remote", "lockout"):
        from . import defender_control as dc
        steps = {"firewall": [FIREWALL_STEP], "uac": UAC_STEPS, "remote": REMOTE_STEPS, "lockout": LOCKOUT_STEPS}[action]
        bad = [r for r in dc.run_elevated(steps) if not r.ok]
        if bad:
            raise RuntimeError(bad[0].message or "Échec de la commande administrateur")
        return "Corrigé." + (" Redémarrez le PC pour terminer." if action == "uac" else "")
    raise ValueError(f"Action inconnue : {action}")


# ================================================================ surveillance (barre des tâches)
def load_last() -> dict:
    return read_json(LAST_FILE, {}) or {}


def save(report: Report) -> None:
    with FileLock("posture"):
        write_json(LAST_FILE, {"date": report.date, "windows": report.windows,
                               "checks": [c.to_dict() for c in report.checks]})
    from . import journal
    ok, total = report.score
    journal.record("bilan", f"{ok}/{total}", ok=ok, total=total,
                   issues={c.id: c.status for c in report.checks if c.status in (WARN, BAD)})


def last_report() -> Report | None:
    d = load_last()
    if not d.get("checks"):
        return None
    return Report([Check(**c) for c in d["checks"]], d.get("date", 0), d.get("windows", ""))


_RANK = {OK: 0, WARN: 1, BAD: 2}


def regressions(previous: Report | None, current: Report) -> list[Check]:
    """Points surveillés qui se sont dégradés depuis le bilan précédent (ok → à améliorer/à corriger, etc.)."""
    if previous is None:
        return []
    out = []
    for c in current.checks:
        if c.id not in WATCHED or c.status not in _RANK:
            continue
        p = previous.get(c.id)
        if p is not None and p.status in _RANK and _RANK[c.status] > _RANK[p.status]:
            out.append(c)
    return out


def resolved(alert_check: dict, current: Report) -> bool:
    """Une alerte de bilan est close quand le point est revenu à un meilleur état que celui signalé."""
    c = current.get(alert_check.get("id", ""))
    if c is None or c.status not in _RANK or alert_check.get("status") not in _RANK:
        return False
    return _RANK[c.status] < _RANK[alert_check["status"]]


def close_fixed_alerts(current: Report) -> int:
    from . import alerts
    n = 0
    for a in alerts.pending():
        if a.get("kind") == "posture" and resolved(a.get("data", {}).get("check", {}), current):
            alerts.resolve(a["id"])
            n += 1
    return n
