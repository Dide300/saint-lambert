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
WATCHED = ("defender", "firewall", "uac", "hvci", "secureboot", "bitlocker", "smartscreen", "dns")

ORDER = ("defender", "updates", "software", "firewall", "uac", "account", "hvci", "lsa", "secureboot", "bitlocker",
         "smartscreen", "dns")


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    action: str = ""          # identifiant pour fix() ; vide = rien à faire depuis Saint-Lambert
    action_label: str = ""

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
    "software": {"count": 3, "names": ["Mozilla Firefox", "7-Zip", "Docker Desktop"]},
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
    checks = [_defender(raw), _updates(raw, now), _software(raw), _firewall(raw), _uac(raw), _account(raw), _hvci(raw), _lsa(raw),
              _secureboot(raw), _bitlocker(raw), _smartscreen(raw), _dns(raw)]
    product = str(raw.get("product") or "")
    if _int(raw.get("build"), 0) >= 22000:   # Windows 11 garde « Windows 10 » dans ProductName (registre jamais mis à jour)
        product = product.replace("Windows 10", "Windows 11")
    win = " ".join(str(x) for x in (product, raw.get("display_version")) if x)
    return Report(checks, time.time(), win)


def collect() -> Report:
    return evaluate(read_raw())


# ================================================================ corrections
FIREWALL_STEP = ("Activer le pare-feu", "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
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
    else:
        os.startfile(target)  # type: ignore[attr-defined]


def fix(action: str) -> str:
    """Exécute la correction proposée. Retourne un message pour l'utilisateur.
    Les actions « page:… » sont gérées par la fenêtre de réglages."""
    if action.startswith("open:"):
        if not DEMO:
            _open(action[5:])
        return "Page Windows ouverte : faites le réglage là, puis « Vérifier à nouveau »."
    if action == "signatures":
        from . import defender
        r = defender.update_signatures()
        return r.detail or "Signatures mises à jour."
    if action in ("firewall", "uac"):
        from . import defender_control as dc
        steps = [FIREWALL_STEP] if action == "firewall" else UAC_STEPS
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
