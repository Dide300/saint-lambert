"""Lecture et modification des réglages Microsoft Defender depuis l'interface.

- Lecture : PowerShell sans droits particuliers (Get-MpPreference / Get-MpComputerStatus).
- Écriture : toutes les modifications en attente sont envoyées en UNE seule demande
  administrateur (UAC). Le script est passé en -EncodedCommand : aucun fichier
  temporaire modifiable n'est exécuté avec les droits élevés.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .paths import DEFENDER_SCRIPT, IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
DEMO = os.environ.get("SAINTLAMBERT_DEMO") == "1"   # pour tester l'interface hors Windows

# Valeurs numériques renvoyées par Get-MpPreference
OFF, ON, AUDIT = 0, 1, 2
ACTION_NAMES = {OFF: "Disabled", ON: "Enabled", AUDIT: "AuditMode"}

# (GUID, libellé, explication, recommandation)
ASR_RULES: list[tuple[str, str, str, int]] = [
    ("56a863a9-875e-4185-98a7-b882c64b5ce5", "Pilotes vulnérables", "Bloque les pilotes signés mais connus pour être exploités", ON),
    ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Adobe Reader", "Empêche Adobe Reader de lancer d'autres programmes", ON),
    ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Office : processus enfants", "Word, Excel… ne peuvent pas lancer de programmes", ON),
    ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Vol de mots de passe (LSASS)", "Protège la mémoire où Windows garde les identifiants", ON),
    ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Exécutables reçus par e-mail", "Bloque les programmes lancés depuis un e-mail ou un webmail", ON),
    ("01443614-cd74-433a-b99e-2ecdc07bfc25", "Exécutables rares ou récents", "Bloque les programmes peu répandus — gêne vos propres builds", AUDIT),
    ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Scripts obfusqués", "Bloque les scripts volontairement illisibles", ON),
    ("d3e037e1-3eb8-44c8-a917-57927947596d", "JS/VBS téléchargeurs", "Un script ne peut pas lancer un programme qu'il a téléchargé", ON),
    ("3b576869-a4ec-4529-8536-b80a7769e899", "Office : création d'exécutables", "Office ne peut pas écrire de programmes sur le disque", ON),
    ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Office : injection de code", "Office ne peut pas injecter de code dans d'autres programmes", ON),
    ("26190899-1602-49e8-8b27-eb1d0a1ce869", "Outlook : processus enfants", "Outlook ne peut pas lancer de programmes", ON),
    ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "Persistance WMI", "Bloque une technique de démarrage caché très utilisée", ON),
    ("d1e49aac-8f56-4280-b9ba-993a6d77406c", "PsExec / WMI", "Bloque des outils d'administration à distance — gêne certains outils", AUDIT),
    ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Clés USB", "Bloque les programmes non signés lancés depuis une clé USB", ON),
    ("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Macros : appels Windows", "Les macros Office ne peuvent pas appeler Windows directement", ON),
    ("c1db55ab-c21a-4637-bb3f-a12568109d35", "Protection anti-ransomware avancée", "Analyse renforcée des fichiers qui ressemblent à un ransomware", ON),
]


@dataclass
class DefenderState:
    available: bool = False
    error: str = ""
    running_mode: str = ""
    realtime: bool = False
    tamper: bool = False
    sig_age: int = -1
    sig_date: str = ""
    network: int = OFF
    pua: int = OFF
    cloud_high: bool = False
    samples: bool = False
    cfa: int = OFF
    notif_reduced: bool = False
    asr: dict[str, int] = field(default_factory=dict)

    @property
    def active(self) -> bool:
        return self.available and self.running_mode == "Normal"


# ---------------------------------------------------------------- PowerShell
def _encode(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode()


def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _run_ps(script: str, timeout: int = 60) -> str:
    prefix = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue';"
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", _encode(prefix + script)],
        capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
    )
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0 and not out:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace").strip()[-400:])
    return out


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


READ_SCRIPT = r"""
$p = Get-MpPreference; $s = Get-MpComputerStatus
$n = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications'
$hasAsr = [bool]$p.AttackSurfaceReductionRules_Ids
[pscustomobject]@{
  Mode = [string]$s.AMRunningMode
  RealTime = [bool]$s.RealTimeProtectionEnabled
  Tamper = [bool]$s.IsTamperProtected
  SigAge = [int]$s.AntivirusSignatureAge
  SigDate = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('dd/MM/yyyy HH:mm') } else { '' }
  Network = [int]$p.EnableNetworkProtection
  PUA = [int]$p.PUAProtection
  MAPS = [int]$p.MAPSReporting
  CloudBlock = [int]$p.CloudBlockLevel
  Samples = [int]$p.SubmitSamplesConsent
  CFA = [int]$p.EnableControlledFolderAccess
  Notif = ((Get-ItemProperty $n -Name DisableEnhancedNotifications -ErrorAction SilentlyContinue).DisableEnhancedNotifications -eq 1)
  AsrIds = @(if ($hasAsr) { $p.AttackSurfaceReductionRules_Ids })
  AsrActions = @(if ($hasAsr) { $p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ } })
} | ConvertTo-Json -Compress
"""


def _demo_state() -> DefenderState:
    st = DefenderState(True, "", "Normal", True, True, 0, "07/12/2026 04:00", ON, ON, True, True, ON, True)
    st.asr = {g: rec for g, _, _, rec in ASR_RULES}
    return st


def read_state() -> DefenderState:
    if DEMO:
        return _demo_state()
    if not IS_WINDOWS:
        return DefenderState(error="Microsoft Defender n'est disponible que sous Windows.")
    try:
        d = json.loads(_run_ps(READ_SCRIPT))
    except Exception as e:  # PowerShell absent, Defender désinstallé, JSON invalide…
        return DefenderState(error=f"Lecture impossible : {e}")
    ids = [str(i).lower() for i in _as_list(d.get("AsrIds"))]
    acts = _as_list(d.get("AsrActions"))
    return DefenderState(
        available=True,
        running_mode=d.get("Mode", ""),
        realtime=bool(d.get("RealTime")),
        tamper=bool(d.get("Tamper")),
        sig_age=int(d.get("SigAge", -1)),
        sig_date=d.get("SigDate", ""),
        network=int(d.get("Network", 0)),
        pua=int(d.get("PUA", 0)),
        cloud_high=int(d.get("MAPS", 0)) > 0 and int(d.get("CloudBlock", 0)) >= 2,
        samples=int(d.get("Samples", 0)) in (1, 3),
        cfa=int(d.get("CFA", 0)),
        notif_reduced=bool(d.get("Notif")),
        asr={i: int(a) for i, a in zip(ids, acts) if i},
    )


# ---------------------------------------------------------------- modifications
def cmd_network(v: int) -> str:
    return f"Set-MpPreference -EnableNetworkProtection {ACTION_NAMES[v]}"


def cmd_pua(v: int) -> str:
    return f"Set-MpPreference -PUAProtection {ACTION_NAMES[v]}"


def cmd_cloud_high(on: bool) -> str:
    if on:
        return "Set-MpPreference -MAPSReporting Advanced -CloudBlockLevel High -CloudExtendedTimeout 50"
    return "Set-MpPreference -CloudBlockLevel Default -CloudExtendedTimeout 0"


def cmd_samples(on: bool) -> str:
    return f"Set-MpPreference -SubmitSamplesConsent {'SendSafeSamples' if on else 'NeverSend'}"


def cmd_cfa(v: int) -> str:
    return f"Set-MpPreference -EnableControlledFolderAccess {ACTION_NAMES[v]}"


def cmd_asr(guid: str, v: int) -> str:
    return f"Add-MpPreference -AttackSurfaceReductionRules_Ids {guid} -AttackSurfaceReductionRules_Actions {ACTION_NAMES[v]}"


def cmd_notif(reduced: bool) -> str:
    pol = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications"
    vtp = r"HKLM:\SOFTWARE\Microsoft\Windows Defender Security Center\Virus and threat protection"
    v = 1 if reduced else 0
    return (
        f"foreach ($k in @({_ps_quote(pol)}, {_ps_quote(vtp)})) {{ if (-not (Test-Path $k)) {{ New-Item -Path $k -Force | Out-Null }} }};"
        f"New-ItemProperty -Path {_ps_quote(pol)} -Name DisableEnhancedNotifications -Value {v} -PropertyType DWord -Force | Out-Null;"
        f"New-ItemProperty -Path {_ps_quote(vtp)} -Name SummaryNotificationDisabled -Value {v} -PropertyType DWord -Force | Out-Null;"
        f"New-ItemProperty -Path {_ps_quote(vtp)} -Name NoActionNotificationDisabled -Value {v} -PropertyType DWord -Force | Out-Null"
    )


def cmd_list(kind: str, add: bool, value: str) -> str:
    param = {"path": "ExclusionPath", "process": "ExclusionProcess",
             "app": "ControlledFolderAccessAllowedApplications"}[kind]
    return f"{'Add' if add else 'Remove'}-MpPreference -{param} {_ps_quote(value)}"


def cmd_update_signatures() -> str:
    return "Update-MpSignature"


# ---------------------------------------------------------------- élévation
class ElevationCancelled(Exception):
    pass


def _shell_execute_runas(params: str, show: int, wait: bool, timeout_s: int = 600) -> int:
    """Lance powershell.exe avec la demande UAC. Retourne le code de sortie (ou 0 sans attente)."""
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
        ]

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = "powershell.exe"
    sei.lpParameters = params
    sei.nShow = show
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        if err == 1223:
            raise ElevationCancelled("Demande administrateur refusée")
        raise OSError(err, "Échec du lancement en administrateur")
    if not sei.hProcess:
        return 0
    try:
        if not wait:
            return 0
        kernel32.WaitForSingleObject(sei.hProcess, timeout_s * 1000)
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        return code.value
    finally:
        kernel32.CloseHandle(sei.hProcess)


@dataclass
class StepResult:
    label: str
    ok: bool
    message: str = ""
    data: dict | None = None


def run_elevated(steps: list[tuple[str, str]], read_lists: bool = False) -> list[StepResult]:
    """Exécute des commandes PowerShell en une seule élévation. steps = [(libellé, commande)]."""
    if DEMO:
        time.sleep(0.6)
        res = [StepResult(lbl, True) for lbl, _ in steps]
        if read_lists:
            res.append(StepResult("lecture", True, data={
                "ExclusionPath": [r"C:\Users\Serge\AppData\Local\Docker\wsl", r"C:\ProgramData\DockerDesktop",
                                  r"C:\Users\Serge\.ollama\models"],
                "ExclusionProcess": ["ollama.exe", "ollama app.exe", "com.docker.backend.exe", "com.docker.build.exe"],
                "AllowedApps": [r"C:\Users\Serge\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                                r"C:\Program Files\Git\cmd\git.exe"]}))
        return res
    if not IS_WINDOWS:
        raise RuntimeError("Disponible uniquement sous Windows")

    out_file = Path(tempfile.gettempdir()) / f"saintlambert-{os.getpid()}-{int(time.time())}.json"
    lines = [
        "$ErrorActionPreference = 'Stop'; $res = New-Object System.Collections.ArrayList",
        "function Step($l, [scriptblock]$b) { try { & $b | Out-Null; [void]$res.Add(@{label=$l; ok=$true; message=''}) }"
        " catch { [void]$res.Add(@{label=$l; ok=$false; message=$_.Exception.Message}) } }",
    ]
    for label, cmd in steps:
        lines.append(f"Step {_ps_quote(label)} {{ {cmd} }}")
    if read_lists:
        lines.append(
            "$p = Get-MpPreference; [void]$res.Add(@{label='lecture'; ok=$true; message=''; data=@{"
            "ExclusionPath=@($p.ExclusionPath | Where-Object {$_}); "
            "ExclusionProcess=@($p.ExclusionProcess | Where-Object {$_}); "
            "AllowedApps=@($p.ControlledFolderAccessAllowedApplications | Where-Object {$_})}})"
        )
    lines.append(f"ConvertTo-Json -InputObject @($res) -Depth 5 -Compress | Set-Content -LiteralPath {_ps_quote(out_file)} -Encoding UTF8")
    params = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand " + _encode("\n".join(lines))
    if len(params) > 32000:
        raise RuntimeError("Trop de modifications d'un coup : appliquez-les en deux fois")

    _mark_own()
    _shell_execute_runas(params, show=0, wait=True)
    _mark_own()
    try:
        raw = json.loads(out_file.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        raise RuntimeError("Aucun résultat reçu de la commande administrateur")
    finally:
        out_file.unlink(missing_ok=True)
    return [StepResult(r.get("label", ""), bool(r.get("ok")), r.get("message", "") or "", r.get("data"))
            for r in _as_list(raw)]


def run_profile_script(mode: str = "Apply", ransomware: str = "Keep") -> int:
    """Lance Defender-Epure.ps1 dans une fenêtre visible (profil complet ou restauration)."""
    if DEMO:
        time.sleep(1)
        return 0
    if not DEFENDER_SCRIPT.exists():
        raise FileNotFoundError(f"Script introuvable : {DEFENDER_SCRIPT}")
    params = (f'-NoProfile -ExecutionPolicy Bypass -NoExit -File "{DEFENDER_SCRIPT}" -Mode {mode}'
              + (f" -RansomwareMode {ransomware}" if mode == "Apply" else ""))
    _mark_own()
    try:
        return _shell_execute_runas(params, show=1, wait=True, timeout_s=3600)
    finally:
        _mark_own()


def _mark_own() -> None:
    """Signale à la surveillance de Defender que le changement vient de Saint-Lambert lui-même."""
    try:
        from .defender_watch import mark_own_change
        mark_own_change()
    except Exception:
        pass
