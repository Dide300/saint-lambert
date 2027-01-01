"""Outils de prise en main à distance (AnyDesk, TeamViewer, Assistance rapide…).

Ces logiciels sont légitimes et signés : la surveillance réseau ne les signale donc pas. Mais ils sont
l'outil n° 1 des arnaques au faux support (faux conseiller bancaire, faux technicien Microsoft) : la
victime installe elle-même le logiciel et donne le contrôle de son PC. Saint-Lambert prévient dès qu'un
de ces outils démarre, sauf ceux que vous avez autorisés.
"""
from __future__ import annotations

from dataclasses import dataclass

# nom du processus (minuscules) → nom lisible
RMM_TOOLS: dict[str, str] = {
    "anydesk.exe": "AnyDesk",
    "teamviewer.exe": "TeamViewer", "teamviewer_service.exe": "TeamViewer", "tv_w32.exe": "TeamViewer",
    "tv_x64.exe": "TeamViewer", "teamviewerqs.exe": "TeamViewer QuickSupport",
    "quickassist.exe": "Assistance rapide (Microsoft)",
    "rustdesk.exe": "RustDesk",
    "screenconnect.clientservice.exe": "ScreenConnect", "screenconnect.windowsclient.exe": "ScreenConnect",
    "connectwisecontrol.client.exe": "ConnectWise Control",
    "srmanager.exe": "Splashtop", "srservice.exe": "Splashtop", "strwinclt.exe": "Splashtop",
    "lmi_rescue.exe": "LogMeIn Rescue", "logmein.exe": "LogMeIn", "lmiguardiansvc.exe": "LogMeIn",
    "client32.exe": "NetSupport Manager",
    "supremo.exe": "Supremo", "supremoservice.exe": "Supremo",
    "ultraviewer_desktop.exe": "UltraViewer", "ultraviewer_service.exe": "UltraViewer",
    "ateraagent.exe": "Atera", "meshagent.exe": "MeshCentral",
    "action1_agent.exe": "Action1", "dwagent.exe": "DWService", "dwagsvc.exe": "DWService",
    "aa_v3.exe": "Ammyy Admin", "ammyy_admin.exe": "Ammyy Admin",
    "remotepcservice.exe": "RemotePC", "zaservice.exe": "Zoho Assist", "zohotray.exe": "Zoho Assist",
    "remoting_host.exe": "Bureau à distance Chrome",
    "tvnserver.exe": "TightVNC", "winvnc.exe": "VNC", "vncserver.exe": "RealVNC", "uvnc_service.exe": "UltraVNC",
    "rserver3.exe": "Radmin", "getscreen.exe": "Getscreen", "iperiusremote.exe": "Iperius Remote",
    "dwrcs.exe": "DameWare", "syncroservice.exe": "Syncro", "itsmagent.exe": "ITarian",
}


@dataclass
class Sighting:
    pid: int
    image: str        # nom du processus
    tool: str         # nom lisible


def detect(processes: dict[int, str], allowed: list[str] | set[str] = ()) -> list[Sighting]:
    """Outils présents parmi les processus (numéro → nom), sauf ceux autorisés (par nom lisible)."""
    ok = {a.lower() for a in allowed}
    out = []
    for pid, image in processes.items():
        tool = RMM_TOOLS.get(str(image).lower())
        if tool and tool.lower() not in ok:
            out.append(Sighting(pid, image, tool))
    return out


class Watcher:
    """Ne signale qu'une fois chaque démarrage (un outil qui tourne déjà au lancement est signalé aussi)."""

    def __init__(self):
        self.known: set[tuple[int, str]] = set()

    def poll(self, processes: dict[int, str], allowed=()) -> list[Sighting]:
        found = detect(processes, allowed)
        current = {(s.pid, s.image.lower()) for s in found}
        new = [s for s in found if (s.pid, s.image.lower()) not in self.known]
        self.known = current
        # un même outil lance souvent plusieurs processus : une alerte par outil
        seen, out = set(), []
        for s in new:
            if s.tool not in seen:
                seen.add(s.tool)
                out.append(s)
        return out


def stop(image: str) -> str:
    """Ferme l'outil : d'abord avec vos droits, puis en administrateur s'il tourne comme service."""
    import subprocess
    from .paths import IS_WINDOWS
    if not IS_WINDOWS:
        return "Fermé."
    r = subprocess.run(["taskkill", "/F", "/IM", image], capture_output=True, creationflags=0x08000000)
    if r.returncode == 0:
        return "Fermé."
    from . import defender_control as dc
    q = "'" + image.replace("'", "''") + "'"
    res = dc.run_elevated([(f"Fermer {image}",
                            f"Get-Process -Name ({q} -replace '\\.exe$','') -ErrorAction SilentlyContinue | "
                            "Stop-Process -Force")])
    bad = [x for x in res if not x.ok]
    if bad:
        raise RuntimeError(bad[0].message or "Impossible de fermer le programme")
    return "Fermé (avec les droits administrateur)."
