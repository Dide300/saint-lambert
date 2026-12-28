"""Pilotage du moteur Microsoft Defender via MpCmdRun.exe."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


@dataclass
class DefenderResult:
    status: str                       # "propre", "menace", "erreur", "indisponible"
    threats: list[str] = field(default_factory=list)
    detail: str = ""

    @property
    def is_threat(self) -> bool:
        return self.status == "menace"


def _version_key(p: Path):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", p.parent.name))


def find_mpcmdrun() -> Path | None:
    if sys.platform != "win32":
        return None
    platform_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows Defender/Platform"
    candidates = sorted(platform_dir.glob("*/MpCmdRun.exe"), key=_version_key, reverse=True)
    candidates.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender/MpCmdRun.exe")
    return next((c for c in candidates if c.exists()), None)


def _run(args: list[str], timeout: int) -> subprocess.CompletedProcess | DefenderResult:
    exe = find_mpcmdrun()
    if not exe:
        return DefenderResult("indisponible", detail="MpCmdRun.exe introuvable (Windows uniquement)")
    try:
        return subprocess.run(
            [str(exe), *args], capture_output=True, text=True, errors="replace",
            timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return DefenderResult("erreur", detail=f"Délai dépassé ({timeout} s)")
    except OSError as e:
        return DefenderResult("erreur", detail=str(e))


def _parse(proc: subprocess.CompletedProcess) -> DefenderResult:
    out = (proc.stdout or "") + (proc.stderr or "")
    threats = sorted(set(re.findall(r"Threat\s*:\s*(.+)", out)))
    if proc.returncode == 0:
        return DefenderResult("propre")
    if proc.returncode == 2:
        return DefenderResult("menace", threats=threats or ["menace détectée"], detail=out.strip()[-500:])
    return DefenderResult("erreur", detail=f"Code {proc.returncode} : {out.strip()[-300:]}")


def scan_path(path: str | Path, timeout: int = 1800) -> DefenderResult:
    """Analyse personnalisée d'un fichier ou dossier. Defender met en quarantaine ce qu'il trouve."""
    r = _run(["-Scan", "-ScanType", "3", "-File", str(Path(path).resolve())], timeout)
    return r if isinstance(r, DefenderResult) else _parse(r)


def quick_scan(timeout: int = 3600) -> DefenderResult:
    r = _run(["-Scan", "-ScanType", "1"], timeout)
    return r if isinstance(r, DefenderResult) else _parse(r)


def update_signatures(timeout: int = 600) -> DefenderResult:
    r = _run(["-SignatureUpdate"], timeout)
    if isinstance(r, DefenderResult):
        return r
    return DefenderResult("propre", detail="Signatures à jour") if r.returncode == 0 else \
        DefenderResult("erreur", detail=(r.stdout or r.stderr or "").strip()[-300:])
