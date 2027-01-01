"""Orchestration : empreintes + MalwareBazaar + YARA + heuristiques + (option) Defender."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import defender, heuristics, logs, malwarebazaar
from .hashing import file_hashes
from .config import COMMUNITY_RULES_DIR
from .paths import BUILTIN_RULES_DIR
from .yara_engine import YaraEngine

SEVERITY_ORDER = {"faible": 0, "moyenne": 1, "élevée": 2}


@dataclass
class Finding:
    source: str        # "Defender", "MalwareBazaar", "YARA", "Heuristique"
    severity: str
    detail: str


@dataclass
class Report:
    path: str
    size: int = 0
    sha256: str = ""
    origin: str = ""
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    date: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    @property
    def verdict(self) -> str:
        if not self.findings:
            return "propre"
        if any(f.source in ("Defender", "MalwareBazaar", "URLhaus") or f.severity == "élevée" for f in self.findings):
            return "malveillant"
        return "suspect"

    def summary(self) -> str:
        name = Path(self.path).name
        if self.verdict == "propre":
            return f"{name} : rien à signaler"
        top = sorted(self.findings, key=lambda f: -SEVERITY_ORDER.get(f.severity, 1))[0]
        more = f" (+{len(self.findings) - 1})" if len(self.findings) > 1 else ""
        return f"{name} : {self.verdict.upper()} — {top.source} : {top.detail}{more}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict
        return d


class Analyzer:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.log = logs.setup()
        dirs = [BUILTIN_RULES_DIR, cfg["yara_rules_dir"]]
        if cfg.get("community_rules"):
            dirs.append(COMMUNITY_RULES_DIR)
        self.yara = YaraEngine(dirs, min_score=cfg.get("community_min_score", 60)) if cfg.get("yara_enabled") else None
        if self.yara and not self.yara.available:
            self.log.warning("YARA indisponible : %s", self.yara.error)

    def reload_rules(self) -> str:
        if not self.yara:
            return "YARA désactivé dans la configuration"
        self.yara.reload()
        return f"{self.yara.count} fichier(s) de règles chargé(s)" if self.yara.available else self.yara.error

    def analyze_file(self, path: str | Path, use_defender: bool = False) -> Report:
        p = Path(path)
        rep = Report(path=str(p))
        try:
            rep.size = p.stat().st_size
        except OSError as e:
            rep.notes.append(f"Fichier illisible : {e}")
            return rep

        for sev, msg in heuristics.check_name(p) + heuristics.check_header(p):
            rep.findings.append(Finding("Heuristique", sev, msg))
        rep.origin = heuristics.origin(p)

        if rep.size <= self.cfg.get("hash_max_file_mb", 2048) * 1024 * 1024:
            try:
                rep.sha256 = file_hashes(p)["sha256"]
            except OSError as e:
                rep.notes.append(f"Empreinte impossible : {e}")

        if rep.sha256 and self.cfg.get("malwarebazaar_enabled"):
            mb = malwarebazaar.lookup(rep.sha256, self.cfg.get("malwarebazaar_auth_key", ""))
            if mb.is_malware:
                label = mb.signature or "malware connu"
                extra = f" [{mb.tags}]" if mb.tags else ""
                rep.findings.append(Finding("MalwareBazaar", "élevée", f"{label}{extra}, vu le {mb.first_seen}"))
            elif mb.status in ("erreur", "désactivé"):
                rep.notes.append(f"MalwareBazaar {mb.status} : {mb.detail}")

        if rep.origin.lower().startswith(("http://", "https://")) and self.cfg.get("urlhaus_enabled", True):
            from . import threat_intel
            v = threat_intel.check_url(rep.origin, self.cfg.get("malwarebazaar_auth_key", ""), host_fallback=False)
            if v.is_bad:
                rep.findings.append(Finding("URLhaus", "élevée", f"Téléchargé depuis un lien malveillant — {v.detail}"))
            elif v.status == "erreur":
                rep.notes.append(f"URLhaus : {v.detail}")

        if self.yara and self.yara.available:
            try:
                for hit in self.yara.scan(p, self.cfg.get("yara_max_file_mb", 100)):
                    rep.findings.append(Finding("YARA", hit.severity, f"{hit.rule} — {hit.description}".strip(" —")))
            except OSError as e:
                rep.notes.append(f"YARA : {e}")

        if use_defender:
            d = defender.scan_path(p)
            if d.is_threat:
                rep.findings.append(Finding("Defender", "élevée", ", ".join(d.threats)))
            elif d.status != "propre":
                rep.notes.append(f"Defender {d.status} : {d.detail}")

        # Fichier explicitement autorisé par l'utilisateur (sauf si Defender le détecte)
        if rep.sha256 and rep.sha256 in self.cfg.get("allowlist_sha256", []):
            rep.findings = [f for f in rep.findings if f.source == "Defender"]
            rep.notes.append("Fichier autorisé par vous")

        self._record(rep)
        return rep

    def analyze_folder(self, folder: str | Path, use_defender: bool = True, progress=None) -> list[Report]:
        """Defender analyse le dossier d'un bloc ; YARA/MalwareBazaar fichier par fichier."""
        folder = Path(folder)
        reports = []
        files = [f for f in folder.rglob("*") if f.is_file()]
        for i, f in enumerate(files, 1):
            reports.append(self.analyze_file(f, use_defender=False))
            if progress:
                progress(i, len(files))
        if use_defender:
            d = defender.scan_path(folder)
            if d.is_threat:
                r = Report(path=str(folder), findings=[Finding("Defender", "élevée", ", ".join(d.threats))])
                self._record(r)
                reports.append(r)
        return reports

    def _record(self, rep: Report) -> None:
        level = 30 if rep.verdict != "propre" else 20
        self.log.log(level, "%s | sha256=%s | origine=%s", rep.summary(), rep.sha256 or "-", rep.origin or "-")
        for n in rep.notes:
            self.log.info("  note : %s", n)
        logs.save_report(rep.to_dict())
