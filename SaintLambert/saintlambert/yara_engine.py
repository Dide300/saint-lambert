"""Moteur YARA : compile les règles livrées + vos règles personnelles (.yar / .yara)."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

try:
    import yara  # yara-python
except ImportError:  # l'outil reste utilisable sans YARA
    yara = None


@dataclass
class YaraHit:
    rule: str
    namespace: str
    severity: str      # "élevée", "moyenne", "faible"
    description: str


class YaraEngine:
    def __init__(self, rules_dirs, min_score: int = 60):
        self.min_score = min_score
        if isinstance(rules_dirs, (str, Path)):
            rules_dirs = [rules_dirs]
        seen, self.rules_dirs = set(), []
        for d in rules_dirs:
            p = Path(d)
            key = str(p.resolve()).lower() if p.exists() else str(p).lower()
            if key not in seen:
                seen.add(key)
                self.rules_dirs.append(p)
        self.rules = None
        self.error = ""
        self.count = 0
        self._lock = threading.Lock()
        self.reload()

    @property
    def available(self) -> bool:
        return self.rules is not None

    def reload(self) -> None:
        with self._lock:
            self.rules, self.error, self.count = None, "", 0
            if yara is None:
                self.error = "module yara-python non installé"
                return
            sources, skipped = {}, []
            for idx, d in enumerate(self.rules_dirs):
                if not d.is_dir():
                    continue
                for p in sorted(d.glob("**/*")):
                    suffix = p.suffix.lower()
                    if suffix not in (".yar", ".yara", ".slr"):
                        continue
                    ns = f"d{idx}_" + p.relative_to(d).with_suffix("").as_posix().replace("/", "_")
                    try:
                        data = p.read_bytes()
                    except OSError as e:          # fichier bloqué ou supprimé par l'antivirus
                        skipped.append(f"{p.name} ({e.strerror or e})")
                        continue
                    if suffix == ".slr":
                        from .quarantine import scramble
                        data = scramble(data)
                    sources[ns] = data.decode("utf-8", errors="replace")
            if not sources:
                self.error = "aucune règle trouvée"
                return
            try:
                self.rules = yara.compile(sources=sources)
                self.count = len(sources)
                if skipped:
                    self.error = "illisible(s), ignoré(s) : " + ", ".join(skipped)
            except yara.Error as e:
                self.error = f"erreur de compilation : {e}"

    def scan(self, path: str | Path, max_mb: int = 100, timeout: int = 60) -> list[YaraHit]:
        with self._lock:
            rules = self.rules
        if rules is None:
            return []
        p = Path(path)
        if p.stat().st_size > max_mb * 1024 * 1024:
            return []
        try:
            matches = rules.match(str(p), timeout=timeout)
        except yara.Error:
            return []
        hits = []
        for m in matches:
            sev = m.meta.get("severity")
            if sev is None:
                # Règles communautaires (YARA-Forge) : « score » de 0 à 100
                try:
                    score = int(m.meta.get("score", 70))
                except (TypeError, ValueError):
                    score = 70
                if score < self.min_score:
                    continue
                sev = "élevée" if score >= 80 else "moyenne"
            hits.append(YaraHit(rule=m.rule, namespace=m.namespace, severity=str(sev),
                                description=str(m.meta.get("description", ""))))
        return hits
