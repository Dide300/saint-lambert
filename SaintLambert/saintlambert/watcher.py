"""Surveillance des dossiers (Téléchargements) : analyse chaque nouveau fichier une fois terminé."""
from __future__ import annotations

import queue
import threading
import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .analyzer import Analyzer, Report

TEMP_SUFFIXES = {".crdownload", ".part", ".tmp", ".partial", ".download", ".opdownload", ".!ut"}


def is_temporary(p: Path) -> bool:
    return p.suffix.lower() in TEMP_SUFFIXES or p.name.startswith(("~$", ".~"))


def wait_until_stable(p: Path, settle: float = 2.0, max_wait: float = 300.0) -> bool:
    """Attend que la taille du fichier ne bouge plus (téléchargement terminé)."""
    deadline = time.time() + max_wait
    last = -1
    while time.time() < deadline:
        try:
            size = p.stat().st_size
        except OSError:
            return False
        if size == last:
            try:
                with open(p, "rb"):
                    return True
            except OSError:
                pass
        last = size
        time.sleep(settle)
    return False


class _Handler(FileSystemEventHandler):
    def __init__(self, q: queue.Queue):
        self.q = q

    def on_created(self, event):
        if not event.is_directory:
            self.q.put(Path(event.src_path))

    def on_moved(self, event):  # navigateurs : .crdownload -> nom final
        if not event.is_directory:
            self.q.put(Path(event.dest_path))


class FolderWatcher:
    def __init__(self, analyzer: Analyzer, folders: list[str], on_report: Callable[[Report], None],
                 use_defender: bool = False):
        self.analyzer = analyzer
        self.folders = [f for f in folders if Path(f).is_dir()]
        self.on_report = on_report
        self.use_defender = use_defender
        self.q: queue.Queue[Path] = queue.Queue()
        self.observer = None
        self._seen: dict[str, float] = {}
        self._stop = threading.Event()

    @property
    def running(self) -> bool:
        return self.observer is not None

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.observer = Observer()
        for f in self.folders:
            self.observer.schedule(_Handler(self.q), f, recursive=False)
        self.observer.start()
        threading.Thread(target=self._worker, daemon=True).start()
        self.analyzer.log.info("Surveillance active : %s", ", ".join(self.folders))

    def stop(self) -> None:
        if not self.running:
            return
        self._stop.set()
        self.observer.stop()
        self.observer.join(timeout=5)
        self.observer = None
        self.analyzer.log.info("Surveillance arrêtée")

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                p = self.q.get(timeout=1)
            except queue.Empty:
                continue
            if is_temporary(p):
                continue
            key = str(p).lower()
            if time.time() - self._seen.get(key, 0) < 30:  # évite les doublons d'événements
                continue
            self._seen[key] = time.time()
            if not wait_until_stable(p):
                continue
            try:
                self.on_report(self.analyzer.analyze_file(p, use_defender=self.use_defender))
            except Exception as e:  # ne jamais tuer la surveillance
                self.analyzer.log.exception("Erreur d'analyse %s : %s", p, e)
