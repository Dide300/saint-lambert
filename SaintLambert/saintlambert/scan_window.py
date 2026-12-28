"""Fenêtre d'analyse : utilisée par « Envoyer vers » et par le menu de la barre des tâches."""
from __future__ import annotations

import queue
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import APP_NAME, config, defender, quarantine
from .analyzer import Analyzer, Report
from .paths import IS_WINDOWS
from . import widgets as W
from .widgets import AMBER, BG, CARD, GREEN, MUTED, RED, TEXT, button, font, setup_root

VERDICT = {"propre": ("Sans danger", GREEN), "suspect": ("Suspect", AMBER), "malveillant": ("Dangereux", RED)}


class ScanWindow:
    def __init__(self, targets: list[str], use_defender: bool = True):
        self.targets = [Path(t) for t in targets]
        self.use_defender = use_defender
        self.root = tk.Tk()
        setup_root(self.root, f"{APP_NAME} — Analyse")
        self.root.geometry(f"{W.px(860)}x{W.px(480)}")
        self.root.minsize(W.px(640), W.px(360))
        self.q: queue.Queue = queue.Queue()
        self.reports: dict[str, Report] = {}
        self.cancelled = False

        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=20, pady=(16, 6))
        self.title = tk.Label(head, text="Analyse en cours…", font=font(15, True), bg=BG, fg=TEXT, anchor="w")
        self.title.pack(fill="x")
        self.sub = tk.Label(head, text="", font=font(9), bg=BG, fg=MUTED, anchor="w")
        self.sub.pack(fill="x")
        self.progress = ttk.Progressbar(self.root, mode="indeterminate")
        self.progress.pack(fill="x", padx=20, pady=(0, 10))
        self.progress.start(12)

        style = ttk.Style(self.root)
        style.configure("SL.Treeview", font=font(9), rowheight=W.px(24))
        style.configure("SL.Treeview.Heading", font=font(9, True))
        frame = tk.Frame(self.root, bg=BG)
        frame.pack(fill="both", expand=True, padx=20)
        cols = ("verdict", "file", "detail")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", style="SL.Treeview")
        for col, title, w, stretch in (("verdict", "Verdict", 110, False), ("file", "Fichier", 280, True),
                                       ("detail", "Détail", 400, True)):
            self.tree.heading(col, text=title, anchor="w")
            self.tree.column(col, width=w, anchor="w", stretch=stretch)
        for v, (_, color) in VERDICT.items():
            self.tree.tag_configure(v, foreground=color)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._detail)

        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=20, pady=12)
        self.only_alerts = tk.BooleanVar(value=False)
        tk.Checkbutton(bar, text="Afficher seulement les alertes", variable=self.only_alerts, bg=BG,
                       font=font(9), command=self._refilter).pack(side="left")
        self.btn_close = button(bar, "Arrêter", self._stop, "normal", BG)
        self.btn_close.pack(side="right")
        button(bar, "Ouvrir l'emplacement", self._reveal, "normal", BG).pack(side="right", padx=6)
        button(bar, "Mettre en quarantaine", self._quarantine, "accent", BG).pack(side="right")

        self.root.after(100, self._poll)
        threading.Thread(target=self._work, daemon=True).start()

    # ---------------------------------------------------------------- travail
    def _work(self):
        cfg = config.load()
        an = Analyzer(cfg)
        files: list[Path] = []
        for t in self.targets:
            if t.is_dir():
                files += [f for f in t.rglob("*") if f.is_file()]
            elif t.exists():
                files.append(t)
        self.q.put(("total", len(files)))
        for i, f in enumerate(files, 1):
            if self.cancelled:
                break
            single_defender = self.use_defender and len(self.targets) == 1 and self.targets[0].is_file()
            try:
                rep = an.analyze_file(f, use_defender=single_defender)
            except Exception as e:  # fichier verrouillé, supprimé entre-temps…
                rep = Report(path=str(f), notes=[str(e)])
            self.q.put(("report", (i, len(files), rep)))
        # Pour les dossiers et les sélections multiples : une seule analyse Defender globale
        if self.use_defender and not self.cancelled and not (len(self.targets) == 1 and self.targets[0].is_file()):
            self.q.put(("phase", "Analyse Defender…"))
            for t in self.targets:
                d = defender.scan_path(t)
                if d.is_threat:
                    from .analyzer import Finding
                    rep = Report(path=str(t), findings=[Finding("Defender", "élevée", ", ".join(d.threats))])
                    self.q.put(("report", (0, 0, rep)))
                elif d.status not in ("propre",):
                    self.q.put(("note", f"Defender : {d.detail or d.status}"))
        self.q.put(("done", None))

    def _poll(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "total":
                    self.total = data
                    if data:
                        self.progress.stop()
                        self.progress.configure(mode="determinate", maximum=data, value=0)
                    self.sub.configure(text=f"{data} fichier(s) à vérifier")
                elif kind == "phase":
                    self.progress.configure(mode="indeterminate")
                    self.progress.start(12)
                    self.sub.configure(text=data)
                elif kind == "note":
                    self.sub.configure(text=data)
                elif kind == "report":
                    i, n, rep = data
                    if n:
                        self.progress.configure(value=i)
                        self.sub.configure(text=f"{i} / {n} — {Path(rep.path).name}")
                    self._add(rep)
                elif kind == "done":
                    self._finish()
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _add(self, rep: Report):
        self.reports[rep.path] = rep
        if self.only_alerts.get() and rep.verdict == "propre":
            return
        if self.tree.exists(rep.path):
            self.tree.delete(rep.path)
        label, _ = VERDICT[rep.verdict]
        top = rep.findings[0] if rep.findings else None
        if top:
            detail = f"{top.source} : {top.detail}"
        elif rep.notes and not rep.sha256:
            detail = rep.notes[0]                      # fichier illisible, verrouillé…
        else:
            detail = "Rien à signaler"
        self.tree.insert("", "end" if rep.verdict == "propre" else 0, iid=rep.path,
                         values=(label, Path(rep.path).name, detail), tags=(rep.verdict,))

    def _refilter(self):
        self.tree.delete(*self.tree.get_children())
        for rep in self.reports.values():
            self._add(rep)

    def _finish(self):
        self.progress.stop()
        self.progress.configure(mode="determinate", value=self.progress["maximum"] or 1)
        bad = [r for r in self.reports.values() if r.verdict != "propre"]
        n = len(self.reports)
        if self.cancelled:
            self.title.configure(text="Analyse arrêtée", fg=MUTED)
        elif bad:
            self.title.configure(text=f"⚠  {len(bad)} élément(s) à vérifier sur {n}", fg=RED)
        else:
            self.title.configure(text=f"✔  Rien à signaler ({n} fichier(s) analysé(s))", fg=GREEN)
        self.btn_close.configure(text="Fermer", command=self.root.destroy)

    def _stop(self):
        self.cancelled = True
        self.sub.configure(text="Arrêt demandé…")

    # ---------------------------------------------------------------- actions
    def _selected(self) -> Report | None:
        sel = self.tree.selection()
        return self.reports.get(sel[0]) if sel else None

    def _reveal(self):
        rep = self._selected()
        if not rep:
            return
        if IS_WINDOWS:
            subprocess.Popen(["explorer", "/select,", rep.path])
        else:
            subprocess.Popen(["xdg-open", str(Path(rep.path).parent)])

    def _quarantine(self):
        rep = self._selected()
        if not rep or not Path(rep.path).is_file():
            messagebox.showinfo(APP_NAME, "Sélectionnez d'abord un fichier dans la liste.", parent=self.root)
            return
        if rep.verdict == "propre" and not messagebox.askyesno(
                APP_NAME, f"{Path(rep.path).name} ne présente aucun danger connu.\n\nLe mettre quand même en quarantaine ?",
                parent=self.root):
            return
        try:
            quarantine.quarantine_file(rep.path, rep.summary())
        except PermissionError:
            messagebox.showwarning(APP_NAME, "Fichier en cours d'utilisation : fermez le programme qui l'utilise.",
                                   parent=self.root)
            return
        except OSError as e:
            messagebox.showerror(APP_NAME, str(e), parent=self.root)
            return
        self.tree.set(rep.path, "detail", "Mis en quarantaine")
        self.tree.item(rep.path, tags=("quarantaine",))
        self.tree.tag_configure("quarantaine", foreground=MUTED)

    def _detail(self, _e):
        rep = self._selected()
        if not rep:
            return
        lines = [f"Fichier : {rep.path}", f"Verdict : {VERDICT[rep.verdict][0]}", f"SHA-256 : {rep.sha256 or '—'}"]
        if rep.origin:
            lines.append(f"Téléchargé depuis : {rep.origin}")
        lines += [f"• {f.source} ({f.severity}) : {f.detail}" for f in rep.findings]
        lines += [f"note : {n}" for n in rep.notes]
        messagebox.showinfo(APP_NAME, "\n".join(lines), parent=self.root)

    def run(self):
        self.root.mainloop()


def main(targets: list[str]):
    """scan-gui [chemins…] ; sans chemin : choix d'un fichier ; « --folder » : choix d'un dossier."""
    if not targets or targets == ["--folder"]:
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        if targets == ["--folder"]:
            f = filedialog.askdirectory(title="Dossier à analyser", parent=root)
        else:
            f = filedialog.askopenfilename(title="Fichier à analyser", parent=root)
        root.destroy()
        if not f:
            return
        targets = [f]
    ScanWindow(targets).run()
