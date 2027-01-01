"""Page « Quarantaine » : fichiers mis à l'écart."""
from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from ... import APP_NAME, config, logs, quarantine
from ...widgets import BORDER, CARD, GREEN, MUTED, Card, button, font


class QuarantainePage:
    def _page_quarantine(self):
        outer, body = self._page("Quarantaine",
                                 "Les fichiers isolés sont stockés brouillés : ils ne peuvent ni s'ouvrir ni "
                                 "s'exécuter. Restaurez-les seulement si vous êtes sûr qu'ils sont sans danger.")
        c = Card(body, "Fichiers isolés")
        frame, self.q_tree = self._tree(c, [("date", "Date", 150, False), ("name", "Fichier", 220, True),
                                            ("reason", "Raison", 300, True), ("size", "Taille", 80, False)], height=10)
        self.q_tree.bind("<Double-1>", self._quarantine_detail)
        c.add_widget(frame, pady=(8, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Restaurer", self._q_restore).pack(side="left")
        button(bb, "Supprimer définitivement", self._q_delete, "danger").pack(side="left", padx=6)
        self.q_status = tk.Label(bb, text="", font=font(9), bg=CARD, fg=MUTED)
        self.q_status.pack(side="left", padx=10)
        c.add_widget(bb)
        self._pack_card(c)

        c = Card(body, "Fichiers autorisés",
                 "Fichiers que vous avez déclarés sûrs (« Autoriser ce fichier »). Saint-Lambert ne les signale plus ; "
                 "Defender continue de les analyser.")
        row = tk.Frame(c, bg=CARD)
        self.allow_lb = tk.Listbox(row, height=4, font=font(9), relief="flat", highlightthickness=1,
                                   highlightbackground=BORDER, activestyle="none")
        self.allow_lb.pack(side="left", fill="x", expand=True)
        button(row, "Retirer", self._allow_remove).pack(side="left", padx=(8, 0), anchor="n")
        c.add_widget(row, pady=(8, 14))
        self._pack_card(c)
        return outer

    @staticmethod
    def _size(n: int) -> str:
        for unit in ("o", "Ko", "Mo", "Go"):
            if n < 1024:
                return f"{n:.0f} {unit}"
            n /= 1024
        return f"{n:.1f} To"

    def load_quarantine(self):
        self.q_tree.delete(*self.q_tree.get_children())
        self.q_items = {i.id: i for i in quarantine.list_items()}
        for i in self.q_items.values():
            self.q_tree.insert("", "end", iid=i.id, values=(i.date, i.name, i.reason, self._size(i.size)))
        self.q_status.configure(text=f"{len(self.q_items)} fichier(s)", fg=MUTED)
        self.cfg = config.load()
        self.allow_lb.delete(0, "end")
        names = self._names_by_sha()
        for sha in self.cfg.get("allowlist_sha256", []):
            self.allow_lb.insert("end", f"{names.get(sha, 'fichier')}   —   {sha[:16]}…")

    @staticmethod
    def _names_by_sha() -> dict:
        names = {}
        try:
            for line in logs.REPORTS_FILE.read_text(encoding="utf-8").splitlines()[-2000:]:
                r = json.loads(line)
                if r.get("sha256"):
                    names[r["sha256"]] = Path(r.get("path", "")).name
        except (OSError, json.JSONDecodeError):
            pass
        return names

    def _quarantine_detail(self, _e):
        sel = self.q_tree.selection()
        i = self.q_items.get(sel[0]) if sel else None
        if i:
            messagebox.showinfo(APP_NAME, f"Fichier : {i.original_path}\nRaison : {i.reason}\nSHA-256 : {i.sha256}\n"
                                          f"Taille : {self._size(i.size)}\nIsolé le : {i.date}", parent=self.root)

    def _q_restore(self):
        sel = self.q_tree.selection()
        i = self.q_items.get(sel[0]) if sel else None
        if not i:
            return
        if not messagebox.askyesno(APP_NAME, f"Restaurer « {i.name} » ?\n\nRaison de l'isolement : {i.reason}\n\n"
                                             "Ne le faites que si vous êtes sûr que le fichier est sans danger.",
                                   parent=self.root, icon="warning"):
            return
        allow = messagebox.askyesno(APP_NAME, "Autoriser aussi ce fichier pour qu'il ne soit plus signalé ?",
                                    parent=self.root)
        try:
            dest = quarantine.restore(i.id)
        except OSError as e:
            messagebox.showerror(APP_NAME, f"Restauration impossible : {e}", parent=self.root)
            return
        if allow:
            self.cfg = config.update(lambda c: c["allowlist_sha256"].append(i.sha256)
                                     if i.sha256 not in c["allowlist_sha256"] else None)
        self.load_quarantine()
        self.q_status.configure(text=f"Restauré : {dest}", fg=GREEN)

    def _q_delete(self):
        sel = self.q_tree.selection()
        i = self.q_items.get(sel[0]) if sel else None
        if i and messagebox.askyesno(APP_NAME, f"Supprimer définitivement « {i.name} » ?\n\nCette action est irréversible.",
                                     parent=self.root, icon="warning"):
            quarantine.delete(i.id)
            self.load_quarantine()
            self.q_status.configure(text="Supprimé définitivement", fg=GREEN)

    def _allow_remove(self):
        sel = self.allow_lb.curselection()
        if not sel:
            return
        sha_list = list(self.cfg.get("allowlist_sha256", []))
        sha = sha_list[sel[0]]
        self.cfg = config.update(lambda c: c.__setitem__("allowlist_sha256",
                                                         [x for x in c["allowlist_sha256"] if x != sha]))
        self.load_quarantine()
