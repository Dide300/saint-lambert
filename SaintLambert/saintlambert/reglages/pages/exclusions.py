"""Page « Exclusions » : dossiers, processus et applications autorisées."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, simpledialog

from ... import APP_NAME, defender_control as dc
from ...widgets import AMBER, BG, BORDER, CARD, GREEN, MUTED, Card, button, font


class ExclusionsPage:
    def _page_lists(self):
        outer, body = self._page("Exclusions et autorisations",
                                 "Windows ne montre ces listes qu'à un administrateur : cliquez sur « Afficher » "
                                 "pour les lire (une demande administrateur). Vous pouvez ajouter sans les afficher.")
        top = tk.Frame(body, bg=BG)
        top.pack(fill="x", padx=28, pady=(0, 12))
        button(top, "Afficher les listes (administrateur)", self._load_lists, "accent", BG).pack(side="left")
        self.lists_status = tk.Label(top, text="Listes non chargées", font=font(9), bg=BG, fg=MUTED)
        self.lists_status.pack(side="left", padx=12)

        self.list_boxes: dict[str, tk.Listbox] = {}
        specs = [
            ("path", "Dossiers exclus de l'analyse",
             "Defender n'analyse pas ces dossiers. À réserver aux gros fichiers sûrs (disques Docker, modèles "
             "Ollama). Pour du code, un Dev Drive est préférable."),
            ("process", "Processus exclus", "Les fichiers ouverts par ces programmes ne sont pas analysés."),
            ("app", "Applications autorisées (anti-ransomware)",
             "Ces programmes peuvent modifier Documents, Images, Bureau… même en mode anti-ransomware activé."),
        ]
        for kind, title, desc in specs:
            c = Card(body, title, desc)
            row = tk.Frame(c, bg=CARD)
            lb = tk.Listbox(row, height=5, font=font(9), relief="flat", highlightthickness=1,
                            highlightbackground=BORDER, activestyle="none")
            lb.pack(side="left", fill="both", expand=True)
            bb = tk.Frame(row, bg=CARD)
            bb.pack(side="left", padx=(8, 0), anchor="n")
            button(bb, "Ajouter…", lambda k=kind: self._list_add(k)).pack(fill="x")
            button(bb, "Retirer", lambda k=kind: self._list_remove(k)).pack(fill="x", pady=(4, 0))
            c.add_widget(row, pady=(8, 14))
            self.list_boxes[kind] = lb
            self._pack_card(c)
        return outer

    def _load_lists(self):
        def done(results):
            data = next((r.data for r in results if r.data), None) or {}
            self.lists = {"path": list(data.get("ExclusionPath") or []),
                          "process": list(data.get("ExclusionProcess") or []),
                          "app": list(data.get("AllowedApps") or [])}
            self.lists_loaded = True
            self.lists_status.configure(text="Listes chargées", fg=GREEN)
            self._render_lists()
            self.set_status("Listes lues", GREEN)
        self.run_bg(lambda: dc.run_elevated([], read_lists=True), done, self._elevation_error,
                    busy_text="Lecture des listes (demande administrateur)…")

    def _render_lists(self):
        if not hasattr(self, "list_boxes"):
            return
        for kind, lb in self.list_boxes.items():
            lb.delete(0, "end")
            current = list(self.lists[kind])
            for key in self.pending:
                if key.startswith(f"list:{kind}:"):
                    _, _, op, value = key.split(":", 3)
                    if op == "add" and value not in current:
                        current.append(value)
            for v in current:
                tag = ""
                if f"list:{kind}:add:{v}" in self.pending:
                    tag = "   (à ajouter)"
                elif f"list:{kind}:remove:{v}" in self.pending:
                    tag = "   (à retirer)"
                lb.insert("end", v + tag)
                if tag:
                    lb.itemconfigure("end", fg=AMBER)
            if not current and not self.lists_loaded:
                lb.insert("end", "— cliquez sur « Afficher les listes » pour voir le contenu actuel —")
                lb.itemconfigure("end", fg=MUTED)

    def _list_change(self, kind: str, add: bool, value: str):
        names = {"path": "Exclusion dossier", "process": "Exclusion processus", "app": "Application autorisée"}
        opposite = f"list:{kind}:{'remove' if add else 'add'}:{value}"
        if opposite in self.pending:          # annule l'opération inverse en attente
            self.pending.pop(opposite)
        else:
            key = f"list:{kind}:{'add' if add else 'remove'}:{value}"
            self.pending[key] = (f"{names[kind]} {'+' if add else '−'} {value}", dc.cmd_list(kind, add, value))
        self._render_lists()
        self._update_pending_bar()

    def _list_add(self, kind: str):
        if kind == "path":
            v = filedialog.askdirectory(title="Dossier à exclure", parent=self.root)
        elif kind == "app":
            v = filedialog.askopenfilename(title="Application à autoriser", parent=self.root,
                                           filetypes=[("Programmes", "*.exe"), ("Tous les fichiers", "*.*")])
        else:
            v = simpledialog.askstring(APP_NAME, "Nom du programme à exclure (ex. node.exe) :", parent=self.root)
        if v:
            self._list_change(kind, True, str(Path(v)) if kind != "process" else v.strip())

    def _list_remove(self, kind: str):
        lb = self.list_boxes[kind]
        sel = lb.curselection()
        if not sel:
            return
        v = lb.get(sel[0]).replace("   (à ajouter)", "").replace("   (à retirer)", "")
        if v.startswith("—"):
            return
        if f"list:{kind}:add:{v}" in self.pending:
            self.pending.pop(f"list:{kind}:add:{v}")
            self._render_lists()
            self._update_pending_bar()
        else:
            self._list_change(kind, False, v)
