"""Page « Démarrage » : programmes lancés au démarrage de Windows."""
from __future__ import annotations

import tkinter as tk
from tkinter import messagebox

from ... import APP_NAME, persistence, defender_control as dc
from ...widgets import AMBER, BORDER, CARD, GREEN, MUTED, RED, Card, button, font


class DemarragePage:
    def _page_startup(self):
        outer, body = self._page("Programmes au démarrage",
                                 "Tout ce qui se lance automatiquement avec Windows. Saint-Lambert signale chaque "
                                 "nouvel ajout ; ici vous pouvez tout passer en revue et désactiver ce qui est inutile "
                                 "ou suspect. La désactivation est réversible.")
        c = Card(body, "En service")
        top = tk.Frame(c, bg=CARD)
        button(top, "Actualiser", self.load_startup).pack(side="left")
        button(top, "Désactiver la sélection", self._startup_disable, "accent").pack(side="left", padx=6)
        self.startup_filter = tk.StringVar(value="")
        tk.Label(top, text="Filtrer :", font=font(9), bg=CARD, fg=MUTED).pack(side="left", padx=(12, 4))
        ent = tk.Entry(top, textvariable=self.startup_filter, font=font(9), relief="flat", highlightthickness=1,
                       highlightbackground=BORDER, width=18)
        ent.pack(side="left", ipady=2)
        self.startup_filter.trace_add("write", lambda *_: self._render_startup())
        self.startup_status = tk.Label(top, text="", font=font(9), bg=CARD, fg=MUTED)
        self.startup_status.pack(side="left", padx=10)
        c.add_widget(top, pady=(8, 6))
        frame, self.startup_tree = self._tree(c, [("type", "Type", 170, False), ("name", "Nom", 200, True),
                                                  ("cmd", "Commande", 300, True)], height=12)
        self.startup_tree.tag_configure("system", foreground=MUTED)
        self.startup_tree.bind("<Double-1>", self._startup_detail)
        c.add_widget(frame, pady=(0, 6))
        tk.Label(c, text="En gris : services intégrés à Windows (jamais signalés). Double-clic : détail.",
                 font=font(8), bg=CARD, fg=MUTED, anchor="w").grid(row=c._row, column=0, sticky="w", padx=16, pady=(0, 12))
        c._row += 1
        self._pack_card(c)

        c = Card(body, "Désactivés par Saint-Lambert")
        frame, self.disabled_tree = self._tree(c, [("type", "Type", 170, False), ("name", "Nom", 200, True),
                                                   ("date", "Désactivé le", 150, False)], height=5)
        c.add_widget(frame, pady=(8, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Réactiver la sélection", self._startup_enable).pack(side="left")
        button(bb, "Nouvelle référence", self._startup_rebaseline).pack(side="left", padx=6)
        tk.Label(bb, text="« Nouvelle référence » : accepte tout ce qui démarre actuellement.", font=font(8),
                 bg=CARD, fg=MUTED).pack(side="left", padx=6)
        c.add_widget(bb)
        self._pack_card(c)
        return outer

    def load_startup(self):
        self.startup_status.configure(text="Lecture en cours…", fg=MUTED)

        def done(entries):
            self.startup_entries = {e.key: e for e in entries}
            self.startup_loaded = True
            self._render_startup()
            self.startup_status.configure(text=f"{len(entries)} éléments", fg=MUTED)
        self.run_bg(persistence.collect, done)

    def _render_startup(self):
        tree = self.startup_tree
        tree.delete(*tree.get_children())
        flt = self.startup_filter.get().lower().strip()
        order = {"run": 0, "startup": 1, "task": 2, "extension": 3, "service": 4}
        for e in sorted(self.startup_entries.values(), key=lambda e: (order.get(e.category, 9), e.name.lower())):
            if flt and flt not in f"{e.name} {e.command} {e.label}".lower():
                continue
            tree.insert("", "end", iid=e.key, values=(e.label, e.name, e.command),
                        tags=("system",) if e.trusted_location else ())
        dt = self.disabled_tree
        dt.delete(*dt.get_children())
        for d in persistence.disabled_list():
            dt.insert("", "end", iid=d["key"], values=(persistence.CATEGORY_LABELS.get(d["category"], ""),
                                                       d["name"], d.get("disabled_at", "")))

    def _startup_detail(self, _e):
        sel = self.startup_tree.selection()
        e = self.startup_entries.get(sel[0]) if sel else None
        if e:
            messagebox.showinfo(APP_NAME, f"Type : {e.label}\nNom : {e.name}\nEmplacement : {e.location}\n"
                                          f"Commande : {e.command}", parent=self.root)

    def _startup_disable(self):
        sel = self.startup_tree.selection()
        e = self.startup_entries.get(sel[0]) if sel else None
        if not e:
            messagebox.showinfo(APP_NAME, "Sélectionnez d'abord un élément.", parent=self.root)
            return
        warn = ("\n\nAttention : c'est un service de Windows. Le désactiver peut empêcher Windows de fonctionner "
                "correctement." if e.trusted_location else "")
        if not messagebox.askyesno(APP_NAME, f"Désactiver « {e.name} » ?\n\n{e.label} — {e.command}{warn}",
                                   parent=self.root, icon="warning" if warn else "question"):
            return

        def done(msg):
            self.startup_status.configure(text=msg, fg=GREEN)
            self.load_startup()
        self.run_bg(lambda: persistence.disable(e), done, self._startup_error)

    def _startup_enable(self):
        sel = self.disabled_tree.selection()
        if not sel:
            return

        def done(msg):
            self.startup_status.configure(text=msg, fg=GREEN)
            self.load_startup()
        self.run_bg(lambda: persistence.enable(sel[0]), done, self._startup_error)

    def _startup_rebaseline(self):
        if messagebox.askyesno(APP_NAME, "Accepter tout ce qui démarre actuellement comme normal ?\n\n"
                                         "Seuls les ajouts futurs seront signalés.", parent=self.root):
            self.run_bg(persistence.reset_baseline,
                        lambda n: self.startup_status.configure(text=f"Nouvelle référence : {n} éléments", fg=GREEN))

    def _startup_error(self, exc):
        if isinstance(exc, dc.ElevationCancelled):
            self.startup_status.configure(text="Demande administrateur refusée : rien n'a été modifié", fg=AMBER)
        else:
            self.startup_status.configure(text=f"Échec : {exc}", fg=RED)
