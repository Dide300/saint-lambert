"""Page « Logiciels » : logiciels à mettre à jour (winget)."""
from __future__ import annotations

import time
import tkinter as tk
from tkinter import messagebox

from ... import APP_NAME, config, software
from ...widgets import AMBER, BORDER, CARD, GREEN, MUTED, RED, Card, button, font


class LogicielsPage:
    def _page_software(self):
        outer, body = self._page("Logiciels",
                                 "Les logiciels qui ont une mise à jour, d'après winget (le gestionnaire de paquets de "
                                 "Windows). Les failles des logiciels pas à jour sont la première porte d'entrée des "
                                 "attaques. Si un logiciel a besoin des droits administrateur, Windows demandera "
                                 "lui-même le mot de passe.")
        c = Card(body)
        head = tk.Frame(c, bg=CARD)
        self.sw_head = tk.Label(head, text="Pas encore vérifié", font=font(14, True), bg=CARD, fg=MUTED, anchor="w")
        self.sw_head.pack(side="left")
        self.btn_sw_all = button(head, "Tout mettre à jour", self._sw_update_all, "primary")
        self.btn_sw_all.pack(side="right")
        self.btn_sw_check = button(head, "Vérifier", lambda: self.load_software(fresh=True))
        self.btn_sw_check.pack(side="right", padx=6)
        c.add_widget(head, pady=(14, 2))
        self.sw_sub = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.sw_sub, pady=(0, 8))
        frame, self.sw_tree = self._tree(c, [("name", "Logiciel", 260, True), ("version", "Installée", 110, False),
                                             ("available", "Disponible", 110, False), ("state", "État", 160, False)],
                                         height=9)
        c.add_widget(frame, pady=(4, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Mettre à jour la sélection", self._sw_update_selected).pack(side="left")
        button(bb, "Ignorer ce logiciel", self._sw_ignore).pack(side="left", padx=6)
        c.add_widget(bb, pady=(0, 14))
        self._pack_card(c)

        c = Card(body, "Logiciels ignorés",
                 "Logiciels que vous mettez à jour autrement (par exemple par leur propre système de mise à jour).")
        row = tk.Frame(c, bg=CARD)
        self.sw_ign_lb = tk.Listbox(row, height=3, font=font(9), relief="flat", highlightthickness=1,
                                    highlightbackground=BORDER, activestyle="none")
        self.sw_ign_lb.pack(side="left", fill="x", expand=True)
        button(row, "Ne plus ignorer", self._sw_unignore).pack(side="left", padx=(8, 0), anchor="n")
        c.add_widget(row, pady=(8, 8))
        self._cfg_toggle(c, "software_check", "Vérifier chaque jour",
                         "Une notification quand de nouvelles mises à jour apparaissent.")
        self._pack_card(c)
        self._sw_render_ignored()
        return outer

    def _sw_render_ignored(self):
        self.sw_ign_lb.delete(0, "end")
        for i in self.cfg.get("software_ignored", []):
            self.sw_ign_lb.insert("end", i)

    def load_software(self, fresh: bool = True):
        if self.sw_busy:
            return
        self.sw_loaded = True
        last = software.load_last()
        if not fresh and last is not None:
            self._sw_render(last[0], last[1])
            return
        self.sw_busy = True
        for b in (self.btn_sw_check, self.btn_sw_all):
            b.configure(state="disabled")
        self.sw_sub.configure(text="Recherche des mises à jour avec winget (jusqu'à une minute)…", fg=MUTED)

        def done(pkgs):
            self._sw_idle()
            self._sw_render(pkgs, time.time())

        def err(e):
            self._sw_idle()
            self.sw_sub.configure(text=f"{e}", fg=RED)
        self.run_bg(lambda: software.list_upgrades(config.load().get("software_ignored", [])), done, err)

    def _sw_idle(self):
        self.sw_busy = False
        for b in (self.btn_sw_check, self.btn_sw_all):
            b.configure(state="normal")

    def _sw_render(self, pkgs, date: float):
        ign = {i.lower() for i in self.cfg.get("software_ignored", [])}
        pkgs = [k for k in pkgs if k.id.lower() not in ign]
        self.sw_packages = {k.id: k for k in pkgs}
        self.sw_tree.delete(*self.sw_tree.get_children())
        for k in pkgs:
            self.sw_tree.insert("", "end", iid=k.id, values=(k.name, k.version, k.available,
                                                             "nom tronqué : à faire à la main" if k.truncated else ""))
        n = len(pkgs)
        self.sw_head.configure(text="Tous les logiciels sont à jour" if n == 0 else
                               f"{n} mise{'s' if n > 1 else ''} à jour disponible{'s' if n > 1 else ''}",
                               fg=GREEN if n == 0 else AMBER)
        self.sw_sub.configure(text=f"Vérifié le {time.strftime('%d/%m/%Y à %H:%M', time.localtime(date))}", fg=MUTED)

    def _sw_selected(self) -> list[str]:
        return [i for i in self.sw_tree.selection() if i in self.sw_packages]

    def _sw_update_selected(self):
        ids = self._sw_selected()
        if not ids:
            self.set_status("Sélectionnez d'abord un ou plusieurs logiciels.", AMBER)
            return
        self._sw_update(ids)

    def _sw_update_all(self):
        ids = [i for i, k in self.sw_packages.items() if not k.truncated]
        if not ids:
            return
        if not messagebox.askyesno(APP_NAME, f"Mettre à jour {len(ids)} logiciel(s) ?\n\nFermez-les d'abord si possible. "
                                             "Windows peut demander le mot de passe administrateur pour certains.",
                                   parent=self.root):
            return
        self._sw_update(ids)

    def _sw_update(self, ids: list[str]):
        if self.sw_busy:
            return
        self.sw_busy = True
        for b in (self.btn_sw_check, self.btn_sw_all):
            b.configure(state="disabled")

        def work():
            results = {}
            for n, pid in enumerate(ids, 1):
                self.q.put((lambda _r, p=pid, n=n: self._sw_state(p, f"en cours ({n}/{len(ids)})…"), None, None))
                pkg = self.sw_packages.get(pid)
                results[pid] = software.upgrade(pid, f"{pkg.name} ({pkg.version} → {pkg.available})" if pkg else "")
                ok, msg = results[pid]
                self.q.put((lambda _r, p=pid, ok=ok, msg=msg: self._sw_state(p, "✔ mis à jour" if ok else f"✖ {msg}"),
                            None, None))
            return results

        def done(results):
            self._sw_idle()
            good = sum(1 for ok, _ in results.values() if ok)
            self.set_status(f"{good} sur {len(results)} logiciel(s) mis à jour.", GREEN if good == len(results) else AMBER)
            remaining = [k for pid, k in self.sw_packages.items() if not results.get(pid, (False, ""))[0]]
            software.save_last(remaining)

        def err(e):
            self._sw_idle()
            self.set_status(f"Erreur : {e}", RED)
        self.run_bg(work, done, err, busy_text="Mise à jour des logiciels…")

    def _sw_state(self, pid: str, text: str):
        if self.sw_tree.exists(pid):
            self.sw_tree.set(pid, "state", text)

    def _sw_ignore(self):
        ids = self._sw_selected()
        if not ids:
            self.set_status("Sélectionnez d'abord un logiciel.", AMBER)
            return

        def change(cfg):
            cfg["software_ignored"] = sorted(set(cfg.get("software_ignored", [])) | set(ids))
        self.cfg = config.update(change)
        for pid in ids:
            self.sw_tree.delete(pid)
            self.sw_packages.pop(pid, None)
        software.save_last(list(self.sw_packages.values()))
        self._sw_render(list(self.sw_packages.values()), time.time())
        self._sw_render_ignored()

    def _sw_unignore(self):
        sel = [self.sw_ign_lb.get(i) for i in self.sw_ign_lb.curselection()]
        if not sel:
            return

        def change(cfg):
            cfg["software_ignored"] = [i for i in cfg.get("software_ignored", []) if i not in sel]
        self.cfg = config.update(change)
        self._sw_render_ignored()
        self.set_status("Cliquez sur « Vérifier » pour le voir à nouveau dans la liste.", MUTED)
