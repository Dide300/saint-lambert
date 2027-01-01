"""Page « Réseau » : programmes connectés à Internet."""
from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from ... import APP_NAME, config, network_watch, threat_intel, widgets as W
from ...widgets import AMBER, CARD, GREEN, MUTED, RED, Card, button, font


class ReseauPage:
    def _page_netwatch(self):
        outer, body = self._page("Réseau",
                                 "Les programmes qui se connectent à Internet. Pendant les 24 premières heures, "
                                 "Saint-Lambert apprend ceux que vous utilisez ; ensuite, il signale tout nouveau "
                                 "programme, et toute connexion vers un serveur de pirates connu.")
        c = Card(body)
        self.nw_head = tk.Label(c, text="", font=font(12, True), bg=CARD, fg=MUTED, anchor="w")
        c.add_widget(self.nw_head, pady=(14, 2))
        self.nw_sub = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.nw_sub, pady=(0, 14))
        self._pack_card(c)

        c = Card(body, "Surveillance")
        self._cfg_toggle(c, "network_watch", "Surveiller les connexions",
                         "Lecture toutes les 10 secondes, directement dans Windows (aucun droit particulier).")
        self._cfg_toggle(c, "network_only_unsigned", "Seulement les programmes non signés",
                         "Un programme signé par son éditeur est noté sans alerte. Désactivez pour être prévenu de "
                         "chaque nouveau programme.")
        self._cfg_toggle(c, "network_threat_lists", "Serveurs malveillants connus",
                         "Listes ThreatFox et Feodo Tracker (abuse.ch), mises à jour toutes les 6 h et comparées sur "
                         "le PC : vos connexions ne sont envoyées nulle part.")
        self._pack_card(c)

        c = Card(body, "Programmes qui se connectent")
        frame, self.nw_tree = self._tree(c, [("name", "Programme", 180, True), ("publisher", "Éditeur", 170, True),
                                             ("state", "État", 110, False), ("first", "Vu le", 120, False)], height=10)
        self.nw_tree.bind("<Double-1>", self._nw_detail)
        c.add_widget(frame, pady=(8, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Bloquer (administrateur)", self._nw_block, "danger").pack(side="left")
        button(bb, "Débloquer", self._nw_unblock).pack(side="left", padx=6)
        button(bb, "Oublier", self._nw_forget).pack(side="left")
        button(bb, "Connexions actuelles", self._nw_live).pack(side="right")
        c.add_widget(bb, pady=(0, 6))
        self.nw_msg = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.nw_msg, pady=(0, 12))
        self._pack_card(c)
        self.nw_rows: dict[str, dict] = {}
        return outer

    def load_netwatch(self):
        def read():
            return network_watch.load(), network_watch.programs(), threat_intel.load_ips()

        def done(res):
            base, progs, intel = res
            if network_watch.learning(base):
                left = max(0, int((float(base.get("started", 0)) + network_watch.LEARNING_HOURS * 3600 - time.time()) / 3600))
                self.nw_head.configure(text=f"Apprentissage en cours (encore environ {left} h)", fg=AMBER)
            else:
                self.nw_head.configure(text="✔  Surveillance active", fg=GREEN)
            n_ip = len(intel.get("ips") or {})
            if not config.load().get("malwarebazaar_auth_key"):
                self.nw_head.configure(text="Clé abuse.ch manquante : liste ThreatFox indisponible (page Saint-Lambert "
                                            "→ « Obtenir une clé gratuite »)", fg=AMBER)
            when = time.strftime("%d/%m %H:%M", time.localtime(intel["date"])) if intel.get("date") else "jamais"
            self.nw_sub.configure(text=f"{len(progs)} programme(s) connu(s) · {n_ip} serveur(s) malveillant(s) dans les "
                                       f"listes (mises à jour : {when})" + (f"\n{' · '.join(intel.get('notes', []))}"
                                                                          if intel.get("notes") else ""))
            self.nw_tree.delete(*self.nw_tree.get_children())
            self.nw_rows = {}
            for p in progs:
                path = p.get("path", "")
                state = "bloqué" if p.get("blocked") else "autorisé" if p.get("allowed") else \
                    "signalé" if p.get("alerted") else "signé" if p.get("signed") else "connu"
                iid = path.lower()
                self.nw_rows[iid] = p
                self.nw_tree.insert("", "end", iid=iid, values=(
                    Path(path.replace("\\", "/")).name, p.get("publisher") or ("—" if not p.get("signed") else ""),
                    state, time.strftime("%d/%m/%Y %H:%M", time.localtime(float(p.get("first", 0))))))
        self.run_bg(read, done)

    def _nw_selected(self) -> dict | None:
        sel = self.nw_tree.selection()
        if not sel or sel[0] not in self.nw_rows:
            self.nw_msg.configure(text="Sélectionnez d'abord un programme.", fg=AMBER)
            return None
        return self.nw_rows[sel[0]]

    def _nw_detail(self, _e=None):
        p = self._nw_selected()
        if p:
            messagebox.showinfo(APP_NAME, f"Programme : {p.get('path')}\nÉditeur : {p.get('publisher') or '—'}\n"
                                          f"Signature valide : {'oui' if p.get('signed') else 'non'}\n"
                                          f"Première connexion vers : {p.get('remote', '—')}", parent=self.root)

    def _nw_action(self, fn, ok_text: str):
        p = self._nw_selected()
        if not p:
            return
        self.nw_msg.configure(text="En cours…", fg=MUTED)

        def done(_):
            self.nw_msg.configure(text=ok_text, fg=GREEN)
            self.load_netwatch()

        def err(e):
            from .defender_control import ElevationCancelled
            self.nw_msg.configure(text="Demande administrateur refusée : rien n'a été modifié."
                                  if isinstance(e, ElevationCancelled) else f"Échec : {e}", fg=RED)
        self.run_bg(lambda: fn(p["path"]), done, err)

    def _nw_block(self):
        self._nw_action(network_watch.block, "Bloqué : ce programme ne peut plus se connecter à Internet.")

    def _nw_unblock(self):
        self._nw_action(network_watch.unblock, "Débloqué.")

    def _nw_forget(self):
        self._nw_action(network_watch.forget, "Oublié : il sera de nouveau examiné à sa prochaine connexion.")

    def _nw_live(self):
        def done(conns):
            win = tk.Toplevel(self.root)
            win.title(f"{APP_NAME} — connexions actuelles")
            win.configure(bg=CARD)
            win.geometry(f"{W.px(720)}x{W.px(420)}")
            frame, tree = self._tree(win, [("name", "Programme", 200, True), ("remote", "Destination", 260, True),
                                           ("port", "Port", 70, False), ("flag", "Liste noire", 120, False)], height=14)
            frame.pack(fill="both", expand=True, padx=10, pady=10)
            intel = threat_intel.load_ips()
            for c in sorted(conns, key=lambda c: c.name.lower()):
                bad = threat_intel.lookup_ip(c.remote, intel)
                tree.insert("", "end", values=(c.name, c.remote, c.port, bad.get("malware", "OUI") if bad else ""))
            tk.Label(win, text="« (système) » : service de Windows ou programme d'un autre compte, dont le chemin "
                               "n'est pas lisible sans droits administrateur.", font=font(8), bg=CARD, fg=MUTED,
                     anchor="w").pack(fill="x", padx=10, pady=(0, 8))
        self.run_bg(network_watch.connections, done)
