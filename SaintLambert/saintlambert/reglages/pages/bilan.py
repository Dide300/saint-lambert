"""Page « Bilan de sécurité » : score et points de contrôle de Windows."""
from __future__ import annotations

import time
import tkinter as tk

from ... import posture, widgets as W
from ...widgets import AMBER, BORDER, CARD, GREEN, MUTED, OFF_GREY, RED, TEXT, Card, button, font


class BilanPage:
    POSTURE_COLORS = {posture.OK: GREEN, posture.WARN: AMBER, posture.BAD: RED, posture.UNKNOWN: OFF_GREY}
    POSTURE_ICONS = {posture.OK: "✔", posture.WARN: "!", posture.BAD: "✖", posture.UNKNOWN: "?"}

    def _page_posture(self):
        outer, body = self._page("Bilan de sécurité",
                                 "Les protections de Windows, vérifiées d'un coup d'œil. Saint-Lambert refait ce bilan "
                                 "toutes les 6 heures et vous alerte si un point se dégrade (pare-feu coupé, Defender "
                                 "désactivé, DNS4EU remplacé…).")
        c = Card(body)
        head = tk.Frame(c, bg=CARD)
        self.post_score = tk.Label(head, text="Vérification en cours…", font=font(16, True), bg=CARD, fg=MUTED,
                                   anchor="w")
        self.post_score.pack(side="left")
        self.btn_post_refresh = button(head, "Vérifier à nouveau", self.load_posture)
        self.btn_post_refresh.pack(side="right")
        c.add_widget(head, pady=(14, 2))
        self.post_sub = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.post_sub, pady=(0, 14))
        self._pack_card(c)

        c = Card(body, "Points de contrôle")
        for i, cid in enumerate(posture.ORDER):
            if i:
                c.add_widget(tk.Frame(c, bg=BORDER, height=1), pady=0)
            row = tk.Frame(c, bg=CARD)
            row.columnconfigure(1, weight=1)
            icon = tk.Label(row, text="…", font=font(11, True), bg=OFF_GREY, fg="#ffffff", width=2)
            icon.grid(row=0, column=0, rowspan=2, sticky="n", padx=(0, 12), pady=2)
            title = tk.Label(row, text=cid, font=font(10, True), bg=CARD, fg=TEXT, anchor="w")
            title.grid(row=0, column=1, sticky="ew")
            detail = tk.Label(row, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                              wraplength=420)
            detail.grid(row=1, column=1, sticky="ew")
            act = tk.Frame(row, bg=CARD)
            act.grid(row=0, column=2, rowspan=2, sticky="e", padx=(10, 0))
            msg = tk.Label(row, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
            msg.grid(row=2, column=1, columnspan=2, sticky="ew")
            msg.grid_remove()
            row.bind("<Configure>", lambda e, d=detail, a=act: d.configure(
                wraplength=max(220, e.width - a.winfo_reqwidth() - W.px(60))), add="+")
            c.add_widget(row, pady=(10, 10))
            self.posture_rows[cid] = {"icon": icon, "title": title, "detail": detail, "act": act, "msg": msg}
        self._pack_card(c)

        c = Card(body, "Bon à savoir",
                 "• Tout est lu sans droits administrateur ; seules les corrections demandent le mot de passe admin.\n"
                 "• Le démarrage sécurisé se règle dans le BIOS, pas depuis Windows.\n"
                 "• Chiffrement du disque : gardez toujours la clé de récupération (compte Microsoft ou papier).")
        c.add_widget(tk.Frame(c, bg=CARD, height=4))
        self._pack_card(c)
        last = posture.last_report()
        if last:
            self._render_posture(last, stale=True)
        return outer

    def load_posture(self):
        if self.posture_loading:
            return
        self.posture_loading = True
        self.btn_post_refresh.configure(state="disabled")
        self.post_sub.configure(text="Vérification en cours (quelques secondes)…")

        def work():
            rep = posture.collect()
            if rep.checks:
                posture.save(rep)
                posture.close_fixed_alerts(rep)
            return rep

        def done(rep):
            self.posture_loading = False
            self.btn_post_refresh.configure(state="normal")
            self._render_posture(rep)

        def err(e):
            self.posture_loading = False
            self.btn_post_refresh.configure(state="normal")
            self.post_sub.configure(text=f"Échec de la vérification : {e}", fg=RED)
        self.run_bg(work, done, err)

    def _render_posture(self, rep: posture.Report, stale: bool = False):
        ok, total = rep.score
        bad = sum(1 for ch in rep.checks if ch.status == posture.BAD)
        warn = sum(1 for ch in rep.checks if ch.status == posture.WARN)
        color = GREEN if ok == total and total else RED if bad else AMBER
        self.post_score.configure(text=f"{ok} sur {total} points au vert", fg=color)
        parts = []
        if bad:
            parts.append(f"{bad} à corriger")
        if warn:
            parts.append(f"{warn} à améliorer")
        when = time.strftime("%d/%m/%Y à %H:%M", time.localtime(rep.date)) if rep.date else ""
        sub = " · ".join(p for p in (", ".join(parts) or "Tout est en ordre", rep.windows,
                                     f"{'dernier bilan' if stale else 'vérifié'} le {when}" if when else "") if p)
        self.post_sub.configure(text=sub, fg=MUTED)
        for ch in rep.checks:
            r = self.posture_rows.get(ch.id)
            if not r:
                continue
            r["icon"].configure(text=self.POSTURE_ICONS[ch.status], bg=self.POSTURE_COLORS[ch.status])
            r["title"].configure(text=ch.title)
            r["detail"].configure(text=ch.detail)
            for w in r["act"].winfo_children():
                w.destroy()
            if ch.action and ch.status != posture.OK:
                kind = "primary" if ch.status == posture.BAD else "normal"
                button(r["act"], ch.action_label or "Corriger",
                       lambda a=ch.action, cid=ch.id: self._posture_fix(cid, a), kind).pack(fill="x")
                if ch.action2:
                    button(r["act"], ch.action2_label, lambda a=ch.action2, cid=ch.id: self._posture_fix(cid, a)
                           ).pack(fill="x", pady=(4, 0))

    def _posture_fix(self, cid: str, action: str):
        if action.startswith("page:"):
            self.show_page(action[5:])
            return
        msg = self.posture_rows[cid]["msg"]
        msg.grid()
        msg.configure(text="En cours…", fg=MUTED)

        def done(text):
            msg.configure(text=text, fg=GREEN)
            if not action.startswith("open:"):
                self.load_posture()

        def err(e):
            from .defender_control import ElevationCancelled
            msg.configure(text="Demande administrateur refusée : rien n'a été modifié."
                          if isinstance(e, ElevationCancelled) else f"Échec : {e}", fg=RED)
        self.run_bg(lambda: posture.fix(action), done, err)
