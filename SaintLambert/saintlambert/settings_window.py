"""Fenêtre de réglages de Saint-Lambert.

- Réglages Saint-Lambert : enregistrés immédiatement (aucun droit particulier).
- Réglages Defender : mis « en attente », puis appliqués tous ensemble en une seule
  demande administrateur via la barre du bas.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import APP_NAME, __version__, autostart, config, defender, logs, malwarebazaar, persistence, privacy, quarantine, updater
from . import dns_protect, network_watch, posture, report, software, threat_intel
from . import defender_control as dc
from .paths import BUILTIN_RULES_DIR, DEFENDER_SCRIPT, FROZEN, IS_WINDOWS
from . import widgets as W
from .widgets import (ACCENT, AMBER, BG, BORDER, CARD, GREEN, MUTED, OFF_GREY, RED, SIDEBAR, SIDEBAR_ACTIVE,
                      SIDEBAR_TEXT, TEXT, YELLOW, Card, ScrollFrame, Segmented, ToggleSwitch, button, font,
                      setup_root)

WINDOW_TITLE = f"{APP_NAME} — Réglages"
ABUSE_AUTH_URL = "https://auth.abuse.ch/"
LEVELS = [(dc.OFF, "Désactivé", OFF_GREY), (dc.AUDIT, "Audit", AMBER), (dc.ON, "Activé", GREEN)]
LEVEL_NAME = {dc.OFF: "Désactivé", dc.AUDIT: "Audit", dc.ON: "Activé", 6: "Avertir"}
VERDICT_COLORS = {"propre": GREEN, "suspect": AMBER, "malveillant": RED}

PAGES = [
    ("posture", "Bilan de sécurité"),
    ("sl", "Saint-Lambert"),
    ("defender", "Defender"),
    ("asr", "Règles ASR"),
    ("lists", "Exclusions"),
    ("startup", "Démarrage"),
    ("privacy", "Caméra et micro"),
    ("network", "Navigation"),
    ("netwatch", "Réseau"),
    ("software", "Logiciels"),
    ("quarantine", "Quarantaine"),
    ("history", "Historique"),
    ("about", "À propos"),
]


def open_path(p) -> None:
    p = str(p)
    if IS_WINDOWS:
        os.startfile(p)  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["xdg-open", p])


class SettingsApp:
    def __init__(self, page: str = "posture"):
        self.root = tk.Tk()
        setup_root(self.root, WINDOW_TITLE)
        self.root.geometry(f"{W.px(980)}x{W.px(700)}")
        self.root.minsize(W.px(860), W.px(560))
        self.cfg = config.load()
        self.state = dc.DefenderState(error="Lecture de l'état de Defender…")
        self.pending: dict[str, tuple[str, str]] = {}        # clé -> (libellé, commande PowerShell)
        self.lists: dict[str, list[str]] = {"path": [], "process": [], "app": []}
        self.lists_loaded = False
        self.startup_loaded = False
        self.startup_entries: dict[str, persistence.Entry] = {}
        self.available_update = None
        self.posture_loading = False
        self.sw_loaded = False
        self.sw_busy = False
        self.sw_packages: dict[str, software.Package] = {}
        self.posture_rows: dict[str, dict] = {}
        self.q: queue.Queue = queue.Queue()
        self.busy = False

        self.def_toggles: dict[str, tuple[ToggleSwitch, tk.Label]] = {}
        self.asr_widgets: dict[str, tuple[Segmented, tk.Label]] = {}

        self._build_layout()
        self.pages: dict[str, tk.Frame] = {}
        for key, _ in PAGES:
            frame = getattr(self, f"_page_{key}")()
            frame.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = frame
        self.show_page(page if page in self.pages else "posture")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll)
        self.refresh_defender()

    # ================================================================ structure
    def _build_layout(self):
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)

        side = tk.Frame(self.root, bg=SIDEBAR, width=W.px(210))
        side.grid(row=0, column=0, rowspan=3, sticky="ns")
        side.grid_propagate(False)
        brand = tk.Frame(side, bg=SIDEBAR)
        brand.pack(fill="x", padx=18, pady=(20, 24))
        tk.Frame(brand, bg=ACCENT, width=6, height=38).pack(side="left", padx=(0, 10))
        txt = tk.Frame(brand, bg=SIDEBAR)
        txt.pack(side="left")
        tk.Label(txt, text="Saint-Lambert", font=font(14, True), bg=SIDEBAR, fg="#ffffff").pack(anchor="w")
        tk.Label(txt, text="protection du PC", font=font(9), bg=SIDEBAR, fg=YELLOW).pack(anchor="w")

        self.nav: dict[str, tk.Label] = {}
        for key, label in PAGES:
            lb = tk.Label(side, text=label, font=font(10), bg=SIDEBAR, fg=SIDEBAR_TEXT, anchor="w",
                          padx=22, pady=9, cursor="hand2")
            lb.pack(fill="x")
            lb.bind("<Button-1>", lambda e, k=key: self.show_page(k))
            self.nav[key] = lb
        tk.Label(side, text=f"version {__version__}", font=font(8), bg=SIDEBAR, fg="#768390").pack(
            side="bottom", anchor="w", padx=22, pady=14)

        self.content = tk.Frame(self.root, bg=BG)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        # Barre des modifications Defender en attente
        self.pending_bar = tk.Frame(self.root, bg="#fff8c5", highlightbackground="#d4a72c", highlightthickness=1)
        self.pending_label = tk.Label(self.pending_bar, text="", font=font(10, True), bg="#fff8c5", fg=TEXT)
        self.pending_label.pack(side="left", padx=16, pady=10)
        button(self.pending_bar, "Appliquer (administrateur)", self.apply_pending, "primary", "#fff8c5").pack(
            side="right", padx=(6, 16), pady=8)
        button(self.pending_bar, "Annuler", self.cancel_pending, "normal", "#fff8c5").pack(side="right", pady=8)

        self.status = tk.Label(self.root, text="", font=font(9), bg="#eaeef2", fg=MUTED, anchor="w", padx=14, pady=4)
        self.status.grid(row=2, column=1, sticky="ew")

    def show_page(self, key: str):
        for k, lb in self.nav.items():
            active = k == key
            lb.configure(bg=SIDEBAR_ACTIVE if active else SIDEBAR, fg="#ffffff" if active else SIDEBAR_TEXT,
                         font=font(10, active))
        self.pages[key].tkraise()
        if key == "history":
            self.load_history()
        elif key == "quarantine":
            self.load_quarantine()
        elif key == "startup" and not self.startup_loaded:
            self.load_startup()
        elif key == "privacy":
            self.load_privacy()
        elif key == "network":
            self.load_network()
        elif key == "netwatch":
            self.load_netwatch()
        elif key == "software" and not self.sw_loaded:
            self.load_software(fresh=False)
        elif key == "posture" and not self.posture_loading:
            self.load_posture()

    def _page(self, title: str, subtitle: str) -> tuple[tk.Frame, tk.Frame]:
        outer = tk.Frame(self.content, bg=BG)
        sf = ScrollFrame(outer)
        sf.pack(fill="both", expand=True)
        body = sf.inner
        tk.Label(body, text=title, font=font(18, True), bg=BG, fg=TEXT, anchor="w").pack(
            fill="x", padx=28, pady=(22, 0))
        sub = tk.Label(body, text=subtitle, font=font(10), bg=BG, fg=MUTED, anchor="w", justify="left",
                       wraplength=640)
        sub.pack(fill="x", padx=28, pady=(2, 14))
        body.bind("<Configure>", lambda e: sub.configure(wraplength=max(300, e.width - 60)), add="+")
        return outer, body

    @staticmethod
    def _pack_card(card: Card):
        card.pack(fill="x", padx=28, pady=(0, 16))

    # ================================================================ tâches de fond
    def run_bg(self, fn, done=None, error=None, busy_text: str = ""):
        if busy_text:
            self.set_status(busy_text)
            self.root.configure(cursor="watch")

        def worker():
            try:
                self.q.put((done, fn(), None))
            except Exception as e:  # remonté dans le thread graphique
                self.q.put((error, None, e))
        threading.Thread(target=worker, daemon=True).start()

    def _poll(self):
        try:
            while True:
                cb, result, exc = self.q.get_nowait()
                self.root.configure(cursor="")
                if exc is not None:
                    if cb:
                        cb(exc)
                    else:
                        self.set_status(f"Erreur : {exc}", RED)
                elif cb:
                    cb(result)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def set_status(self, text: str, color: str = MUTED):
        self.status.configure(text=text, fg=color)

    # ================================================================ bilan de sécurité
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

    # ================================================================ page Saint-Lambert
    def _save_cfg(self, key, value, label: str = ""):
        self.cfg = config.update(lambda c: c.__setitem__(key, value))
        self.set_status(f"Enregistré — {label or key}", GREEN)

    def _cfg_toggle(self, card: Card, key: str, title: str, desc: str):
        card.add_row(title, desc, lambda p: ToggleSwitch(p, self.cfg.get(key, False),
                                                         lambda v: self._save_cfg(key, v, title)))

    def _page_sl(self):
        outer, body = self._page("Saint-Lambert",
                                 "Les réglages de l'outil de la barre des tâches. Chaque changement est enregistré "
                                 "immédiatement et pris en compte en quelques secondes.")
        # --- Surveillance
        c = Card(body, "Surveillance")
        self._cfg_toggle(c, "watch_enabled", "Surveiller les téléchargements",
                         "Chaque nouveau fichier est vérifié dès que son téléchargement est terminé.")
        folders = tk.Frame(c, bg=CARD)
        self.folders_lb = tk.Listbox(folders, height=3, font=font(9), relief="flat", highlightthickness=1,
                                     highlightbackground=BORDER, activestyle="none")
        self.folders_lb.pack(side="left", fill="x", expand=True)
        for f in self.cfg.get("watch_folders", []):
            self.folders_lb.insert("end", f)
        fb = tk.Frame(folders, bg=CARD)
        fb.pack(side="left", padx=(8, 0), anchor="n")
        button(fb, "Ajouter…", self._add_folder).pack(fill="x")
        button(fb, "Retirer", self._remove_folder).pack(fill="x", pady=(4, 0))
        tk.Label(c, text="Dossiers surveillés", font=font(9, True), bg=CARD, fg=TEXT, anchor="w").grid(
            row=c._row, column=0, sticky="w", padx=16)
        c._row += 1
        c.add_widget(folders)
        self._cfg_toggle(c, "defender_scan_on_download", "Analyse Defender des téléchargements",
                         "Lance en plus une analyse Defender explicite. Inutile en temps normal : "
                         "la protection en temps réel le fait déjà.")
        self._cfg_toggle(c, "notify_clean", "Notifier aussi les fichiers sans danger",
                         "Par défaut, Saint-Lambert reste silencieux tant que rien n'est trouvé.")
        self._pack_card(c)

        # --- Rapport hebdomadaire
        c = Card(body, "Rapport hebdomadaire",
                 "Chaque lundi à 9 h (ou au premier démarrage qui suit), une page résume la semaine : bilan de "
                 "sécurité, alertes, fichiers analysés, clés USB, nouveaux programmes connectés, logiciels à mettre "
                 "à jour, et ce qu'il reste à faire. Les données restent sur le PC.")
        self._cfg_toggle(c, "weekly_report", "Rapport chaque semaine", "")
        self._cfg_toggle(c, "report_auto_open", "L'ouvrir automatiquement",
                         "Sinon, une simple notification ; le rapport reste dans le dossier des rapports.")
        rb = tk.Frame(c, bg=CARD)
        button(rb, "Générer maintenant (7 derniers jours)", self._report_now, "primary").pack(side="left")
        button(rb, "Ouvrir le dossier des rapports", self._report_folder).pack(side="left", padx=6)
        self.report_msg = tk.Label(rb, text="", font=font(9), bg=CARD, fg=MUTED)
        self.report_msg.pack(side="left", padx=8)
        c.add_widget(rb, pady=(4, 14))
        self._pack_card(c)

        # --- Anti-intrusion
        c = Card(body, "Anti-intrusion",
                 "Les intrusions de 2026 passent surtout par la victime elle-même : fausse vérification « Je ne suis "
                 "pas un robot » qui fait coller une commande, faux conseiller qui fait installer AnyDesk, logiciel "
                 "malveillant qui affaiblit Defender.")
        self._cfg_toggle(c, "clipguard", "Garde ClickFix (presse-papiers)",
                         "Prévient dès qu'une page copie une commande dangereuse, avant qu'elle soit collée dans "
                         "Exécuter (Win+R) ou le Terminal. Le presse-papiers est lu sur le PC, rien n'est envoyé.")
        self._cfg_toggle(c, "rmm_watch", "Prise en main à distance",
                         "Alerte quand AnyDesk, TeamViewer, Assistance rapide, RustDesk… démarre.")
        self._cfg_toggle(c, "defender_watch", "Attaques contre Defender",
                         "Alerte si une exclusion est ajoutée, si une protection est coupée, et à chaque détection.")
        row = tk.Frame(c, bg=CARD)
        tk.Label(row, text="Outils autorisés", font=font(9, True), bg=CARD, fg=TEXT).pack(side="left")
        self.rmm_lb = tk.Listbox(row, height=2, font=font(9), relief="flat", highlightthickness=1,
                                 highlightbackground=BORDER, activestyle="none")
        self.rmm_lb.pack(side="left", fill="x", expand=True, padx=8)
        button(row, "Retirer", self._rmm_remove).pack(side="left")
        for t in self.cfg.get("rmm_allowed", []):
            self.rmm_lb.insert("end", t)
        c.add_widget(row, pady=(4, 14))
        self._pack_card(c)

        # --- Clés USB
        c = Card(body, "Clés USB et disques externes",
                 "Dès qu'une clé USB, une carte SD ou un disque externe est branché, Saint-Lambert le vérifie. "
                 "Rien n'est lancé depuis la clé : les fichiers sont seulement lus.")
        self._cfg_toggle(c, "usb_watch", "Analyser automatiquement au branchement",
                         "Pièges des virus USB (autorun.inf, raccourcis qui lancent cmd ou PowerShell, dossiers cachés), "
                         "puis programmes et scripts vérifiés comme les téléchargements.")
        self._cfg_toggle(c, "usb_defender_scan", "Analyse Defender de toute la clé",
                         "Plus complet, mais plus long sur un gros disque. Defender isole lui-même ce qu'il trouve.")
        self._cfg_toggle(c, "usb_notify_clean", "Prévenir aussi quand la clé est saine",
                         "Une notification « rien à signaler » à la fin de l'analyse.")
        self._pack_card(c)

        # --- MalwareBazaar
        c = Card(body, "Clé abuse.ch (MalwareBazaar, URLhaus, ThreatFox)",
                 "abuse.ch (Suisse) tient les bases européennes de logiciels malveillants, de liens piégés et de "
                 "serveurs de pirates. La clé est gratuite. Sans elle, Saint-Lambert ne peut vérifier ni les "
                 "empreintes de fichiers, ni les liens, ni les serveurs malveillants. Seules les empreintes et les "
                 "liens sont envoyés, jamais vos fichiers.")
        howto = tk.Frame(c, bg=CARD)
        tk.Label(howto, text="Obtenir la clé : 1. connectez-vous (compte Google, GitHub, LinkedIn ou X)  "
                             "2. « Optional: Auth-Key » → Generate  3. copiez-la ci-dessous.",
                 font=font(9), bg=CARD, fg=TEXT, anchor="w", justify="left", wraplength=460).pack(side="left", fill="x",
                                                                                           expand=True)
        button(howto, "Obtenir une clé gratuite ↗", lambda: self._open_url(ABUSE_AUTH_URL), "primary").pack(
            side="right", padx=(8, 0))
        c.add_widget(howto, pady=(8, 4))
        self._cfg_toggle(c, "malwarebazaar_enabled", "Vérifier les empreintes en ligne", "")
        keyrow = tk.Frame(c, bg=CARD)
        tk.Label(keyrow, text="Clé Auth-Key", font=font(9, True), bg=CARD, fg=TEXT).pack(side="left")
        self.key_var = tk.StringVar(value=self.cfg.get("malwarebazaar_auth_key", ""))
        button(keyrow, "Tester", self._test_key).pack(side="right")
        button(keyrow, "Enregistrer", self._save_key).pack(side="right", padx=(8, 4))
        self.key_show = tk.BooleanVar(value=False)
        tk.Checkbutton(keyrow, text="Afficher", variable=self.key_show, bg=CARD, font=font(9),
                       activebackground=CARD, highlightthickness=0,
                       command=lambda: self.key_entry.configure(show="" if self.key_show.get() else "•")).pack(side="right")
        self.key_entry = tk.Entry(keyrow, textvariable=self.key_var, show="•", font=font(10), relief="flat",
                                  highlightthickness=1, highlightbackground=BORDER, width=12)
        self.key_entry.pack(side="left", padx=8, fill="x", expand=True, ipady=3)
        c.add_widget(keyrow, pady=(0, 4))
        has_key = bool(self.cfg.get("malwarebazaar_auth_key"))
        self.key_status = tk.Label(c, text="Clé enregistrée. « Tester » vérifie qu'elle fonctionne." if has_key else
                                   "Aucune clé : cliquez sur « Obtenir une clé gratuite », puis collez-la ici.",
                                   font=font(9), bg=CARD, fg=MUTED if has_key else AMBER, anchor="w")
        c.add_widget(self.key_status, pady=(0, 12))
        self._pack_card(c)

        # --- Réaction
        c = Card(body, "Réaction aux menaces")
        self._cfg_toggle(c, "auto_quarantine", "Quarantaine automatique",
                         "Les fichiers jugés dangereux sont isolés sans demander. Désactivé : une fenêtre "
                         "d'alerte vous propose « Mettre en quarantaine » ou « Autoriser ».")
        self._cfg_toggle(c, "persistence_watch", "Surveiller les programmes au démarrage",
                         "Signale tout programme qui s'ajoute au démarrage de Windows (registre, tâches planifiées, "
                         "services, extensions de navigateur). Contrôle toutes les 5 minutes.")
        self._pack_card(c)

        # --- YARA
        c = Card(body, "Règles YARA",
                 "Détection de techniques d'attaque connues (scripts téléchargeurs, raccourcis piégés…). "
                 "Vos propres règles s'ajoutent aux règles livrées.")
        self._cfg_toggle(c, "yara_enabled", "Analyser avec les règles YARA", "")
        self._cfg_toggle(c, "community_rules", "Règles communautaires YARA-Forge",
                         "Plusieurs milliers de règles de la communauté (sélection « core », peu de faux positifs), "
                         "mises à jour chaque semaine. Testées avant d'être appliquées.")
        cr = tk.Frame(c, bg=CARD)
        button(cr, "Mettre à jour maintenant", self._update_rules).pack(side="left")
        info = updater.rules_info()
        self.community_status = tk.Label(
            cr, font=font(9), bg=CARD, fg=MUTED,
            text=(f"{info.get('count')} règles, version {info.get('version')}" if info.get("count")
                  else "Pas encore téléchargées (automatique dans les minutes qui suivent le démarrage)"))
        self.community_status.pack(side="left", padx=10)
        c.add_widget(cr)
        yr = tk.Frame(c, bg=CARD)
        button(yr, "Mes règles…", lambda: open_path(self.cfg["yara_rules_dir"])).pack(side="left")
        button(yr, "Règles livrées…", lambda: open_path(BUILTIN_RULES_DIR)).pack(side="left", padx=6)
        button(yr, "Vérifier les règles", self._check_rules).pack(side="left")
        self.rules_status = tk.Label(yr, text="", font=font(9), bg=CARD, fg=MUTED)
        self.rules_status.pack(side="left", padx=10)
        c.add_widget(yr)
        self._pack_card(c)

        # --- Intégration Windows
        c = Card(body, "Intégration à Windows")
        ctl, _ = c.add_row("Démarrer avec Windows",
                           "L'icône bouclier apparaît automatiquement à l'ouverture de session.",
                           lambda p: ToggleSwitch(p, autostart.autostart_enabled(), self._set_autostart))
        ctl.set_enabled(IS_WINDOWS)
        ctl, _ = c.add_row("Menu clic droit « Envoyer vers »",
                           "Ajoute « Saint-Lambert - analyser » pour vérifier n'importe quel fichier ou dossier.",
                           lambda p: ToggleSwitch(p, autostart.sendto_enabled(), self._set_sendto))
        ctl.set_enabled(IS_WINDOWS)
        self._pack_card(c)
        return outer

    def _add_folder(self):
        d = filedialog.askdirectory(title="Dossier à surveiller", parent=self.root)
        if d and d not in self.cfg["watch_folders"]:
            d = str(Path(d))
            self.cfg["watch_folders"].append(d)
            self.folders_lb.insert("end", d)
            self._save_cfg("watch_folders", self.cfg["watch_folders"], "dossiers surveillés")

    def _remove_folder(self):
        sel = self.folders_lb.curselection()
        if not sel:
            return
        d = self.folders_lb.get(sel[0])
        self.folders_lb.delete(sel[0])
        self.cfg["watch_folders"] = [f for f in self.cfg["watch_folders"] if f != d]
        self._save_cfg("watch_folders", self.cfg["watch_folders"], "dossiers surveillés")

    def _save_key(self):
        self._save_cfg("malwarebazaar_auth_key", self.key_var.get().strip(), "clé MalwareBazaar")
        self.key_status.configure(text="Clé enregistrée.", fg=GREEN)

    def _rmm_remove(self):
        sel = [self.rmm_lb.get(i) for i in self.rmm_lb.curselection()]
        if not sel:
            return

        def change(cfg):
            cfg["rmm_allowed"] = [t for t in cfg.get("rmm_allowed", []) if t not in sel]
        self.cfg = config.update(change)
        for i in reversed(self.rmm_lb.curselection()):
            self.rmm_lb.delete(i)
        self.set_status("Cet outil sera de nouveau signalé.", GREEN)

    def _report_now(self):
        self.report_msg.configure(text="Préparation…", fg=MUTED)

        def done(path):
            self.report_msg.configure(text=f"Ouvert : {path.name}", fg=GREEN)
        self.run_bg(lambda: report.generate(open_it=True), done)

    def _report_folder(self):
        report.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        open_path(report.REPORTS_DIR)

    @staticmethod
    def _open_url(url: str):
        import webbrowser
        webbrowser.open(url)

    def _test_key(self):
        key = self.key_var.get().strip()
        if not key:
            self.key_status.configure(text="Saisissez d'abord la clé.", fg=RED)
            return
        # Empreinte de test (aucun fichier réel) : la réponse attendue est « inconnu »
        probe = "0" * 63 + "1"

        def done(r):
            if r.status in ("inconnu", "malware"):
                self.key_status.configure(text="Connexion à MalwareBazaar réussie : la clé fonctionne.", fg=GREEN)
            else:
                self.key_status.configure(text=f"Échec : {r.detail or r.status}", fg=RED)
        self.key_status.configure(text="Test en cours…", fg=MUTED)
        self.run_bg(lambda: malwarebazaar.lookup(probe, key, use_cache=False), done)

    def _check_rules(self):
        from .analyzer import Analyzer
        cfg = dict(self.cfg, yara_enabled=True)

        def done(msg):
            ok = "chargé" in msg
            self.rules_status.configure(text=msg, fg=GREEN if ok else RED)
        self.run_bg(lambda: Analyzer(cfg).reload_rules(), done)

    def _update_rules(self):
        self.community_status.configure(text="Téléchargement des règles…", fg=MUTED)

        def done(msg):
            self.community_status.configure(text=msg, fg=GREEN)
            import time
            self.cfg = config.update(lambda c: c.__setitem__("rules_stamp", time.time()))  # la barre des tâches recharge

        def err(e):
            self.community_status.configure(text=f"Échec : {e}", fg=RED)
        self.run_bg(lambda: updater.update_rules(force=True), done, err)

    def _set_autostart(self, on: bool):
        try:
            autostart.set_autostart(on)
            self.set_status("Démarrage automatique " + ("activé" if on else "désactivé"), GREEN)
        except OSError as e:
            self.set_status(f"Erreur : {e}", RED)

    def _set_sendto(self, on: bool):
        self.run_bg(lambda: autostart.set_sendto(on),
                    lambda _: self.set_status("Menu Envoyer vers " + ("ajouté" if on else "retiré"), GREEN))

    # ================================================================ page Defender
    def _page_defender(self):
        outer, body = self._page("Microsoft Defender",
                                 "Les modifications sont mises en attente, puis appliquées toutes ensemble avec "
                                 "une seule demande administrateur (barre jaune en bas).")
        # --- État
        self.def_card = Card(body)
        self.def_headline = tk.Label(self.def_card, text="", font=font(13, True), bg=CARD, anchor="w")
        self.def_card.add_widget(self.def_headline, pady=(14, 2))
        self.def_details = tk.Label(self.def_card, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w",
                                    justify="left")
        self.def_card.add_widget(self.def_details, pady=(0, 6))
        br = tk.Frame(self.def_card, bg=CARD)
        button(br, "Actualiser", lambda: self.refresh_defender(ask=True)).pack(side="left")
        button(br, "Mettre à jour les signatures", self._update_signatures).pack(side="left", padx=6)
        self.def_card.add_widget(br, pady=(4, 14))
        self._pack_card(self.def_card)

        # --- Protection
        c = Card(body, "Protection")
        rows = [
            ("network", "Protection réseau",
             "Bloque les connexions vers les sites dangereux connus, dans tous les navigateurs et programmes."),
            ("pua", "Logiciels indésirables (PUA)",
             "Bloque adwares, barres d'outils et installateurs qui ajoutent des programmes en douce."),
            ("cloud_high", "Blocage cloud renforcé",
             "Interroge le cloud Microsoft et bloque plus vite les fichiers inconnus et suspects."),
            ("samples", "Envoyer les échantillons sûrs",
             "Partage avec Microsoft les fichiers suspects ne contenant pas de données personnelles. "
             "Désactivé : rien n'est envoyé (détection un peu moins rapide)."),
            ("notif", "Notifications réduites",
             "Coupe les résumés et messages inutiles. Les alertes de menace restent toujours affichées."),
        ]
        for key, title, desc in rows:
            ctl, st = c.add_row(title, desc, lambda p, k=key: ToggleSwitch(
                p, False, lambda v, kk=k: self._def_toggle_changed(kk, v)))
            self.def_toggles[key] = (ctl, st)
        self._pack_card(c)

        # --- Anti-ransomware
        c = Card(body, "Anti-ransomware",
                 "Accès contrôlé aux dossiers : seules les applications de confiance peuvent modifier "
                 "Documents, Images, Vidéos, Musique et le Bureau.")
        self.cfa_seg, self.cfa_status = c.add_row(
            "Mode", "Audit : rien n'est bloqué, les tentatives sont seulement notées dans le journal.",
            lambda p: Segmented(p, LEVELS, dc.OFF, self._cfa_changed))
        rr = tk.Frame(c, bg=CARD)
        button(rr, "Autoriser une application…", self._allow_app).pack(side="left")
        tk.Label(rr, text="Si un de vos outils n'arrive plus à enregistrer un fichier.", font=font(9),
                 bg=CARD, fg=MUTED).pack(side="left", padx=10)
        c.add_widget(rr)
        self._pack_card(c)

        # --- Profils
        c = Card(body, "Profil complet",
                 "Le script « Defender épuré » règle tout d'un coup : protection, règles ASR, exclusions "
                 "Docker/Ollama, notifications. L'état d'origine est sauvegardé au premier passage.")
        pr = tk.Frame(c, bg=CARD)
        self.btn_profile = button(pr, "Appliquer le profil épuré", lambda: self._run_profile("Apply"), "accent")
        self.btn_profile.pack(side="left")
        self.btn_restore = button(pr, "Restaurer les réglages d'origine", lambda: self._run_profile("Restore"),
                                  "danger")
        self.btn_restore.pack(side="left", padx=8)
        c.add_widget(pr)
        self._pack_card(c)
        return outer

    def refresh_defender(self, ask: bool = False):
        if ask and self.pending and not messagebox.askyesno(
                APP_NAME, "Actualiser annule les modifications en attente. Continuer ?", parent=self.root):
            return
        self.def_headline.configure(text="Lecture de l'état de Defender…", fg=MUTED)
        self.run_bg(dc.read_state, self._on_state)

    def _on_state(self, st: dc.DefenderState):
        self.state = st
        self.pending.clear()
        self._sync_defender_widgets()
        self._update_pending_bar()
        if not st.available:
            self.def_headline.configure(text="Defender indisponible", fg=RED)
            self.def_details.configure(text=st.error)
            self.set_status(st.error, RED)
            return
        if not st.active:
            head, color = f"Defender n'est pas l'antivirus principal (mode : {st.running_mode})", RED
        elif not st.realtime:
            head, color = "Attention : la protection en temps réel est désactivée", RED
        else:
            head, color = "✔  Protection active", GREEN
        self.def_headline.configure(text=head, fg=color)
        age = "aujourd'hui" if st.sig_age == 0 else f"il y a {st.sig_age} jour(s)"
        self.def_details.configure(text=(
            f"Temps réel : {'activé' if st.realtime else 'DÉSACTIVÉ'}     "
            f"Protection contre les falsifications : {'activée' if st.tamper else 'désactivée'}\n"
            f"Signatures : {st.sig_date} ({age})     "
            f"Règles ASR actives : {sum(1 for v in st.asr.values() if v)} / {len(dc.ASR_RULES)}"))
        self.set_status("État de Defender à jour")

    def _state_value(self, key: str):
        st = self.state
        return {"network": st.network == dc.ON, "pua": st.pua == dc.ON, "cloud_high": st.cloud_high,
                "samples": st.samples, "notif": st.notif_reduced}[key]

    def _sync_defender_widgets(self):
        """Remet tous les contrôles Defender sur l'état réel (sans modification en attente)."""
        enabled = self.state.available
        for key, (ctl, st) in self.def_toggles.items():
            ctl.set(self._state_value(key) if enabled else False)
            ctl.set_enabled(enabled)
            st.configure(text="")
        self._cfa_current = self.state.cfa if self.state.cfa in (0, 1, 2) else dc.OFF
        self.cfa_seg.set(self._cfa_current)
        self.cfa_seg.set_enabled(enabled)
        self.cfa_status.configure(text="")
        for guid, (seg, st) in self.asr_widgets.items():
            seg.set(self.state.asr.get(guid, dc.OFF) if self.state.asr.get(guid, 0) in (0, 1, 2) else dc.OFF)
            seg.set_enabled(enabled)
            st.configure(text="")
        for b in (self.btn_profile, self.btn_restore):
            b.configure(state="normal" if enabled else "disabled")
        self._render_lists()

    def _mark(self, key: str, label_widget: tk.Label, changed: bool, label: str, cmd: str):
        if changed:
            self.pending[key] = (label, cmd)
            label_widget.configure(text="● modifié")
        else:
            self.pending.pop(key, None)
            label_widget.configure(text="")
        self._update_pending_bar()

    def _def_toggle_changed(self, key: str, value: bool):
        _, st = self.def_toggles[key]
        names = {"network": "Protection réseau", "pua": "Logiciels indésirables", "cloud_high": "Blocage cloud renforcé",
                 "samples": "Échantillons sûrs", "notif": "Notifications réduites"}
        builders = {"network": lambda v: dc.cmd_network(dc.ON if v else dc.OFF),
                    "pua": lambda v: dc.cmd_pua(dc.ON if v else dc.OFF),
                    "cloud_high": dc.cmd_cloud_high, "samples": dc.cmd_samples, "notif": dc.cmd_notif}
        label = f"{names[key]} : {'activé' if value else 'désactivé'}"
        self._mark(key, st, value != self._state_value(key), label, builders[key](value))

    def _cfa_changed(self, v: int):
        if v == dc.OFF and not messagebox.askyesno(
                APP_NAME, "Désactiver l'anti-ransomware retire une protection importante.\n\nContinuer ?",
                parent=self.root):
            self.cfa_seg.set(self._cfa_current)
            return
        self._cfa_current = v
        self._mark("cfa", self.cfa_status, v != self.state.cfa, f"Anti-ransomware : {LEVEL_NAME[v]}", dc.cmd_cfa(v))

    def _allow_app(self):
        f = filedialog.askopenfilename(title="Application à autoriser", parent=self.root,
                                       filetypes=[("Programmes", "*.exe"), ("Tous les fichiers", "*.*")])
        if f:
            self._list_change("app", True, str(Path(f)))
            self.set_status("Application ajoutée aux modifications en attente", AMBER)

    def _update_signatures(self):
        def done(r):
            self.set_status(r.detail or r.status, GREEN if r.status == "propre" else RED)
            self.refresh_defender()
        self.run_bg(defender.update_signatures, done, busy_text="Mise à jour des signatures…")

    def _run_profile(self, mode: str):
        if self.pending:
            messagebox.showinfo(APP_NAME, "Appliquez ou annulez d'abord les modifications en attente.", parent=self.root)
            return
        if mode == "Apply":
            msg = ("Appliquer le profil « Defender épuré » complet ?\n\n"
                   "Une fenêtre PowerShell administrateur va s'ouvrir et afficher chaque réglage. "
                   "Le mode anti-ransomware actuel est conservé.\nFermez-la une fois terminée.")
        else:
            msg = ("Restaurer les réglages Defender d'origine ?\n\n"
                   "Tous les réglages faits par Saint-Lambert seront annulés (règles ASR, exclusions, "
                   "notifications…). Votre PC sera moins protégé.")
        if not messagebox.askyesno(APP_NAME, msg, parent=self.root, icon="warning" if mode == "Restore" else "question"):
            return

        def done(_):
            self.refresh_defender()
        self.run_bg(lambda: dc.run_profile_script(mode), done, self._elevation_error,
                    busy_text="Fenêtre administrateur ouverte — fermez-la une fois le script terminé…")

    # ================================================================ page ASR
    def _page_asr(self):
        outer, body = self._page("Règles ASR",
                                 "Réduction de la surface d'attaque : 16 règles qui bloquent les techniques "
                                 "les plus utilisées par les logiciels malveillants. « Audit » note sans bloquer. "
                                 "Deux règles sont recommandées en Audit car elles gênent un poste de développeur.")
        top = tk.Frame(body, bg=BG)
        top.pack(fill="x", padx=28, pady=(0, 12))
        button(top, "Tout selon la recommandation", self._asr_recommended, "accent", BG).pack(side="left")
        c = Card(body)
        for guid, title, desc, rec in dc.ASR_RULES:
            seg, st = c.add_row(title, f"{desc}. Recommandé : {LEVEL_NAME[rec]}.",
                                lambda p, g=guid: Segmented(p, LEVELS, dc.OFF, lambda v, gg=g: self._asr_changed(gg, v)))
            self.asr_widgets[guid] = (seg, st)
        self._pack_card(c)
        return outer

    def _asr_changed(self, guid: str, v: int):
        seg, st = self.asr_widgets[guid]
        title = next(t for g, t, _, _ in dc.ASR_RULES if g == guid)
        self._mark(f"asr:{guid}", st, v != self.state.asr.get(guid, dc.OFF),
                   f"Règle ASR « {title} » : {LEVEL_NAME[v]}", dc.cmd_asr(guid, v))

    def _asr_recommended(self):
        if not self.state.available:
            return
        for guid, _t, _d, rec in dc.ASR_RULES:
            seg, _ = self.asr_widgets[guid]
            seg.set(rec)
            self._asr_changed(guid, rec)

    # ================================================================ page exclusions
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

    # ================================================================ application des modifications
    def _update_pending_bar(self):
        n = len(self.pending)
        if n:
            self.pending_label.configure(text=f"{n} modification{'s' if n > 1 else ''} Defender en attente")
            self.pending_bar.grid(row=1, column=1, sticky="ew")
        else:
            self.pending_bar.grid_remove()

    def cancel_pending(self):
        self.pending.clear()
        self._sync_defender_widgets()
        self._update_pending_bar()
        self.set_status("Modifications annulées")

    def apply_pending(self):
        if not self.pending:
            return
        steps = list(self.pending.values())
        list_ops = [k for k in self.pending if k.startswith("list:")]

        def done(results: list[dc.StepResult]):
            failed = [r for r in results if not r.ok and r.label != "lecture"]
            data = next((r.data for r in results if r.data), None)
            if data:
                self.lists = {"path": list(data.get("ExclusionPath") or []),
                              "process": list(data.get("ExclusionProcess") or []),
                              "app": list(data.get("AllowedApps") or [])}
                self.lists_loaded = True
            if failed:
                details = "\n".join(f"• {r.label}\n   {r.message}" for r in failed)
                messagebox.showwarning(APP_NAME, f"{len(steps) - len(failed)} modification(s) appliquée(s), "
                                                 f"{len(failed)} en échec :\n\n{details}", parent=self.root)
            else:
                self.set_status(f"{len(steps)} modification(s) appliquée(s)", GREEN)
            self.refresh_defender()
        self.run_bg(lambda: dc.run_elevated(steps, read_lists=bool(list_ops) or self.lists_loaded), done,
                    self._elevation_error, busy_text="Application en cours (demande administrateur)…")

    def _elevation_error(self, exc: Exception):
        if isinstance(exc, dc.ElevationCancelled):
            self.set_status("Demande administrateur refusée : rien n'a été modifié", AMBER)
        else:
            self.set_status(f"Erreur : {exc}", RED)
            messagebox.showerror(APP_NAME, str(exc), parent=self.root)

    # ================================================================ démarrage
    def _tree(self, parent, cols, height=10):
        style = ttk.Style(self.root)
        style.configure("SL.Treeview", font=font(9), rowheight=W.px(24))
        style.configure("SL.Treeview.Heading", font=font(9, True))
        frame = tk.Frame(parent, bg=CARD)
        tree = ttk.Treeview(frame, columns=[c[0] for c in cols], show="headings", style="SL.Treeview", height=height)
        for key, title, width, stretch in cols:
            tree.heading(key, text=title, anchor="w")
            tree.column(key, width=W.px(width), anchor="w", stretch=stretch)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return frame, tree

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

    # ================================================================ caméra et micro
    def _page_privacy(self):
        outer, body = self._page("Caméra et micro",
                                 "Saint-Lambert lit le journal d'accès tenu par Windows : il sait quel programme allume "
                                 "la caméra ou le micro, et quand. Un programme inconnu déclenche une alerte.")
        c = Card(body)
        self.priv_cam = tk.Label(c, text="", font=font(12, True), bg=CARD, anchor="w")
        c.add_widget(self.priv_cam, pady=(14, 2))
        self.priv_mic = tk.Label(c, text="", font=font(12, True), bg=CARD, anchor="w")
        c.add_widget(self.priv_mic, pady=(0, 14))
        self._pack_card(c)

        c = Card(body, "Interrupteurs")
        self.tg_cam_device, self.st_cam_device = c.add_row(
            "Caméra activée",
            "Désactivée : Windows ne voit plus la webcam du tout, aucun programme ne peut l'allumer. "
            "Demande administrateur.", lambda p: ToggleSwitch(p, False, self._set_cam_device))
        self.tg_cam_consent, _ = c.add_row(
            "Caméra autorisée pour les programmes",
            "Blocage plus léger, sans droits administrateur (applications et programmes de bureau).",
            lambda p: ToggleSwitch(p, True, lambda v: self._set_consent("webcam", v)))
        self.tg_mic_consent, _ = c.add_row(
            "Micro autorisé pour les programmes",
            "Désactivé : aucune application ni aucun programme de bureau ne peut écouter.",
            lambda p: ToggleSwitch(p, True, lambda v: self._set_consent("microphone", v)))
        self._cfg_toggle(c, "privacy_watch", "Surveiller la caméra et le micro",
                         "Alerte dès qu'un programme non autorisé les allume (contrôle toutes les 3 secondes).")
        self._cfg_toggle(c, "privacy_notify_all", "Prévenir aussi pour les programmes autorisés",
                         "Une simple notification à chaque utilisation (visio, appel…).")
        self._pack_card(c)

        c = Card(body, "Programmes qui les ont utilisés")
        frame, self.priv_tree = self._tree(c, [("dev", "Appareil", 80, False), ("name", "Programme", 200, True),
                                               ("last", "Dernière utilisation", 150, False),
                                               ("state", "État", 170, False)], height=7)
        self.priv_tree.tag_configure("inuse", foreground=RED)
        self.priv_tree.tag_configure("allowed", foreground=GREEN)
        c.add_widget(frame, pady=(8, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Actualiser", self.load_privacy).pack(side="left")
        button(bb, "Autoriser", lambda: self._privacy_allow(True)).pack(side="left", padx=6)
        button(bb, "Retirer l'autorisation", lambda: self._privacy_allow(False)).pack(side="left")
        self.priv_status = tk.Label(bb, text="", font=font(9), bg=CARD, fg=MUTED)
        self.priv_status.pack(side="left", padx=10)
        c.add_widget(bb)
        self._pack_card(c)
        tk.Label(body, text="Seule protection absolue : un cache physique sur la webcam (quelques euros).",
                 font=font(9), bg=BG, fg=MUTED, anchor="w").pack(fill="x", padx=28, pady=(0, 20))
        self.priv_usages: dict[str, privacy.Usage] = {}
        return outer

    def load_privacy(self):
        def read():
            return privacy.cameras(), privacy.consent("webcam"), privacy.consent("microphone"), privacy.usages()

        def done(res):
            cams, cam_c, mic_c, usages = res
            self.cfg = config.load()
            allowed = set(self.cfg.get("privacy_allowed", []))
            enabled = privacy.camera_enabled(cams)
            cam_users = [u.name for u in usages if u.device == "webcam" and u.in_use]
            mic_users = [u.name for u in usages if u.device == "microphone" and u.in_use]
            if enabled is None:
                t, col = "📷  Caméra : aucune webcam détectée", MUTED
            elif not enabled:
                t, col = "📷  Caméra : désactivée (aucun programme ne peut l'allumer)", GREEN
            elif cam_users:
                t, col = f"📷  Caméra : ALLUMÉE par {', '.join(cam_users)}", RED
            else:
                t, col = "📷  Caméra : éteinte" + (" — bloquée pour les programmes" if cam_c["apps"] == "Deny" else ""), GREEN
            self.priv_cam.configure(text=t, fg=col)
            if mic_users:
                t, col = f"🎙  Micro : UTILISÉ par {', '.join(mic_users)}", RED
            elif mic_c["apps"] == "Deny" and mic_c["desktop"] == "Deny":
                t, col = "🎙  Micro : bloqué pour tous les programmes", GREEN
            else:
                t, col = "🎙  Micro : inactif", GREEN
            self.priv_mic.configure(text=t, fg=col)
            self.tg_cam_device.set(bool(enabled))
            self.tg_cam_device.set_enabled(enabled is not None)
            self.st_cam_device.configure(text="")
            self.tg_cam_consent.set(cam_c["apps"] != "Deny" or cam_c["desktop"] != "Deny")
            self.tg_mic_consent.set(mic_c["apps"] != "Deny" or mic_c["desktop"] != "Deny")
            tree = self.priv_tree
            tree.delete(*tree.get_children())
            self.priv_usages = {u.key: u for u in usages}
            for u in usages:
                state = "EN COURS" if u.in_use else ("autorisé" if u.key in allowed else "—")
                tags = ("inuse",) if u.in_use else (("allowed",) if u.key in allowed else ())
                tree.insert("", "end", iid=u.key, tags=tags, values=(
                    u.device_label, u.name, time.strftime("%d/%m/%Y %H:%M", time.localtime(u.last_start)), state))
            self.priv_status.configure(text=f"{len(usages)} programme(s) dans le journal" if usages
                                       else "Aucun programme n'a jamais utilisé la caméra ni le micro", fg=MUTED)
        self.run_bg(read, done)

    def _set_cam_device(self, on: bool):
        self.st_cam_device.configure(text="● demande administrateur…")

        def done(_):
            self.set_status("Caméra " + ("activée" if on else "désactivée"), GREEN)
            self.load_privacy()

        def err(e):
            self.tg_cam_device.set(not on)
            self.st_cam_device.configure(text="")
            self._elevation_error(e)
        self.run_bg(lambda: privacy.set_camera_enabled(on), done, err)

    def _set_consent(self, device: str, on: bool):
        try:
            privacy.set_consent(device, on)
        except OSError as e:
            self.set_status(f"Erreur : {e}", RED)
            return
        self.set_status(f"{'Caméra' if device == 'webcam' else 'Micro'} {'autorisé(e)' if on else 'bloqué(e)'} "
                        "pour les programmes", GREEN)
        self.load_privacy()

    def _privacy_allow(self, allow: bool):
        sel = self.priv_tree.selection()
        if not sel:
            return
        key = sel[0]

        def change(cfg):
            lst = [k for k in cfg.get("privacy_allowed", []) if k != key]
            if allow:
                lst.append(key)
            cfg["privacy_allowed"] = lst
        self.cfg = config.update(change)
        self.load_privacy()

    # ================================================================ navigation (DNS4EU)
    def _page_network(self):
        outer, body = self._page("Navigation",
                                 "DNS4EU est le service DNS financé par l'Union européenne. Quand un programme ou le "
                                 "navigateur demande l'adresse d'un site dangereux (logiciel malveillant, hameçonnage, "
                                 "arnaque), DNS4EU refuse de répondre : la connexion n'a jamais lieu.")
        c = Card(body)
        self.net_head = tk.Label(c, text="Lecture de la configuration…", font=font(12, True), bg=CARD, fg=MUTED, anchor="w")
        c.add_widget(self.net_head, pady=(14, 2))
        self.net_detail = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.net_detail, pady=(0, 14))
        self._pack_card(c)

        c = Card(body, "Vérifier un lien",
                 "Collez un lien reçu par mail, SMS ou message avant de l'ouvrir : il est comparé à URLhaus "
                 "(abuse.ch), la base des liens qui distribuent des logiciels malveillants. Seul le lien est envoyé.")
        row = tk.Frame(c, bg=CARD)
        self.link_entry = tk.Entry(row, font=font(10), relief="flat", highlightthickness=1,
                                   highlightbackground=BORDER, highlightcolor=ACCENT)
        self.link_entry.pack(side="left", fill="x", expand=True, ipady=4)
        self.link_entry.bind("<Return>", lambda e: self._link_check())
        button(row, "Vérifier", self._link_check, "primary").pack(side="left", padx=(8, 0))
        c.add_widget(row, pady=(8, 4))
        self.link_result = tk.Label(c, text="", font=font(10, True), bg=CARD, fg=MUTED, anchor="w", justify="left",
                                    wraplength=640)
        c.add_widget(self.link_result, pady=(2, 14))
        c.bind("<Configure>", lambda e: self.link_result.configure(wraplength=max(300, e.width - 40)), add="+")
        self._pack_card(c)

        c = Card(body, "Serveur DNS de ce PC",
                 "S'applique au Wi-Fi et à l'Ethernet (IPv4 et IPv6). Docker, WSL et les VPN ne sont pas touchés. "
                 "La configuration d'origine est sauvegardée : « Box » la rétablit.")
        self.net_seg, self.net_status = c.add_row(
            "Choix", "Anti-pub : bloque aussi les publicités et traqueurs (certains sites peuvent mal s'afficher).",
            lambda p: Segmented(p, [("box", "Box", OFF_GREY), ("protective", "DNS4EU", GREEN),
                                    ("noads", "DNS4EU + anti-pub", GREEN)], "box", self._net_pick))
        br = tk.Frame(c, bg=CARD)
        self.btn_net_apply = button(br, "Appliquer (administrateur)", self._net_apply, "primary")
        self.btn_net_apply.pack(side="left")
        button(br, "Tester la connexion", self._net_test).pack(side="left", padx=6)
        self.net_msg = tk.Label(br, text="", font=font(9), bg=CARD, fg=MUTED)
        self.net_msg.pack(side="left", padx=10)
        c.add_widget(br)
        self._pack_card(c)

        c = Card(body, "Protéger toute la maison",
                 "Pour protéger aussi les téléphones, tablettes et télévisions, réglez DNS4EU directement dans "
                 "l'interface de votre box (rubrique DNS ou DHCP) :\n"
                 "    DNS principal : 86.54.11.1        DNS secondaire : 86.54.11.201\n"
                 "    IPv6 : 2a13:1001::86:54:11:1   et   2a13:1001::86:54:11:201\n"
                 "Avec l'anti-pub : 86.54.11.13 et 86.54.11.213.")
        c.add_widget(tk.Frame(c, bg=CARD, height=4))
        self._pack_card(c)
        self.net_mode = "box"
        self.net_choice = "box"
        return outer

    def load_network(self):
        def done(ads):
            self.net_adapters = ads
            mode = dns_protect.current_mode(ads)
            self.net_mode = self.net_choice = mode if mode in ("box", "protective", "noads") else "box"
            self.net_seg.set(self.net_choice)
            self.net_status.configure(text="")
            labels = {"protective": ("✔  DNS4EU actif : protection contre les sites dangereux", GREEN),
                      "noads": ("✔  DNS4EU actif : protection + anti-pub", GREEN),
                      "box": ("DNS de la box / du fournisseur : aucun filtrage des sites dangereux", AMBER),
                      "mixte": ("Configuration différente selon la carte réseau", AMBER)}
            t, col = labels.get(mode, labels["box"])
            self.net_head.configure(text=t, fg=col)
            lines = []
            for a in ads:
                state = "connectée" if a.connected else "déconnectée"
                dns = ", ".join(a.v4[:2] + a.v6[:1]) or "automatique"
                lines.append(f"{a.name} ({state}) : {dns}")
            self.net_detail.configure(text="\n".join(lines) or "Aucune carte réseau physique détectée")
        self.run_bg(dns_protect.adapters, done)

    def _net_pick(self, v):
        self.net_choice = v
        self.net_status.configure(text="● à appliquer" if v != self.net_mode else "")

    def _net_apply(self):
        mode = self.net_choice
        if mode == self.net_mode:
            self.net_msg.configure(text="Déjà en place.", fg=MUTED)
            return
        self.net_msg.configure(text="Demande administrateur…", fg=MUTED)

        def work():
            results = dns_protect.set_mode(mode)
            failed = [r for r in results if not r.ok]
            ok_net = dns_protect.test_resolution()
            return failed, ok_net

        def done(res):
            failed, ok_net = res
            if failed:
                messagebox.showwarning(APP_NAME, "Certaines étapes ont échoué :\n\n" +
                                       "\n".join(f"• {r.label} : {r.message}" for r in failed), parent=self.root)
            if not ok_net and mode != "box":
                if messagebox.askyesno(APP_NAME, "Internet ne répond plus avec DNS4EU.\n\n"
                                                 "Revenir aux DNS de la box ?", parent=self.root, icon="warning"):
                    self.net_choice = "box"
                    self._net_apply()
                    return
            self.net_msg.configure(text="Appliqué. Internet répond." if ok_net else "Appliqué, mais Internet ne répond pas.",
                                   fg=GREEN if ok_net else RED)
            self.load_network()
        self.run_bg(work, done, self._net_error)

    def _net_error(self, exc):
        self.net_msg.configure(text="", fg=MUTED)
        self.net_seg.set(self.net_mode)
        self.net_status.configure(text="")
        self._elevation_error(exc)

    def _net_test(self):
        self.net_msg.configure(text="Test…", fg=MUTED)
        self.run_bg(dns_protect.test_resolution,
                    lambda ok: self.net_msg.configure(text="Internet répond normalement." if ok
                                                      else "Aucune réponse DNS !", fg=GREEN if ok else RED))

    # ================================================================ vérification de liens
    def _link_check(self):
        url = self.link_entry.get().strip()
        if not url:
            return
        self.link_result.configure(text="Vérification…", fg=MUTED)

        def done(v):
            colors = {"malveillant": RED, "suspect": AMBER, "inconnu": GREEN}
            icons = {"malveillant": "✖  DANGEREUX : ", "suspect": "!  ", "inconnu": "✔  "}
            text = icons.get(v.status, "") + v.detail
            if v.status == "désactivé":
                text = "Il faut d'abord une clé abuse.ch gratuite : page Saint-Lambert → « Obtenir une clé gratuite »."
            if v.status == "inconnu":
                text += "\nCe n'est pas une garantie : un lien très récent peut ne pas encore être connu."
            self.link_result.configure(text=text, fg=colors.get(v.status, RED))
        self.run_bg(lambda: threat_intel.check_url(url, config.load().get("malwarebazaar_auth_key", "")), done)

    # ================================================================ surveillance réseau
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

    # ================================================================ logiciels obsolètes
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

    # ================================================================ quarantaine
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

    # ================================================================ historique
    def _page_history(self):
        outer = tk.Frame(self.content, bg=BG)
        tk.Label(outer, text="Historique des analyses", font=font(18, True), bg=BG, fg=TEXT, anchor="w").pack(
            fill="x", padx=28, pady=(22, 0))
        tk.Label(outer, text="Les 500 dernières analyses. Double-clic pour le détail.", font=font(10), bg=BG,
                 fg=MUTED, anchor="w").pack(fill="x", padx=28, pady=(2, 10))
        bar = tk.Frame(outer, bg=BG)
        bar.pack(fill="x", padx=28, pady=(0, 8))
        self.hist_filter = tk.StringVar(value="tout")
        for val, lbl in (("tout", "Tout"), ("alertes", "Alertes seulement")):
            tk.Radiobutton(bar, text=lbl, value=val, variable=self.hist_filter, bg=BG, font=font(9),
                           command=self.load_history).pack(side="left", padx=(0, 10))
        button(bar, "Effacer l'historique", self._clear_history, "danger", BG).pack(side="right")
        button(bar, "Ouvrir le journal", lambda: open_path(logs.LOG_FILE) if logs.LOG_FILE.exists() else None,
               "normal", BG).pack(side="right", padx=6)
        button(bar, "Actualiser", self.load_history, "normal", BG).pack(side="right")

        style = ttk.Style(self.root)
        style.configure("SL.Treeview", font=font(9), rowheight=W.px(24))
        style.configure("SL.Treeview.Heading", font=font(9, True))
        frame = tk.Frame(outer, bg=BG)
        frame.pack(fill="both", expand=True, padx=28, pady=(0, 20))
        cols = ("date", "verdict", "file", "detail")
        self.hist = ttk.Treeview(frame, columns=cols, show="headings", style="SL.Treeview")
        for col, title, w in (("date", "Date", 160), ("verdict", "Verdict", 100), ("file", "Fichier", 260),
                              ("detail", "Détail", 360)):
            self.hist.heading(col, text=title, anchor="w")
            self.hist.column(col, width=w, anchor="w", stretch=col in ("file", "detail"))
        for v, color in VERDICT_COLORS.items():
            self.hist.tag_configure(v, foreground=color)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.hist.yview)
        self.hist.configure(yscrollcommand=vsb.set)
        self.hist.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.hist.bind("<Double-1>", self._history_detail)
        self.hist_rows: dict[str, dict] = {}
        return outer

    def load_history(self):
        self.hist.delete(*self.hist.get_children())
        self.hist_rows.clear()
        if not logs.REPORTS_FILE.exists():
            return
        try:
            lines = logs.REPORTS_FILE.read_text(encoding="utf-8").splitlines()[-500:]
        except OSError:
            return
        only_alerts = self.hist_filter.get() == "alertes"
        for line in reversed(lines):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            verdict = r.get("verdict", "propre")
            if only_alerts and verdict == "propre":
                continue
            f = r.get("findings") or []
            detail = f"{f[0]['source']} : {f[0]['detail']}" if f else ("; ".join(r.get("notes") or []) or "—")
            iid = self.hist.insert("", "end", values=(r.get("date", ""), verdict.capitalize(),
                                                      Path(r.get("path", "")).name, detail), tags=(verdict,))
            self.hist_rows[iid] = r

    def _history_detail(self, _e):
        sel = self.hist.selection()
        if not sel:
            return
        r = self.hist_rows.get(sel[0], {})
        lines = [f"Fichier : {r.get('path')}", f"Verdict : {r.get('verdict')}", f"Date : {r.get('date')}",
                 f"SHA-256 : {r.get('sha256') or '—'}"]
        if r.get("origin"):
            lines.append(f"Téléchargé depuis : {r['origin']}")
        for f in r.get("findings") or []:
            lines.append(f"• {f['source']} ({f['severity']}) : {f['detail']}")
        for n in r.get("notes") or []:
            lines.append(f"note : {n}")
        messagebox.showinfo(APP_NAME, "\n".join(lines), parent=self.root)

    def _clear_history(self):
        if messagebox.askyesno(APP_NAME, "Effacer tout l'historique des analyses ?", parent=self.root):
            logs.REPORTS_FILE.unlink(missing_ok=True)
            self.load_history()

    # ================================================================ à propos
    def _page_about(self):
        outer, body = self._page("À propos", "Compagnon léger de Microsoft Defender, fait à Liège.")
        c = Card(body, f"{APP_NAME} {__version__}",
                 "Saint Lambert, patron de Liège : c'est autour du lieu de son martyre que la ville s'est construite.")
        info = [("Configuration", config.CONFIG_FILE), ("Journal", logs.LOG_FILE),
                ("Historique", logs.REPORTS_FILE), ("Vos règles YARA", self.cfg["yara_rules_dir"]),
                ("Règles livrées", BUILTIN_RULES_DIR), ("Script Defender épuré", DEFENDER_SCRIPT)]
        grid = tk.Frame(c, bg=CARD)
        for i, (k, v) in enumerate(info):
            tk.Label(grid, text=k, font=font(9, True), bg=CARD, fg=TEXT, anchor="w").grid(row=i, column=0, sticky="w", pady=2)
            tk.Label(grid, text=str(v), font=font(9), bg=CARD, fg=MUTED, anchor="w").grid(row=i, column=1, sticky="w",
                                                                                         padx=12, pady=2)
        c.add_widget(grid, pady=(10, 6))
        br = tk.Frame(c, bg=CARD)
        button(br, "Ouvrir le dossier des données", lambda: open_path(config.APP_DIR)).pack(side="left")
        c.add_widget(br, pady=(4, 14))
        self._pack_card(c)
        c = Card(body, "Mises à jour",
                 "Saint-Lambert vérifie chaque jour si une nouvelle version a été publiée sur votre dépôt GitHub, "
                 "et la propose dans le menu de l'icône. L'installateur est vérifié (SHA-256) avant d'être lancé.")
        self._cfg_toggle(c, "auto_update_check", "Vérifier automatiquement", "")
        rr = tk.Frame(c, bg=CARD)
        tk.Label(rr, text="Dépôt GitHub (propriétaire/nom)", font=font(9, True), bg=CARD, fg=TEXT).pack(side="left")
        self.repo_var = tk.StringVar(value=updater.update_repo(self.cfg))
        tk.Entry(rr, textvariable=self.repo_var, font=font(10), relief="flat", highlightthickness=1,
                 highlightbackground=BORDER, width=12).pack(side="left", padx=8, fill="x", expand=True, ipady=3)
        button(rr, "Enregistrer", lambda: self._save_cfg("update_repo", self.repo_var.get().strip(),
                                                         "dépôt de mise à jour")).pack(side="left")
        c.add_widget(rr, pady=(0, 4))
        ur = tk.Frame(c, bg=CARD)
        button(ur, "Vérifier maintenant", self._check_update).pack(side="left")
        self.btn_install_update = button(ur, "Installer la mise à jour", self._install_update, "primary")
        self.update_status = tk.Label(ur, text=f"Version installée : {__version__}", font=font(9), bg=CARD, fg=MUTED)
        self.update_status.pack(side="left", padx=10)
        c.add_widget(ur)
        self._pack_card(c)

        c = Card(body, "Ce que fait Saint-Lambert",
                 "1. Repère les noms trompeurs (facture.pdf.exe) et les programmes déguisés en image ou en PDF.\n"
                 "2. Vérifie l'empreinte des fichiers auprès de MalwareBazaar (abuse.ch, Suisse).\n"
                 "3. Applique des règles YARA contre les techniques d'attaque courantes.\n"
                 "4. Isole les fichiers dangereux en quarantaine (restauration possible).\n"
                 "5. Signale tout programme qui s'ajoute au démarrage de Windows.\n"
                 "6. Surveille la caméra et le micro, et les coupe d'un clic.\n"
                 "7. Pilote Microsoft Defender, qui reste le moteur antivirus principal.\n"
                 "8. Bloque les sites dangereux avec DNS4EU (Union européenne).\n"
                 "9. Fait le bilan de sécurité de Windows et alerte si un réglage se dégrade.\n"
                 "10. Vérifie chaque clé USB branchée et signale les logiciels à mettre à jour.\n"
                 "11. Surveille les programmes qui se connectent à Internet et vérifie les liens (URLhaus).\n"
                 "12. Résume chaque semaine ce qui s'est passé dans un rapport.\n"
                 "13. Déjoue les intrusions : fausses vérifications (ClickFix), prise en main à distance, attaques "
                 "contre Defender.\n\n"
                 "Pas de VPN, pas d'« optimiseur », pas de publicité.")
        c.add_widget(tk.Frame(c, bg=CARD, height=4))
        self._pack_card(c)
        return outer

    def _check_update(self):
        self.update_status.configure(text="Vérification…", fg=MUTED)
        self.btn_install_update.pack_forget()

        def done(upd):
            self.available_update = upd
            if upd is None:
                self.update_status.configure(text=f"Vous avez la dernière version ({__version__}).", fg=GREEN)
            else:
                self.update_status.configure(text=f"Version {upd.version} disponible.", fg=AMBER)
                if FROZEN:
                    self.btn_install_update.pack(side="left", padx=(8, 0), before=self.update_status)

        def err(e):
            self.update_status.configure(text=f"{e}", fg=RED)
        self.run_bg(lambda: updater.check_app(config.load()), done, err)

    def _install_update(self):
        upd = self.available_update
        if not upd or not messagebox.askyesno(
                APP_NAME, f"Installer la version {upd.version} ?\n\nSaint-Lambert va se fermer puis redémarrer tout seul.",
                parent=self.root):
            return

        def done(_):
            self.root.destroy()
        self.run_bg(lambda: updater.install(updater.download_installer(upd)), done, self._elevation_error,
                    busy_text=f"Téléchargement de la version {upd.version}…")

    # ================================================================ fermeture
    def _on_close(self):
        if self.pending and not messagebox.askyesno(
                APP_NAME, f"{len(self.pending)} modification(s) Defender ne sont pas appliquées.\n\nFermer quand même ?",
                parent=self.root):
            return
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def _focus_existing() -> bool:
    """Si la fenêtre est déjà ouverte, la ramène au premier plan."""
    if not IS_WINDOWS:
        return False
    import ctypes
    hwnd = ctypes.windll.user32.FindWindowW(None, WINDOW_TITLE)
    if hwnd:
        ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        ctypes.windll.user32.SetForegroundWindow(hwnd)
        return True
    return False


def main(argv=None):
    argv = list(argv or [])
    page = argv[argv.index("--page") + 1] if "--page" in argv[:-1] else "posture"
    if _focus_existing():
        return
    SettingsApp(page).run()
