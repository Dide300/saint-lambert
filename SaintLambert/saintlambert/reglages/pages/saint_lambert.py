"""Page « Saint-Lambert » : surveillance, rapport, anti-intrusion, clé abuse.ch, règles YARA."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog

from ... import autostart, config, malwarebazaar, updater, report
from ...paths import BUILTIN_RULES_DIR, IS_WINDOWS
from ...widgets import AMBER, BORDER, CARD, GREEN, MUTED, RED, TEXT, Card, ToggleSwitch, button, font
from ..commun import ABUSE_AUTH_URL, open_path


class SaintLambertPage:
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
