"""Page « À propos » : version et mises à jour de Saint-Lambert."""
from __future__ import annotations

import tkinter as tk
from tkinter import messagebox

from ... import APP_NAME, __version__, config, logs, updater
from ...paths import BUILTIN_RULES_DIR, DEFENDER_SCRIPT, FROZEN
from ...widgets import AMBER, BORDER, CARD, GREEN, MUTED, RED, TEXT, Card, button, font
from ..commun import open_path


class AProposPage:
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
