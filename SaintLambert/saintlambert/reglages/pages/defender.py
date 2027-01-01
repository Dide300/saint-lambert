"""Page « Defender » : protections de Defender et application des changements en attente (une seule demande administrateur)."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from ... import APP_NAME, defender, defender_control as dc
from ...widgets import AMBER, CARD, GREEN, MUTED, RED, Card, Segmented, ToggleSwitch, button, font
from ..commun import LEVELS, LEVEL_NAME


class DefenderPage:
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
