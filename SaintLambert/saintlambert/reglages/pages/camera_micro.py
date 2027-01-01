"""Page « Caméra et micro » : qui utilise la caméra et le micro."""
from __future__ import annotations

import time
import tkinter as tk

from ... import config, privacy
from ...widgets import BG, CARD, GREEN, MUTED, RED, Card, ToggleSwitch, button, font


class CameraMicroPage:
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
