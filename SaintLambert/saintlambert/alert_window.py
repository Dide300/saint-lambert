"""Centre d'alertes : petite fenêtre en bas à droite, une carte par alerte, avec boutons d'action.

- Fichier dangereux : Mettre en quarantaine / Autoriser ce fichier / Détails
- Nouveau programme au démarrage : Désactiver / Autoriser / Détails
La fenêtre se met à jour toute seule et se ferme quand plus rien n'attend.
"""
from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox

from . import APP_NAME, alerts, clipguard, config, persistence, posture, privacy, quarantine, rmm_watch
from . import widgets as W
from .paths import IS_WINDOWS, launch
from .widgets import AMBER, BG, BORDER, CARD, GREEN, MUTED, RED, TEXT, ScrollFrame, button, font, setup_root

WINDOW_TITLE = f"{APP_NAME} — Alertes"


class AlertCenter:
    def __init__(self):
        self.root = tk.Tk()
        setup_root(self.root, WINDOW_TITLE)
        self.root.attributes("-topmost", True)
        self.root.configure(bg=BG)
        w, h = W.px(480), W.px(520)
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        self.root.geometry(f"{w}x{h}+{sw - w - W.px(16)}+{sh - h - W.px(64)}")
        self.root.minsize(W.px(420), W.px(240))
        self.q: queue.Queue = queue.Queue()
        self.sig = None
        self.busy_ids: set[str] = set()

        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=16, pady=(12, 4))
        self.title = tk.Label(head, text="", font=font(13, True), bg=BG, fg=RED, anchor="w")
        self.title.pack(side="left")
        button(head, "Fermer", self.root.destroy, "normal", BG).pack(side="right")
        self.btn_allow_all = button(head, "Tout autoriser (démarrage)", self._allow_all_startup, "normal", BG)
        tk.Label(self.root, text="Rien n'est fait sans votre accord. Fermer la fenêtre laisse les alertes en attente.",
                 font=font(8), bg=BG, fg=MUTED, anchor="w").pack(fill="x", padx=16)
        self.sf = ScrollFrame(self.root)
        self.sf.pack(fill="both", expand=True, padx=8, pady=8)
        self.root.after(50, self._refresh)
        self.root.after(100, self._poll)

    # ---------------------------------------------------------------- affichage
    def _refresh(self):
        sig = alerts.signature()
        if sig != self.sig:
            self.sig = sig
            self._render(alerts.pending())
        self.root.after(1000, self._refresh)

    def _render(self, items: list[dict]):
        for w in self.sf.inner.winfo_children():
            w.destroy()
        if not items:
            self.title.configure(text="✔  Plus aucune alerte", fg=GREEN)
            self.root.after(1500, self.root.destroy)
            return
        n = len(items)
        self.title.configure(text=f"⚠  {n} alerte{'s' if n > 1 else ''} à traiter", fg=RED)
        if sum(1 for a in items if a.get("kind") == "startup") > 1:
            self.btn_allow_all.pack(side="right", padx=6)
        else:
            self.btn_allow_all.pack_forget()
        for a in reversed(items):
            self._card(a)

    def _card(self, a: dict):
        is_file = a.get("kind") == "file"
        color = RED if (is_file and a["data"].get("verdict") == "malveillant") or a.get("kind") in ("privacy", "clipboard",
                                                                                                "rmm", "defender") \
            or (a.get("kind") == "network" and (a["data"].get("reason") == "bad_ip" or not a["data"].get("signed"))) \
            or (a.get("kind") == "posture" and a["data"].get("check", {}).get("status") == posture.BAD) else AMBER
        card = tk.Frame(self.sf.inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", padx=8, pady=6)
        tk.Frame(card, bg=color, width=W.px(5)).pack(side="left", fill="y")
        body = tk.Frame(card, bg=CARD)
        body.pack(side="left", fill="both", expand=True, padx=12, pady=10)
        tk.Label(body, text=a.get("title", ""), font=font(10, True), bg=CARD, fg=TEXT, anchor="w",
                 justify="left", wraplength=W.px(380)).pack(fill="x")
        tk.Label(body, text=a.get("message", ""), font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                 wraplength=W.px(380)).pack(fill="x", pady=(2, 8))
        bar = tk.Frame(body, bg=CARD)
        bar.pack(fill="x")
        status = tk.Label(body, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                          wraplength=W.px(380))
        status.pack(fill="x", pady=(6, 0))
        aid = a["id"]
        if a.get("kind") == "privacy":
            d = a["data"]
            if d.get("device") == "webcam":
                button(bar, "Couper la caméra", lambda: self._act(aid, status, self._cut_device, a), "accent").pack(side="left")
            else:
                button(bar, "Bloquer le micro", lambda: self._act(aid, status, self._cut_device, a), "accent").pack(side="left")
            button(bar, "Autoriser", lambda: self._act(aid, status, self._allow_privacy, a)).pack(side="left", padx=6)
            if d.get("desktop"):
                bar2 = tk.Frame(body, bg=CARD)
                bar2.pack(fill="x", pady=(6, 0), before=status)
                button(bar2, "Fermer le programme", lambda: self._act(aid, status, self._stop_program, a)).pack(side="left")
                button(bar2, "Détails", lambda: self._details(a)).pack(side="right")
        elif a.get("kind") == "clipboard":
            if a["data"].get("executed"):
                button(bar, "Analyse rapide Defender", lambda: self._act(aid, status, self._quick_scan, a),
                       "accent").pack(side="left")
                button(bar, "Compris", lambda: self._act(aid, status, lambda _a: ("OK.", True), a)).pack(side="left", padx=6)
            else:
                button(bar, "Vider le presse-papiers", lambda: self._act(aid, status, self._clip_clear, a),
                       "accent").pack(side="left")
                button(bar, "C'est moi, ignorer", lambda: self._act(aid, status, lambda _a: ("Ignoré.", True), a)).pack(
                    side="left", padx=6)
        elif a.get("kind") == "rmm":
            tool = a["data"].get("tool", "le programme")
            button(bar, f"Fermer {tool}", lambda: self._act(aid, status, self._rmm_stop, a), "accent").pack(side="left")
            button(bar, "C'est moi, autoriser", lambda: self._act(aid, status, self._rmm_allow, a)).pack(side="left", padx=6)
        elif a.get("kind") == "defender":
            k = a["data"].get("kind")
            if k == "exclusion":
                button(bar, "Retirer l'exclusion", lambda: self._act(aid, status, self._def_remove_exclusion, a),
                       "accent").pack(side="left")
            elif k == "blocked":
                button(bar, "Autoriser ce logiciel", lambda: self._act(aid, status, self._def_allow_app, a),
                       "accent").pack(side="left")
            elif k == "detection":
                button(bar, "Historique de protection", lambda: self._act(aid, status, self._def_open_history, a),
                       "accent").pack(side="left")
            else:
                button(bar, "Ouvrir Sécurité Windows", lambda: self._act(aid, status, self._def_open_settings, a),
                       "accent").pack(side="left")
            button(bar, "C'est moi" if k in ("exclusion", "protection_off") else "Laisser bloqué" if k == "blocked"
                   else "Compris",
                   lambda: self._act(aid, status, lambda _a: ("OK.", True), a)).pack(side="left", padx=6)
        elif a.get("kind") == "network":
            d = a["data"]
            if d.get("exe"):
                button(bar, "Bloquer l'accès Internet", lambda: self._act(aid, status, self._net_block, a),
                       "accent").pack(side="left")
                if d.get("reason") == "bad_ip":
                    button(bar, "Ignorer cette adresse", lambda: self._act(aid, status, self._net_ignore_ip, a)).pack(
                        side="left", padx=6)
                else:
                    button(bar, "Autoriser", lambda: self._act(aid, status, self._net_allow, a)).pack(side="left", padx=6)
                bar2 = tk.Frame(body, bg=CARD)
                bar2.pack(fill="x", pady=(6, 0), before=status)
                button(bar2, "Fermer le programme", lambda: self._act(aid, status, self._net_stop, a)).pack(side="left")
                button(bar2, "Détails", lambda: self._details(a)).pack(side="right")
            else:
                button(bar, "Ignorer", lambda: self._act(aid, status, lambda _a: ("Ignoré.", True), a)).pack(side="left")
        elif a.get("kind") == "posture":
            chk = a["data"].get("check", {})
            action = chk.get("action", "")
            if action and not action.startswith("page:"):
                button(bar, chk.get("action_label") or "Corriger",
                       lambda: self._act(aid, status, self._posture_fix, a), "accent").pack(side="left")
            button(bar, "Ouvrir le bilan", lambda: self._act(aid, status, self._posture_open, a)).pack(side="left", padx=6)
            button(bar, "Ignorer", lambda: self._act(aid, status, lambda _a: ("Ignoré.", True), a)).pack(side="left")
        elif is_file:
            button(bar, "Mettre en quarantaine", lambda: self._act(aid, status, self._quarantine, a), "accent").pack(side="left")
            button(bar, "Autoriser ce fichier", lambda: self._act(aid, status, self._allow_file, a)).pack(side="left", padx=6)
        else:
            entry = a["data"]["entry"]
            if entry.get("category") == "extension":
                button(bar, "Ouvrir les extensions", lambda: self._act(aid, status, self._disable, a), "accent").pack(side="left")
            else:
                button(bar, "Désactiver", lambda: self._act(aid, status, self._disable, a), "accent").pack(side="left")
            button(bar, "Autoriser", lambda: self._act(aid, status, self._allow_entry, a)).pack(side="left", padx=6)
        if not (a.get("kind") == "privacy" and a["data"].get("desktop")) and a.get("kind") not in ("posture", "network",
                                                                                                  "rmm"):
            button(bar, "Détails", lambda: self._details(a)).pack(side="right")

    # ---------------------------------------------------------------- actions (exécutées en arrière-plan)
    def _act(self, aid: str, status: tk.Label, fn, a: dict):
        if aid in self.busy_ids:
            return
        self.busy_ids.add(aid)
        status.configure(text="En cours…", fg=MUTED)

        def worker():
            try:
                msg, resolved = fn(a)
                self.q.put((aid, status, msg, resolved, None))
            except Exception as e:
                self.q.put((aid, status, None, False, e))
        threading.Thread(target=worker, daemon=True).start()

    def _poll(self):
        try:
            while True:
                aid, status, msg, resolved, exc = self.q.get_nowait()
                self.busy_ids.discard(aid)
                try:
                    if exc is not None:
                        from .defender_control import ElevationCancelled
                        text = ("Demande administrateur refusée : rien n'a été modifié."
                                if isinstance(exc, ElevationCancelled) else f"Échec : {exc}")
                        status.configure(text=text, fg=RED)
                    else:
                        status.configure(text=msg, fg=GREEN if resolved else AMBER)
                        if resolved:
                            alerts.resolve(aid)
                except tk.TclError:   # carte déjà retirée
                    pass
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    @staticmethod
    def _clip_clear(a: dict) -> tuple[str, bool]:
        return ("Presse-papiers vidé : la commande ne peut plus être collée." if clipguard.clear()
                else "Presse-papiers occupé : copiez n'importe quel autre texte pour l'écraser."), True

    @staticmethod
    def _quick_scan(a: dict) -> tuple[str, bool]:
        from . import defender
        r = defender.quick_scan()
        return ("Analyse terminée : Defender a trouvé " + ", ".join(r.threats) if r.is_threat
                else "Analyse terminée : rien trouvé." if r.status == "propre" else r.detail), not r.is_threat

    @staticmethod
    def _rmm_stop(a: dict) -> tuple[str, bool]:
        return rmm_watch.stop(a["data"]["image"]), True

    @staticmethod
    def _rmm_allow(a: dict) -> tuple[str, bool]:
        tool = a["data"]["tool"]

        def add(cfg):
            cfg["rmm_allowed"] = sorted(set(cfg.get("rmm_allowed", [])) | {tool})
        config.update(add)
        return f"{tool} est autorisé (Réglages → Saint-Lambert pour changer d'avis).", True

    @staticmethod
    def _def_remove_exclusion(a: dict) -> tuple[str, bool]:
        from . import defender_control as dc
        d = a["data"]
        param = {"paths": "ExclusionPath", "extensions": "ExclusionExtension", "processes": "ExclusionProcess",
                 "ipaddresses": "ExclusionIpAddress"}.get(str(d.get("type", "")).lower(), "ExclusionPath")
        item = "'" + str(d.get("item", "")).replace("'", "''") + "'"
        res = dc.run_elevated([(f"Retirer l'exclusion {d.get('item')}", f"Remove-MpPreference -{param} {item}")])
        bad = [r for r in res if not r.ok]
        if bad:
            raise RuntimeError(bad[0].message or "Échec")
        return "Exclusion retirée : Defender analyse à nouveau cet élément.", True

    @staticmethod
    def _def_allow_app(a: dict) -> tuple[str, bool]:
        from . import defender_watch
        pattern = a["data"].get("pattern") or a["data"].get("process")
        defender_watch.allow_app(pattern)
        return f"Autorisé : {pattern}\nRelancez le logiciel (Defender l'applique au prochain démarrage du programme).", True

    @staticmethod
    def _def_open_history(a: dict) -> tuple[str, bool]:
        import os
        if IS_WINDOWS:
            os.startfile("windowsdefender://threathistory")  # type: ignore[attr-defined]
        return "Historique de protection ouvert.", True

    @staticmethod
    def _def_open_settings(a: dict) -> tuple[str, bool]:
        import os
        if IS_WINDOWS:
            os.startfile("windowsdefender://threatsettings")  # type: ignore[attr-defined]
        return "Réglages de Defender ouverts : vérifiez que tout est activé.", False

    @staticmethod
    def _net_block(a: dict) -> tuple[str, bool]:
        from . import network_watch
        network_watch.block(a["data"]["exe"])
        return "Accès Internet bloqué par le pare-feu (Réglages → Réseau pour débloquer).", True

    @staticmethod
    def _net_allow(a: dict) -> tuple[str, bool]:
        from . import network_watch
        network_watch.allow(a["data"]["exe"])
        return "Autorisé : ce programme ne sera plus signalé.", True

    @staticmethod
    def _net_ignore_ip(a: dict) -> tuple[str, bool]:
        ip = a["data"]["remote"]

        def add(cfg):
            cfg["network_ignored_ips"] = sorted(set(cfg.get("network_ignored_ips", [])) | {ip})
        config.update(add)
        return f"{ip} ne sera plus signalée.", True

    @staticmethod
    def _net_stop(a: dict) -> tuple[str, bool]:
        n = privacy.stop_program(a["data"]["exe"])
        return (f"Programme fermé ({n} processus)." if n else "Le programme ne tourne plus (ou pas avec vos droits)."), False

    @staticmethod
    def _posture_fix(a: dict) -> tuple[str, bool]:
        action = a["data"]["check"]["action"]
        msg = posture.fix(action)
        return msg, not action.startswith("open:")

    @staticmethod
    def _posture_open(a: dict) -> tuple[str, bool]:
        page = a["data"].get("check", {}).get("action", "")
        launch("settings", "--page", page[5:] if page.startswith("page:") else "posture")
        return "Bilan ouvert. L'alerte se fermera toute seule une fois le point corrigé.", False

    @staticmethod
    def _quarantine(a: dict) -> tuple[str, bool]:
        d = a["data"]
        try:
            item = quarantine.quarantine_file(d["path"], a.get("title", "Fichier dangereux"))
        except FileNotFoundError:
            return "Le fichier n'existe plus (déjà supprimé ou isolé par Defender).", True
        except PermissionError:
            return "Fichier en cours d'utilisation : fermez le programme qui l'utilise, puis réessayez.", False
        return f"Mis en quarantaine ({item.name}). Restauration possible depuis Réglages → Quarantaine.", True

    @staticmethod
    def _allow_file(a: dict) -> tuple[str, bool]:
        sha = a["data"].get("sha256")
        if not sha:
            return "Impossible : empreinte du fichier inconnue.", False

        def add(cfg):
            if sha not in cfg["allowlist_sha256"]:
                cfg["allowlist_sha256"].append(sha)
        config.update(add)
        return "Fichier autorisé : il ne sera plus signalé.", True

    @staticmethod
    def _disable(a: dict) -> tuple[str, bool]:
        entry = a["data"]["entry"]
        msg = persistence.disable(entry)
        return msg, entry.get("category") != "extension"

    @staticmethod
    def _cut_device(a: dict) -> tuple[str, bool]:
        if a["data"].get("device") == "webcam":
            privacy.set_camera_enabled(False)
            return "Caméra désactivée. Réactivez-la depuis Réglages → Caméra et micro.", True
        privacy.set_consent("microphone", False)
        return ("Micro bloqué pour tous les programmes. Si le programme l'utilise encore, fermez-le. "
                "Réactivez le micro depuis Réglages → Caméra et micro."), True

    @staticmethod
    def _allow_privacy(a: dict) -> tuple[str, bool]:
        key = a["data"]["key"]

        def add(cfg):
            if key not in cfg["privacy_allowed"]:
                cfg["privacy_allowed"].append(key)
        config.update(add)
        return "Programme autorisé : il ne sera plus signalé.", True

    @staticmethod
    def _stop_program(a: dict) -> tuple[str, bool]:
        n = privacy.stop_program(a["data"]["app_id"])
        if n:
            return f"Programme fermé ({n} processus). Décidez maintenant : couper ou autoriser.", False
        return "Le programme ne tourne plus (ou appartient à l'administrateur).", False

    @staticmethod
    def _allow_entry(a: dict) -> tuple[str, bool]:
        persistence.allow(a["data"]["entry"])
        return "Autorisé : ce programme peut démarrer avec Windows.", True

    def _allow_all_startup(self):
        items = [a for a in alerts.pending() if a.get("kind") == "startup"]
        if not items:
            return
        names = "\n".join(f"• {a['data']['entry'].get('name', '')[:70]}" for a in items[:12])
        more = f"\n… et {len(items) - 12} autre(s)" if len(items) > 12 else ""
        if not messagebox.askyesno(APP_NAME, f"Autoriser ces {len(items)} programmes au démarrage ?\n\n{names}{more}",
                                   parent=self.root):
            return
        for a in items:
            persistence.allow(a["data"]["entry"])
            alerts.resolve(a["id"])

    def _details(self, a: dict):
        d = a.get("data", {})
        if a.get("kind") == "privacy":
            lines = [f"Appareil : {'caméra' if d.get('device') == 'webcam' else 'micro'}", f"Programme : {d.get('name')}",
                     f"Emplacement : {d.get('app_id')}",
                     f"Allumé le : {time.strftime('%d/%m/%Y %H:%M:%S', time.localtime(d.get('start', 0)))}"]
        elif a.get("kind") == "clipboard":
            lines = [f"Raison : {d.get('reason')}", "Commande :", d.get("text", "")[:800]]
        elif a.get("kind") == "defender":
            lines = [f"Événement Defender n° {d.get('event')} le {d.get('time')}", a.get("message", "")]
        elif a.get("kind") == "network":
            lines = [f"Programme : {d.get('exe') or 'inconnu'}", f"Destination : {d.get('remote')}:{d.get('port')}",
                     f"Signature : {('valide — ' + d.get('publisher', '')) if d.get('signed') else 'aucune ou invalide'}"]
            if d.get("intel"):
                lines.append(f"Serveur connu : {d['intel'].get('malware')} (source : {d['intel'].get('source')})")
        elif a.get("kind") == "posture":
            chk = d.get("check", {})
            lines = [f"Point de contrôle : {chk.get('title')}", f"État : {posture.STATUS_LABEL.get(chk.get('status'), '')}",
                     chk.get("detail", "")]
        elif a.get("kind") == "file":
            lines = [f"Fichier : {d.get('path')}", f"SHA-256 : {d.get('sha256') or '—'}"]
            if d.get("origin"):
                lines.append(f"Téléchargé depuis : {d['origin']}")
            lines += [f"• {f['source']} ({f['severity']}) : {f['detail']}" for f in d.get("findings", [])]
        else:
            e = d.get("entry", {})
            lines = [f"Type : {persistence.CATEGORY_LABELS.get(e.get('category'), '')}", f"Nom : {e.get('name')}",
                     f"Emplacement : {e.get('location')}", f"Commande : {e.get('command')}"]
            if e.get("extra", {}).get("previous_command"):
                lines.append(f"Avant : {e['extra']['previous_command']}")
        lines.append(f"\nSignalé le {a.get('date')}")
        messagebox.showinfo(APP_NAME, "\n".join(lines), parent=self.root)

    def run(self):
        self.root.mainloop()


def _focus_existing() -> bool:
    if not IS_WINDOWS:
        return False
    import ctypes
    hwnd = ctypes.windll.user32.FindWindowW(None, WINDOW_TITLE)
    if hwnd:
        ctypes.windll.user32.ShowWindow(hwnd, 9)
        ctypes.windll.user32.SetForegroundWindow(hwnd)
        return True
    return False


def main():
    if not alerts.count() or _focus_existing():
        return
    AlertCenter().run()
