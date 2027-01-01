"""Page « Navigation » : DNS4EU et vérification de liens."""
from __future__ import annotations

import tkinter as tk
from tkinter import messagebox

from ... import APP_NAME, config, dns_protect, threat_intel
from ...widgets import ACCENT, AMBER, BORDER, CARD, GREEN, MUTED, OFF_GREY, RED, Card, Segmented, button, font


class NavigationPage:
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
