"""La fenêtre de réglages : structure (menu de gauche, barre du bas), tâches de fond, outils communs.
Chaque page vit dans son propre fichier (dossier pages/) ; SettingsApp les assemble.
"""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from .. import APP_NAME, __version__, config, persistence, software, defender_control as dc
from ..paths import IS_WINDOWS
from .. import widgets as W
from ..widgets import (ACCENT, AMBER, BG, CARD, GREEN, MUTED, RED, SIDEBAR, SIDEBAR_ACTIVE, SIDEBAR_TEXT, TEXT,
                       YELLOW, Card, ScrollFrame, Segmented, ToggleSwitch, button, font, setup_root)
from .commun import WINDOW_TITLE, PAGES
from .pages.bilan import BilanPage
from .pages.sauvegarde import SauvegardePage
from .pages.saint_lambert import SaintLambertPage
from .pages.defender import DefenderPage
from .pages.asr import AsrPage
from .pages.exclusions import ExclusionsPage
from .pages.demarrage import DemarragePage
from .pages.camera_micro import CameraMicroPage
from .pages.navigation import NavigationPage
from .pages.reseau import ReseauPage
from .pages.logiciels import LogicielsPage
from .pages.quarantaine import QuarantainePage
from .pages.historique import HistoriquePage
from .pages.a_propos import AProposPage


class SettingsApp(BilanPage, SauvegardePage, SaintLambertPage, DefenderPage, AsrPage, ExclusionsPage, DemarragePage,
                  CameraMicroPage, NavigationPage, ReseauPage, LogicielsPage, QuarantainePage, HistoriquePage, AProposPage):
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
        elif key == "backup" and not self.bk_busy:
            self.load_backup()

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

    def _save_cfg(self, key, value, label: str = ""):
        self.cfg = config.update(lambda c: c.__setitem__(key, value))
        self.set_status(f"Enregistré — {label or key}", GREEN)

    def _cfg_toggle(self, card: Card, key: str, title: str, desc: str):
        card.add_row(title, desc, lambda p: ToggleSwitch(p, self.cfg.get(key, False),
                                                         lambda v: self._save_cfg(key, v, title)))

    @staticmethod
    def _open_url(url: str):
        import webbrowser
        webbrowser.open(url)

    def _elevation_error(self, exc: Exception):
        if isinstance(exc, dc.ElevationCancelled):
            self.set_status("Demande administrateur refusée : rien n'a été modifié", AMBER)
        else:
            self.set_status(f"Erreur : {exc}", RED)
            messagebox.showerror(APP_NAME, str(exc), parent=self.root)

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
