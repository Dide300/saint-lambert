"""Composants graphiques (tkinter pur, aucune dépendance) : interrupteurs, sélecteurs, cartes."""
from __future__ import annotations

import sys
import tkinter as tk
from tkinter import font as tkfont

from .paths import ICON_FILE, IS_WINDOWS

# Palette — rouge et jaune liégeois pour l'identité, vert/ambre/gris pour les états
BG = "#f4f5f7"
CARD = "#ffffff"
TEXT = "#1f2328"
MUTED = "#656d76"
BORDER = "#d8dee4"
SIDEBAR = "#1d2633"
SIDEBAR_TEXT = "#c9d1d9"
SIDEBAR_ACTIVE = "#2b3748"
ACCENT = "#c8102e"
YELLOW = "#f2c200"
GREEN = "#2da44e"
AMBER = "#bf8700"
RED = "#cf222e"
OFF_GREY = "#afb8c1"
DISABLED = "#e1e4e8"

FONT = "Segoe UI" if IS_WINDOWS else "DejaVu Sans"
SCALE = 1.0   # facteur d'échelle de l'écran (1.25 / 1.5 sur les écrans réglés à 125 % / 150 %)


def px(n: float) -> int:
    return int(round(n * SCALE))


def setup_root(root: tk.Tk, title: str) -> None:
    if IS_WINDOWS:
        try:  # texte net sur les écrans haute résolution
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        try:  # icône propre dans la barre des tâches (et non celle de Python)
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Serge.SaintLambert")
        except Exception:
            pass
    global SCALE
    try:
        SCALE = max(1.0, min(3.0, root.winfo_fpixels("1i") / 96.0))
    except tk.TclError:
        SCALE = 1.0
    root.title(title)
    root.configure(bg=BG)
    if ICON_FILE.exists() and IS_WINDOWS:
        try:
            root.iconbitmap(default=str(ICON_FILE))
        except tk.TclError:
            pass
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
        try:
            tkfont.nametofont(name).configure(family=FONT, size=10)
        except tk.TclError:
            pass


def font(size: int = 10, bold: bool = False) -> tuple:
    return (FONT, size, "bold") if bold else (FONT, size)


class ToggleSwitch(tk.Canvas):
    """Interrupteur On/Off. command(valeur) est appelé quand l'utilisateur le bascule."""
    def __init__(self, master, value: bool = False, command=None, bg: str = CARD):
        self.W, self.H = px(46), px(24)
        super().__init__(master, width=self.W, height=self.H, bg=bg, highlightthickness=0,
                         cursor="hand2", takefocus=1)
        self._value = bool(value)
        self._enabled = True
        self.command = command
        self.bind("<Button-1>", self._click)
        self.bind("<space>", self._click)
        self.bind("<Return>", self._click)
        self.bind("<FocusIn>", lambda e: self._draw())
        self.bind("<FocusOut>", lambda e: self._draw())
        self._draw()

    def _draw(self):
        self.delete("all")
        w, h = self.W, self.H
        if not self._enabled:
            color = DISABLED
        else:
            color = GREEN if self._value else OFF_GREY
        r = h - 2
        self.create_oval(1, 1, 1 + r, 1 + r, fill=color, outline=color)
        self.create_oval(w - 1 - r, 1, w - 1, 1 + r, fill=color, outline=color)
        self.create_rectangle(1 + r / 2, 1, w - 1 - r / 2, 1 + r, fill=color, outline=color)
        m = max(3, px(4))
        x = w - h + m - 1 if self._value else m - 1
        self.create_oval(x, m, x + h - 2 * m, h - m, fill="#ffffff", outline="#ffffff")
        if self.focus_get() is self:
            self.create_rectangle(0, 0, w - 1, h - 1, outline="#0969da", dash=(1, 2))

    def _click(self, _=None):
        if not self._enabled:
            return
        self._value = not self._value
        self._draw()
        if self.command:
            self.command(self._value)

    def get(self) -> bool:
        return self._value

    def set(self, value: bool) -> None:
        """Change la valeur sans déclencher command."""
        self._value = bool(value)
        self._draw()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow")
        self._draw()


class Segmented(tk.Frame):
    """Sélecteur à plusieurs positions : options = [(valeur, libellé, couleur_si_choisi)]."""

    def __init__(self, master, options, value, command=None, bg: str = CARD):
        super().__init__(master, bg=BORDER, padx=1, pady=1)
        self.options = options
        self.command = command
        self._value = value
        self._enabled = True
        self._labels = {}
        for i, (val, label, _color) in enumerate(options):
            lb = tk.Label(self, text=label, font=font(9), padx=10, pady=3, cursor="hand2")
            lb.grid(row=0, column=i, padx=(0 if i == 0 else 1, 0))
            lb.bind("<Button-1>", lambda e, v=val: self._pick(v))
            self._labels[val] = lb
        self._draw()

    def _draw(self):
        for val, label, color in self.options:
            lb = self._labels[val]
            if not self._enabled:
                lb.configure(bg=DISABLED if val == self._value else CARD, fg=MUTED, cursor="arrow")
            elif val == self._value:
                lb.configure(bg=color, fg="#ffffff", cursor="hand2")
            else:
                lb.configure(bg=CARD, fg=TEXT, cursor="hand2")

    def _pick(self, val):
        if not self._enabled or val == self._value:
            return
        self._value = val
        self._draw()
        if self.command:
            self.command(val)

    def get(self):
        return self._value

    def set(self, value) -> None:
        self._value = value
        self._draw()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self._draw()


class ScrollFrame(tk.Frame):
    """Cadre avec défilement vertical (molette active au survol)."""

    def __init__(self, master, bg: str = BG):
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        self.vsb = tk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._win, width=e.width))
        self.bind_all("<MouseWheel>", self._wheel, add="+")
        self.bind_all("<Button-4>", lambda e: self._scroll(-1), add="+")
        self.bind_all("<Button-5>", lambda e: self._scroll(1), add="+")

    def _hovered(self) -> bool:
        try:
            w = self.winfo_containing(*self.winfo_pointerxy())
        except (KeyError, tk.TclError):
            return False
        while w is not None:
            if w is self:
                return True
            w = w.master
        return False

    def _scroll(self, units: int):
        if self.winfo_ismapped() and self._hovered():
            self.canvas.yview_scroll(units, "units")

    def _wheel(self, e):
        self._scroll(-1 if e.delta > 0 else 1)

    def to_top(self):
        self.canvas.yview_moveto(0)


class Card(tk.Frame):
    """Carte blanche avec titre facultatif ; add_row() ajoute une ligne « titre / description / contrôle »."""

    def __init__(self, master, title: str = "", subtitle: str = ""):
        super().__init__(master, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        self.columnconfigure(0, weight=1)
        self._row = 0
        self._wraps: list[tuple[tk.Label, tk.Widget | None]] = []   # textes à ajuster à la largeur
        self.bind("<Configure>", self._rewrap)
        if title:
            tk.Label(self, text=title, font=font(11, True), bg=CARD, fg=TEXT, anchor="w").grid(
                row=0, column=0, columnspan=2, sticky="ew", padx=16, pady=(12, 0))
            self._row = 1
            if subtitle:
                sub = tk.Label(self, text=subtitle, font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                               wraplength=560)
                sub.grid(row=1, column=0, columnspan=2, sticky="ew", padx=16)
                self._wraps.append((sub, None))
                self._row = 2
        self._first = True

    def add_row(self, title: str, desc: str, make_control) -> tuple[tk.Widget, tk.Label]:
        """make_control(parent) -> widget. Retourne (widget, étiquette d'état)."""
        if not self._first:
            tk.Frame(self, bg=BORDER, height=1).grid(row=self._row, column=0, columnspan=2, sticky="ew", padx=16)
            self._row += 1
        self._first = False
        left = tk.Frame(self, bg=CARD)
        left.grid(row=self._row, column=0, sticky="ew", padx=(16, 8), pady=10)
        head = tk.Frame(left, bg=CARD)
        head.pack(anchor="w", fill="x")
        tk.Label(head, text=title, font=font(10, True), bg=CARD, fg=TEXT, anchor="w").pack(side="left")
        status = tk.Label(head, text="", font=font(8, True), bg=CARD, fg=AMBER)
        status.pack(side="left", padx=8)
        desc_lb = None
        if desc:
            desc_lb = tk.Label(left, text=desc, font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                               wraplength=400)
            desc_lb.pack(anchor="w", fill="x")
        ctrl = make_control(self)
        if desc_lb is not None:
            self._wraps.append((desc_lb, ctrl))
        ctrl.grid(row=self._row, column=1, sticky="e", padx=16, pady=10)
        self._row += 1
        return ctrl, status

    def _rewrap(self, e):
        for lb, ctrl in self._wraps:
            room = e.width - 40 - (ctrl.winfo_reqwidth() + 40 if ctrl is not None else 0)
            lb.configure(wraplength=max(220, room))

    def add_widget(self, widget: tk.Widget, pady=(4, 12)) -> None:
        widget.grid(row=self._row, column=0, columnspan=2, sticky="ew", padx=16, pady=pady)
        self._row += 1


def button(master, text: str, command, kind: str = "normal", bg: str = CARD) -> tk.Button:
    styles = {
        "normal": dict(bg="#f6f8fa", fg=TEXT, activebackground="#eaeef2"),
        "primary": dict(bg=GREEN, fg="#ffffff", activebackground="#2c974b"),
        "danger": dict(bg="#ffffff", fg=RED, activebackground="#ffebe9"),
        "accent": dict(bg=ACCENT, fg="#ffffff", activebackground="#a50d26"),
    }[kind]
    return tk.Button(master, text=text, command=command, font=font(9, kind != "normal"), relief="flat",
                     bd=0, padx=12, pady=5, cursor="hand2", highlightthickness=1,
                     highlightbackground=BORDER, activeforeground=styles["fg"], **styles)
