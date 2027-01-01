"""Page « Historique » : analyses passées."""
from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from ... import APP_NAME, logs, widgets as W
from ...widgets import BG, MUTED, TEXT, button, font
from ..commun import VERDICT_COLORS, open_path


class HistoriquePage:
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
