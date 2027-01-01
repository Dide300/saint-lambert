"""Page « Règles ASR » : règles de réduction de la surface d'attaque."""
from __future__ import annotations

import tkinter as tk

from ... import defender_control as dc
from ...widgets import BG, Card, Segmented, button
from ..commun import LEVELS, LEVEL_NAME


class AsrPage:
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
