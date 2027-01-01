"""Fenêtre de réglages de Saint-Lambert.

- Réglages Saint-Lambert : enregistrés immédiatement (aucun droit particulier).
- Réglages Defender : mis « en attente », puis appliqués tous ensemble en une seule
  demande administrateur via la barre du bas.
"""
from .fenetre import SettingsApp, main
from .commun import PAGES

__all__ = ["SettingsApp", "main", "PAGES"]
