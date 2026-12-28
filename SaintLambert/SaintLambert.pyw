"""Lanceur graphique de Saint-Lambert (sans console).

Utilisé par le démarrage automatique et le menu « Envoyer vers » en mode développement,
et comme point d'entrée de SaintLambert.exe lors de la compilation.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from saintlambert.__main__ import main  # noqa: E402

sys.exit(main())
