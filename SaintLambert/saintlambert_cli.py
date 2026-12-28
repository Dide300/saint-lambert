"""Point d'entrée de saintlambert-cli.exe (version console, pour les scripts)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from saintlambert.__main__ import main  # noqa: E402

sys.exit(main())
