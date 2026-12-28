"""Les tests utilisent un dossier de données temporaire (jamais le vrai %APPDATA%)."""
import os
import sys
import tempfile

_TMP = tempfile.mkdtemp(prefix="saintlambert-tests-")
os.environ["APPDATA"] = _TMP
os.environ.pop("SAINTLAMBERT_DEMO", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
