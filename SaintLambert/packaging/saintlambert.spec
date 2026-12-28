# -*- mode: python ; coding: utf-8 -*-
# PyInstaller — deux exécutables dans un même dossier :
#   SaintLambert.exe       application graphique (barre des tâches, réglages, analyse)
#   saintlambert-cli.exe   ligne de commande (scripts, VS Code)
# Construire avec build.ps1 (à la racine de SaintLambert).
from PyInstaller.utils.hooks import collect_submodules

ROOT = SPECPATH + "\\.."
datas = [
    (ROOT + "\\rules", "rules"),
    (ROOT + "\\assets", "assets"),
]
hidden = ["pystray._win32"] + collect_submodules("watchdog.observers")
excludes = ["matplotlib", "numpy", "pandas", "scipy", "IPython", "pytest"]

gui = Analysis([ROOT + "\\SaintLambert.pyw"], pathex=[ROOT], datas=datas, hiddenimports=hidden, excludes=excludes)
cli = Analysis([ROOT + "\\saintlambert_cli.py"], pathex=[ROOT], datas=datas, hiddenimports=hidden, excludes=excludes)

gui_exe = EXE(
    PYZ(gui.pure), gui.scripts, [], exclude_binaries=True,
    name="SaintLambert", console=False, icon=ROOT + "\\assets\\saintlambert.ico",
    version=SPECPATH + "\\version_info.txt", upx=False,
)
cli_exe = EXE(
    PYZ(cli.pure), cli.scripts, [], exclude_binaries=True,
    name="saintlambert-cli", console=True, icon=ROOT + "\\assets\\saintlambert.ico",
    version=SPECPATH + "\\version_info.txt", upx=False,
)
coll = COLLECT(
    gui_exe, gui.binaries, gui.datas,
    cli_exe, cli.binaries, cli.datas,
    name="SaintLambert", upx=False,
)
