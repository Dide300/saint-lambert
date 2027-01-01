"""Point d'entrée unique.

  (aucun argument)   icône de la barre des tâches
  settings           fenêtre de réglages
  scan-gui [chemins] fenêtre d'analyse (menu « Envoyer vers »)
  alerts             centre d'alertes (quarantaine, programmes au démarrage)
  setup-user ...     réglages utilisateur appelés par l'installateur
  scan|hash|rules|watch|config   ligne de commande (voir --help)
"""
import sys

GUI_COMMANDS = {"settings", "scan-gui", "setup-user", "tray", "alerts"}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "tray"

    # EXE sans console : les commandes texte n'ont nulle part où écrire
    if sys.stdout is None and cmd not in GUI_COMMANDS:
        if cmd == "scan":
            cmd, argv = "scan-gui", ["scan-gui"] + [a for a in argv[1:] if not a.startswith("-")]
        else:
            import os
            sys.stdout = sys.stderr = open(os.devnull, "w")

    if cmd == "tray":
        from .tray import main as tray_main
        tray_main()
        return 0
    if cmd == "settings":
        from .settings_window import main as settings_main
        settings_main(argv[1:])
        return 0
    if cmd == "alerts":
        from .alert_window import main as alerts_main
        alerts_main()
        return 0
    if cmd == "scan-gui":
        from .scan_window import main as scan_main
        scan_main(argv[1:])
        return 0
    if cmd == "setup-user":
        from .cli import setup_user
        return setup_user(argv[1:])
    from .cli import main as cli_main
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
