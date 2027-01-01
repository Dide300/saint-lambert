"""Ligne de commande : python -m saintlambert scan|hash|rules|watch|config."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import APP_NAME, __version__, config, malwarebazaar
from .analyzer import Analyzer, Report
from .hashing import file_hashes

ICON = {"propre": "[ OK ]", "suspect": "[ ?? ]", "malveillant": "[ !! ]"}


def _print(rep: Report, verbose: bool):
    print(f"{ICON[rep.verdict]} {rep.path}")
    for f in rep.findings:
        print(f"        {f.source:<13} {f.severity:<8} {f.detail}")
    if verbose:
        if rep.sha256:
            print(f"        sha256 {rep.sha256}")
        if rep.origin:
            print(f"        origine {rep.origin}")
        for n in rep.notes:
            print(f"        note : {n}")


def cmd_scan(a, cfg):
    an = Analyzer(cfg)
    reports: list[Report] = []
    for target in a.paths:
        p = Path(target)
        if p.is_dir():
            reports += an.analyze_folder(p, use_defender=not a.no_defender)
        elif p.exists():
            reports.append(an.analyze_file(p, use_defender=not a.no_defender))
        else:
            print(f"Introuvable : {p}", file=sys.stderr)
    if a.json:
        print(json.dumps([r.to_dict() for r in reports], ensure_ascii=False, indent=2))
    else:
        for r in reports:
            if a.verbose or r.verdict != "propre" or len(reports) <= 20:
                _print(r, a.verbose)
        bad = sum(r.verdict != "propre" for r in reports)
        print(f"\n{len(reports)} élément(s) analysé(s), {bad} à vérifier.")
    return 1 if any(r.verdict != "propre" for r in reports) else 0


def cmd_hash(a, cfg):
    for target in a.paths:
        h = file_hashes(target)
        mb = malwarebazaar.lookup(h["sha256"], cfg.get("malwarebazaar_auth_key", ""))
        print(f"{target}\n  md5    {h['md5']}\n  sha1   {h['sha1']}\n  sha256 {h['sha256']}")
        print(f"  MalwareBazaar : {mb.status} {mb.signature} {mb.tags} {mb.detail}".rstrip())
    return 0


def cmd_rules(a, cfg):
    an = Analyzer(cfg)
    print(an.reload_rules())
    return 0 if an.yara and an.yara.available else 1


def cmd_watch(a, cfg):
    from .watcher import FolderWatcher
    an = Analyzer(cfg)
    w = FolderWatcher(an, cfg["watch_folders"], lambda r: _print(r, a.verbose),
                      use_defender=cfg.get("defender_scan_on_download", False))
    w.start()
    print(f"Surveillance de {', '.join(w.folders)} — Ctrl+C pour arrêter")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        w.stop()
    return 0


def cmd_config(a, cfg):
    if a.set_key:
        cfg["malwarebazaar_auth_key"] = a.set_key.strip()
        config.save(cfg)
        print("Clé MalwareBazaar enregistrée.")
    shown = dict(cfg)
    if shown.get("malwarebazaar_auth_key"):
        shown["malwarebazaar_auth_key"] = shown["malwarebazaar_auth_key"][:4] + "…"
    print(f"Fichier : {config.CONFIG_FILE}")
    print(json.dumps(shown, indent=2, ensure_ascii=False))
    return 0


def cmd_posture(a, cfg):
    from . import posture
    raw = posture.read_raw()
    if a.raw:
        print(json.dumps(raw, indent=2, ensure_ascii=False))
        return 0
    rep = posture.evaluate(raw)
    ok, total = rep.score
    icons = {posture.OK: "[OK]", posture.WARN: "[!] ", posture.BAD: "[X] ", posture.UNKNOWN: "[?] "}
    print(f"Bilan de sécurité : {ok} sur {total} points au vert ({rep.windows})\n")
    for c in rep.checks:
        print(f"{icons[c.status]} {c.title}\n      {c.detail}")
    return 0 if ok == total else 1


def cmd_software(a, cfg):
    from . import software
    if a.raw:
        p = software._run(["upgrade", *software.COMMON], timeout=240)
        print(software._decode(p.stdout))
        return 0
    pkgs = software.list_upgrades(cfg.get("software_ignored", []))
    if not pkgs:
        print("Tous les logiciels suivis par winget sont à jour.")
        return 0
    print(f"{len(pkgs)} mise(s) à jour disponible(s) :\n")
    for k in pkgs:
        print(f"  {k.name}  [{k.id}]  {k.version} -> {k.available}")
    return 1


def cmd_network(a, cfg):
    from . import network_watch, threat_intel
    if a.refresh:
        print(threat_intel.refresh_ips(cfg.get("malwarebazaar_auth_key", "")))
    intel = threat_intel.load_ips()
    conns = network_watch.connections()
    print(f"{len(conns)} connexion(s) vers Internet · {len(intel.get('ips') or {})} serveur(s) malveillant(s) dans les listes\n")
    bad = 0
    for c in sorted(conns, key=lambda c: c.name.lower()):
        hit = threat_intel.lookup_ip(c.remote, intel)
        bad += bool(hit)
        print(f"  {'[!!] ' if hit else '     '}{c.name:<30} {c.destination}" + (f"  <- {hit['malware']}" if hit else ""))
    return 1 if bad else 0


def cmd_link(a, cfg):
    from . import threat_intel
    v = threat_intel.check_url(a.url, cfg.get("malwarebazaar_auth_key", ""), use_cache=False)
    print(f"{v.status.upper()} : {v.detail}" + (f"\n{v.reference}" if v.reference else ""))
    return 1 if v.is_bad else 0


def cmd_report(a, cfg):
    from . import report
    path = report.generate(days=a.days, open_it=not a.no_open)
    print(f"Rapport : {path}")
    return 0


def cmd_intrusion(a, cfg):
    """Vérifie que les trois gardes anti-intrusion peuvent lire ce dont elles ont besoin."""
    from . import clipguard, defender_watch, network_watch, rmm_watch
    text = clipguard.read_text()
    v = clipguard.check(text)
    print(f"Presse-papiers : {len(text)} caractère(s) lus — " + (f"DANGEREUX ({v.reason})" if v.dangerous else "rien à signaler"))
    run = clipguard.runmru()
    print(f"Historique d'Exécuter : {len(run)} commande(s), "
          f"{sum(1 for c in run.values() if clipguard.check(c).dangerous)} dangereuse(s)")
    found = rmm_watch.detect(network_watch.process_names())
    print("Prise en main à distance : " + (", ".join(sorted({s.tool for s in found})) or "aucun outil en cours"))
    try:
        evs = defender_watch.read_events(0, since_hours=24 * 7)
        print(f"Journal de Defender : lisible, {len(evs)} événement(s) utiles sur 7 jours")
        for e in evs[-10:]:
            f = defender_watch.interpret(e)
            if f:
                print(f"  {e.time}  [{e.id}] {f.title} — {f.detail[:100]}")
    except PermissionError as e:
        print(f"Journal de Defender : ILLISIBLE ({e})")
        return 1
    return 0


def setup_user(argv) -> int:
    """Réglages propres à l'utilisateur (appelé par l'installateur, sans droits élevés)."""
    from . import autostart
    ap = argparse.ArgumentParser(prog="saintlambert setup-user")
    ap.add_argument("--autostart", choices=("on", "off"))
    ap.add_argument("--sendto", choices=("on", "off"))
    ap.add_argument("--remove", action="store_true", help="retire démarrage automatique et Envoyer vers")
    a = ap.parse_args(argv)
    config.load()  # crée la configuration et le dossier des règles personnelles
    if a.remove:
        a.autostart, a.sendto = "off", "off"
    code = 0
    for name, value, fn in (("autostart", a.autostart, autostart.set_autostart),
                            ("sendto", a.sendto, autostart.set_sendto)):
        if value is None:
            continue
        try:
            fn(value == "on")
        except Exception as e:  # ne doit jamais faire échouer l'installation
            code = 1
            from . import logs
            logs.setup().warning("setup-user %s : %s", name, e)
    return code


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="saintlambert", description=f"{APP_NAME} {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="analyser fichiers/dossiers")
    s.add_argument("paths", nargs="+")
    s.add_argument("--no-defender", action="store_true", help="sans le moteur Defender")
    s.add_argument("--json", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--pause", action="store_true", help="attendre Entrée à la fin (menu Envoyer vers)")
    s.set_defaults(fn=cmd_scan)

    h = sub.add_parser("hash", help="empreintes + MalwareBazaar")
    h.add_argument("paths", nargs="+")
    h.set_defaults(fn=cmd_hash, pause=False)

    r = sub.add_parser("rules", help="compiler/vérifier les règles YARA")
    r.set_defaults(fn=cmd_rules, pause=False)

    w = sub.add_parser("watch", help="surveillance en console")
    w.add_argument("-v", "--verbose", action="store_true")
    w.set_defaults(fn=cmd_watch, pause=False)

    c = sub.add_parser("config", help="afficher la configuration (ou : réglages pour la fenêtre)")
    c.add_argument("--set-key", help="enregistrer la clé Auth-Key abuse.ch")
    c.set_defaults(fn=cmd_config, pause=False)

    b = sub.add_parser("posture", help="bilan de sécurité de Windows")
    b.add_argument("--raw", action="store_true", help="afficher les valeurs brutes lues")
    b.set_defaults(fn=cmd_posture, pause=False)

    sw = sub.add_parser("software", help="logiciels à mettre à jour (winget)")
    sw.add_argument("--raw", action="store_true", help="afficher la sortie brute de winget")
    sw.set_defaults(fn=cmd_software, pause=False)

    nw = sub.add_parser("network", help="connexions actuelles vers Internet")
    nw.add_argument("--refresh", action="store_true", help="télécharger d'abord les listes de serveurs malveillants")
    nw.set_defaults(fn=cmd_network, pause=False)

    lk = sub.add_parser("link", help="vérifier un lien (URLhaus)")
    lk.add_argument("url")
    lk.set_defaults(fn=cmd_link, pause=False)

    rp = sub.add_parser("report", help="rapport des derniers jours (HTML)")
    rp.add_argument("--days", type=int, default=7)
    rp.add_argument("--no-open", action="store_true", help="ne pas l'ouvrir dans le navigateur")
    rp.set_defaults(fn=cmd_report, pause=False)

    it = sub.add_parser("intrusion", help="vérifier les gardes anti-intrusion")
    it.set_defaults(fn=cmd_intrusion, pause=False)

    a = ap.parse_args(argv)
    code = a.fn(a, config.load())
    if getattr(a, "pause", False):
        input("\nAppuyez sur Entrée pour fermer…")
    return code
