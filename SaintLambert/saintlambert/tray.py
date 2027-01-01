"""Icône de barre des tâches (pystray).

Bouclier à la crosse : vert = OK, orange = analyse, rouge = alerte en attente, gris = pause.
Double-clic : réglages. Tâches de fond : surveillance des téléchargements, du démarrage,
mises à jour (application chaque jour, règles YARA chaque semaine).
"""
from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path

import pystray
from PIL import Image

from . import APP_NAME, alerts, backup, config, defender, persistence, posture, privacy, quarantine, software, updater
from . import clipguard, defender_watch, journal, network_watch, report, rmm_watch, threat_intel, usb_watch
from .analyzer import Analyzer, Finding, Report
from .icon_art import draw_shield
from .paths import FROZEN, IS_WINDOWS, launch
from .watcher import FolderWatcher

COLORS = {"ok": (46, 160, 67), "busy": (219, 140, 20), "alert": (210, 40, 40), "off": (130, 130, 130)}
WATCH_KEYS = ("watch_enabled", "watch_folders", "defender_scan_on_download")
ANALYZER_KEYS = ("yara_enabled", "yara_rules_dir", "malwarebazaar_enabled", "malwarebazaar_auth_key", "rules_stamp",
                 "community_rules", "community_min_score", "allowlist_sha256")
_ICONS: dict[str, Image.Image] = {}


def shield(state: str) -> Image.Image:
    """Bouclier à la crosse, couleur selon l'état (dessiné une fois puis gardé en mémoire)."""
    if state not in _ICONS:
        _ICONS[state] = draw_shield(64, fill=COLORS[state], border=None, symbol=(255, 255, 255))
    return _ICONS[state]


def single_instance(name: str = "Local\\SaintLambertTray"):
    """Retourne un verrou si c'est la première instance, sinon None."""
    if not IS_WINDOWS:
        return True
    import ctypes
    handle = ctypes.windll.kernel32.CreateMutexW(None, False, name)
    if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        return None
    return handle


class TrayApp:
    def __init__(self):
        self.cfg = config.load()
        self.cfg_mtime = config.mtime()
        self.analyzer = Analyzer(self.cfg)
        self.watcher = self._make_watcher()
        self.busy = 0
        self.n_alerts = alerts.count()
        self.update: updater.AppUpdate | None = None
        self.cam_tip = ""
        self._stop = threading.Event()
        self.icon = pystray.Icon(APP_NAME, shield("ok"), APP_NAME, menu=self._menu())

    def _make_watcher(self) -> FolderWatcher:
        return FolderWatcher(self.analyzer, self.cfg["watch_folders"], self._on_watch_report,
                             use_defender=self.cfg.get("defender_scan_on_download", False))

    # ---------------------------------------------------------------- menu
    def _menu(self) -> pystray.Menu:
        M = pystray.MenuItem
        return pystray.Menu(
            M("Réglages…", lambda: launch("settings"), default=True),
            M(lambda _: f"Voir les alertes ({self.n_alerts})", lambda: launch("alerts"),
              visible=lambda _: self.n_alerts > 0),
            M(lambda _: f"Mettre à jour vers {self.update.version}" if self.update else "",
              lambda: self._bg(self._install_update), visible=lambda _: self.update is not None),
            pystray.Menu.SEPARATOR,
            M("Analyser un fichier…", lambda: launch("scan-gui")),
            M("Analyser un dossier…", lambda: launch("scan-gui", "--folder")),
            M("Analyse rapide Defender", lambda: self._bg(self._quick_scan)),
            M("Vérifier un lien…", lambda: launch("settings", "--page", "network")),
            M("Rapport de la semaine", lambda: self._bg(self._make_report)),
            M("Sauvegarder maintenant", lambda: self._bg(lambda: self._backup(manual=True)),
              visible=lambda _: bool(self.cfg.get("backup_repo_id"))),
            pystray.Menu.SEPARATOR,
            M("Surveiller les téléchargements", self._toggle_watch, checked=lambda _: self.watcher.running),
            M("Mettre à jour les signatures", lambda: self._bg(self._update_signatures)),
            pystray.Menu.SEPARATOR,
            M("Quitter", self._quit),
        )

    # ---------------------------------------------------------------- état
    def _refresh(self):
        state = "alert" if self.n_alerts else "busy" if self.busy else ("ok" if self.watcher.running else "off")
        self.icon.icon = shield(state)
        tip = {"alert": f"{self.n_alerts} alerte(s) à traiter", "busy": "analyse en cours…",
               "ok": "surveillance active", "off": "surveillance en pause"}[state]
        self.icon.title = (f"{APP_NAME} — {tip}" + (f" | {self.cam_tip}" if self.cam_tip else ""))[:127]
        try:
            self.icon.update_menu()
        except Exception:
            pass

    def _bg(self, fn):
        def run():
            self.busy += 1
            self._refresh()
            try:
                fn()
            except Exception as e:
                self.analyzer.log.exception("Erreur : %s", e)
                self._notify("Erreur", str(e))
            finally:
                self.busy -= 1
                self._refresh()
        threading.Thread(target=run, daemon=True).start()

    def _notify(self, title: str, msg: str):
        try:
            self.icon.notify(msg[:250], f"{APP_NAME} — {title}")
        except Exception:
            pass

    def _open_alerts(self):
        self.n_alerts = alerts.count()
        self._refresh()
        launch("alerts")

    # ---------------------------------------------------------------- téléchargements
    def _on_watch_report(self, rep: Report):
        if rep.verdict == "propre":
            if self.cfg.get("notify_clean"):
                self._notify("Analyse", rep.summary())
            return
        if self.cfg.get("auto_quarantine") and rep.verdict == "malveillant":
            try:
                quarantine.quarantine_file(rep.path, rep.summary())
                self._notify("Quarantaine", f"{rep.summary()}\nFichier isolé automatiquement.")
                return
            except OSError as e:   # verrouillé : on laisse décider l'utilisateur
                self.analyzer.log.warning("Quarantaine automatique impossible : %s", e)
        top = rep.findings[0] if rep.findings else None
        added = alerts.add(
            "file",
            f"{'Fichier dangereux' if rep.verdict == 'malveillant' else 'Fichier suspect'} : {Path(rep.path).name}",
            f"{top.source} : {top.detail}" if top else rep.summary(),
            rep.sha256 or rep.path,
            {"path": rep.path, "sha256": rep.sha256, "verdict": rep.verdict, "origin": rep.origin,
             "findings": [{"source": f.source, "severity": f.severity, "detail": f.detail} for f in rep.findings]},
        )
        if added:
            self._notify("Alerte", rep.summary())
            self._open_alerts()

    # ---------------------------------------------------------------- démarrage
    def _persistence_loop(self):
        if self._stop.wait(20):                  # laisse Windows finir de démarrer
            return
        while not self._stop.is_set():
            if self.cfg.get("persistence_watch", True):
                try:
                    # Alertes déjà ouvertes devenues inutiles (éléments Windows reconnus depuis la mise à jour)
                    for a in alerts.pending():
                        if a.get("kind") == "startup":
                            e = persistence.Entry(**a["data"]["entry"])
                            if e.trusted_location:
                                persistence.allow(e)
                                alerts.resolve(a["id"])
                    found, created = persistence.check()
                    if created:
                        self.analyzer.log.info("Référence de démarrage créée")
                    new = 0
                    for e in found:
                        changed = "previous_command" in e.extra
                        if alerts.add("startup",
                                      f"{'Programme de démarrage modifié' if changed else 'Nouveau programme au démarrage'} : {e.name}",
                                      f"{e.label} — {e.command[:160]}", e.key,
                                      {"entry": persistence.asdict(e)}):
                            new += 1
                            self.analyzer.log.warning("Démarrage : %s (%s) %s", e.name, e.label, e.command)
                    if new:
                        self._notify("Démarrage", f"{new} programme(s) se sont ajoutés au démarrage de Windows.")
                        self._open_alerts()
                except Exception as e:
                    self.analyzer.log.exception("Surveillance du démarrage : %s", e)
            interval = max(1, int(self.cfg.get("persistence_interval_min", 5))) * 60
            if self._stop.wait(interval):
                return

    # ---------------------------------------------------------------- caméra et micro
    def _privacy_loop(self):
        watcher = privacy.Watcher()
        while not self._stop.wait(3):
            if not self.cfg.get("privacy_watch", True):
                watcher.last = None
                continue
            try:
                started = watcher.poll()
                in_use = [u for u in (privacy.usages() if started or self.cam_tip else []) if u.in_use]
                self.cam_tip = ", ".join(f"{u.device_label} : {u.name}" for u in in_use[:3])
                for u in started:
                    allowed = u.key in self.cfg.get("privacy_allowed", [])
                    self.analyzer.log.warning("%s allumé(e) par %s (%s)", u.device_label.capitalize(), u.name,
                                              "autorisé" if allowed else "NON autorisé")
                    if allowed:
                        if self.cfg.get("privacy_notify_all"):
                            self._notify(u.device_label.capitalize(), f"{u.name} utilise le {u.device_label}"
                                         if u.device == "microphone" else f"{u.name} utilise la caméra")
                        continue
                    what = "la caméra" if u.device == "webcam" else "le micro"
                    if alerts.add("privacy", f"{u.name} a allumé {what}",
                                  f"{u.app_id}\nCe programme n'est pas dans vos programmes autorisés.",
                                  f"{u.key}|{int(u.last_start)}",
                                  {"device": u.device, "app_id": u.app_id, "desktop": u.desktop, "name": u.name,
                                   "key": u.key, "start": u.last_start}):
                        self._notify("Caméra et micro", f"{u.name} a allumé {what}")
                        self._open_alerts()
                self._refresh()
            except Exception as e:
                self.analyzer.log.exception("Surveillance caméra/micro : %s", e)

    # ---------------------------------------------------------------- anti-intrusion
    def _clip_loop(self):
        """Garde ClickFix : presse-papiers chaque seconde, historique d'Exécuter toutes les 5 s."""
        clip, run = clipguard.Watcher(), clipguard.RunWatcher()
        tick = 0
        while not self._stop.wait(1):
            if not self.cfg.get("clipguard", True):
                continue
            tick += 1
            try:
                hit = clip.poll()
                if hit:
                    v, text = hit
                    self.analyzer.log.warning("ClickFix : commande dangereuse copiée (%s) : %s", v.reason, text[:200])
                    if alerts.add("clipboard", "Commande dangereuse copiée : ne la collez nulle part !",
                                  f"{v.reason}.\nSi une page vous demande de la coller dans Exécuter (Win+R) ou le "
                                  "Terminal pour « prouver que vous n'êtes pas un robot » ou « réparer une erreur », "
                                  "c'est une arnaque.", "clip|" + hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16],
                                  {"text": text[:2000], "reason": v.reason}):
                        self._notify("ATTENTION", "Une page web a copié une commande dangereuse. Ne la collez nulle part !")
                        self._open_alerts()
                if tick % 5 == 0:
                    for v, cmd in run.poll():
                        self.analyzer.log.warning("ClickFix : commande dangereuse lancée via Exécuter : %s", cmd[:200])
                        if alerts.add("clipboard", "Commande dangereuse lancée depuis Exécuter (Win+R)",
                                      f"{v.reason}.\nSi vous ne l'avez pas tapée vous-même, lancez une analyse "
                                      "complète et changez vos mots de passe depuis un autre appareil.",
                                      "run|" + cmd[:200], {"text": cmd[:2000], "reason": v.reason, "executed": True}):
                            self._notify("ALERTE", "Une commande dangereuse a été lancée depuis Exécuter.")
                            self._open_alerts()
            except Exception as e:
                self.analyzer.log.warning("Garde ClickFix : %s", e)

    def _rmm_loop(self):
        watcher = rmm_watch.Watcher()
        while not self._stop.wait(5):
            if not self.cfg.get("rmm_watch", True):
                continue
            try:
                for s in watcher.poll(network_watch.process_names(), self.cfg.get("rmm_allowed", [])):
                    self.analyzer.log.warning("Prise en main à distance : %s (%s, processus %s)", s.tool, s.image, s.pid)
                    if alerts.add("rmm", f"{s.tool} vient de démarrer",
                                  "Logiciel de prise en main à distance : quelqu'un peut voir et contrôler ce PC.\n"
                                  "Si un « conseiller » ou un « technicien » vous a demandé de l'installer au téléphone, "
                                  "c'est une arnaque : fermez-le et raccrochez.",
                                  f"rmm|{s.tool}|{int(time.time() // 600)}", {"tool": s.tool, "image": s.image, "pid": s.pid}):
                        self._notify("Prise en main à distance", f"{s.tool} vient de démarrer.")
                        self._open_alerts()
            except Exception as e:
                self.analyzer.log.warning("Surveillance prise en main à distance : %s", e)

    def _defender_watch_loop(self):
        if self._stop.wait(45):
            return
        warned = False
        while not self._stop.is_set():
            if self.cfg.get("defender_watch", True):
                try:
                    for ev, f in defender_watch.poll():
                        self.analyzer.log.warning("Defender (%s) : %s — %s", ev.id, f.title, f.detail)
                        if f.kind == "blocked":
                            journal.record("defender_bloque", f.title, detail=f.detail, event=ev.id)
                            proc = str(f.data.get("process", ""))
                            if ev.id == 1123 and proc and not proc.lower().startswith("c:\\windows\\"):
                                if alerts.add("defender", f.title, f.detail + "\nSi c'est un logiciel que vous utilisez, "
                                              "autorisez-le ; sinon, laissez-le bloqué.",
                                              "cfa|" + f.data.get("pattern", proc).lower(),
                                              {"kind": "blocked", "event": ev.id, "time": ev.time, **f.data}):
                                    self._notify("Defender", f.title[:250])
                                    self._open_alerts()
                            elif ev.id == 1121 and not f.data.get("windows"):
                                self._notify("Defender", f"{f.title}\n{f.detail}"[:250])
                            # Composant de Windows bloqué par une règle ASR (ex. SysMain et LSASS) : fausse alerte
                            # connue, notée dans le journal et le rapport, sans notification.
                            continue
                        key = f"def|{f.kind}|{f.data.get('name', '')}|{f.data.get('path', '') or f.detail}"
                        if alerts.add("defender", f.title, f.detail, key, {"kind": f.kind, "event": ev.id,
                                                                            "time": ev.time, **f.data}):
                            self._notify("Defender", f.title)
                            self._open_alerts()
                except PermissionError as e:
                    if not warned:
                        self.analyzer.log.warning("Journal de Defender illisible : %s", e)
                        warned = True
                except Exception as e:
                    self.analyzer.log.warning("Surveillance de Defender : %s", e)
            if self._stop.wait(60):
                return

    # ---------------------------------------------------------------- rapport hebdomadaire
    def _report_loop(self):
        if self._stop.wait(120):
            return
        if "last" not in report.state():
            report.mark_generated()            # premier démarrage : premier rapport au prochain rendez-vous
        while not self._stop.is_set():
            if self.cfg.get("weekly_report", True):
                try:
                    from datetime import datetime
                    if report.due(datetime.now(), report.state().get("last"),
                                  int(self.cfg.get("report_weekday", 0)), int(self.cfg.get("report_hour", 9))):
                        self._make_report(auto=True)
                except Exception as e:
                    self.analyzer.log.warning("Rapport hebdomadaire : %s", e)
            if self._stop.wait(1800):
                return

    def _make_report(self, auto: bool = False):
        path = report.generate(open_it=(not auto) or self.cfg.get("report_auto_open", True))
        self.analyzer.log.info("Rapport hebdomadaire : %s", path)
        self._notify("Rapport de la semaine", "Votre rapport est prêt." if auto else f"Rapport ouvert : {path.name}")

    # ---------------------------------------------------------------- réseau
    def _network_loop(self):
        if self._stop.wait(30):
            return
        alerted_ips: set = set()
        intel = threat_intel.load_ips()
        last_refresh_try = 0.0
        while not self._stop.is_set():
            if self.cfg.get("network_threat_lists", True) and threat_intel.refresh_due() \
                    and time.time() - last_refresh_try > 3600:
                last_refresh_try = time.time()
                try:
                    self.analyzer.log.info(threat_intel.refresh_ips(self.cfg.get("malwarebazaar_auth_key", "")))
                    intel = threat_intel.load_ips()
                except Exception as e:
                    self.analyzer.log.warning("Listes de serveurs malveillants : %s", e)
            if self.cfg.get("network_watch", True):
                try:
                    events = network_watch.check(network_watch.connections(),
                                                 self.cfg.get("network_only_unsigned", True),
                                                 intel if self.cfg.get("network_threat_lists", True) else None,
                                                 alerted_ips, self.cfg.get("network_ignored_ips", []))
                    for ev in events:
                        self._network_alert(ev)
                except Exception as e:
                    self.analyzer.log.warning("Surveillance réseau : %s", e)
            if self._stop.wait(10):
                return

    def _network_alert(self, ev: "network_watch.Event"):
        c = ev.conn
        data = {"exe": c.exe, "name": c.name, "remote": c.remote, "port": c.port, "signed": ev.signed,
                "publisher": ev.publisher, "intel": ev.intel, "reason": ev.kind}
        if ev.kind == "bad_ip":
            title = f"{c.name} contacte un serveur malveillant connu"
            msg = (f"{c.destination} — {ev.intel.get('malware', 'logiciel malveillant')} "
                   f"(source : {ev.intel.get('source', 'abuse.ch')})\n{c.exe or 'programme inconnu'}")
            self.analyzer.log.warning("RÉSEAU : %s → %s:%s (%s)", c.exe or c.pid, c.remote, c.port, ev.intel)
        else:
            title = f"Nouveau programme connecté à Internet : {c.name}"
            sig = f"signé par {ev.publisher}" if ev.signed else "NON signé"
            msg = f"{c.exe}\n{sig} — vers {c.destination}"
            self.analyzer.log.warning("Réseau : nouveau programme %s (%s) → %s:%s", c.exe, sig, c.remote, c.port)
        if alerts.add("network", title, msg, f"{ev.kind}|{c.exe.lower()}|{c.remote if ev.kind == 'bad_ip' else ''}", data):
            self._notify("Réseau", title)
            self._open_alerts()

    # ---------------------------------------------------------------- clés USB
    def _usb_loop(self):
        watcher = usb_watch.DriveWatcher()
        while not self._stop.wait(3):
            try:
                new = watcher.poll()
            except Exception as e:
                self.analyzer.log.warning("Détection des clés USB : %s", e)
                continue
            for letter in new:
                if self._is_backup_disk(letter):
                    # Le disque de sauvegarde n'est pas analysé comme une clé : il ne contient que des fichiers
                    # chiffrés, et une analyse Defender complète le ralentirait pour rien.
                    if self.cfg.get("backup_auto", True):
                        self._bg(lambda l=letter: self._backup(drive=f"{l}:"))
                    continue
                if self.cfg.get("usb_watch", True):
                    self._bg(lambda l=letter: self._scan_usb(l))

    # ---------------------------------------------------------------- sauvegarde
    def _is_backup_disk(self, letter: str) -> bool:
        rid = self.cfg.get("backup_repo_id")
        if not rid:
            return False
        info = backup.repo_info(f"{letter}:\\")
        return bool(info and info.get("id") == rid)

    def _backup(self, drive: str | None = None, manual: bool = False):
        if backup.is_busy():
            if manual:
                self._notify("Sauvegarde", "Une sauvegarde est déjà en cours.")
            return
        days = backup.days_since_last()
        interval = float(self.cfg.get("backup_interval_h", 20)) / 24
        if not manual and days is not None and days < interval:
            self.analyzer.log.info("Disque de sauvegarde branché : dernière sauvegarde récente, rien à faire")
            return
        drive = drive or backup.find_repo_drive(self.cfg.get("backup_repo_id", ""))
        if not drive:
            self._notify("Sauvegarde", "Branchez le disque de sauvegarde : la sauvegarde démarrera toute seule.")
            return
        self._notify("Sauvegarde", f"Sauvegarde en cours sur {drive}… Ne débranchez pas le disque.")
        self.analyzer.log.info("Sauvegarde sur %s", drive)
        try:
            res, drive = backup.run_job(config.load(), drive)
        except backup.WrongPassword:
            self._notify("Sauvegarde", "La clé de la sauvegarde n'est plus sur ce PC : ouvrez Réglages > Sauvegarde "
                                       "et choisissez à nouveau le disque (mot de passe demandé).")
            return
        except backup.BackupError as e:
            self.analyzer.log.warning("Sauvegarde : %s", e)
            self._notify("Sauvegarde", str(e))
            return
        self.analyzer.log.info("Sauvegarde terminée : %s", backup.summary(res))
        for path, why in res.errors[:20]:
            self.analyzer.log.info("  non sauvegardé : %s (%s)", path, why)
        self._notify("Sauvegarde terminée", f"{backup.summary(res)}\nVous pouvez débrancher le disque ({drive}).")

    def _backup_loop(self):
        """Disque déjà branché au démarrage, et rappel quand la dernière sauvegarde est trop ancienne."""
        if self._stop.wait(300):
            return
        while not self._stop.is_set():
            try:
                if self.cfg.get("backup_repo_id"):
                    days = backup.days_since_last()
                    interval = float(self.cfg.get("backup_interval_h", 20)) / 24
                    if self.cfg.get("backup_auto", True) and (days is None or days >= interval) \
                            and backup.find_repo_drive(self.cfg["backup_repo_id"]):
                        self._bg(self._backup)
                    remind = int(self.cfg.get("backup_reminder_days", 7) or 0)
                    st = backup.load_state()
                    if remind and (days is None or days >= remind) and time.time() - st.get("reminded", 0) > 86400:
                        st["reminded"] = time.time()
                        from .config import write_json
                        write_json(backup.STATE_FILE, st)
                        self._notify("Sauvegarde", ("Aucune sauvegarde pour l'instant" if days is None else
                                                    f"Dernière sauvegarde il y a {int(days)} jours") +
                                     " : branchez le disque de sauvegarde.")
            except Exception as e:
                self.analyzer.log.warning("Sauvegarde automatique : %s", e)
            self._stop.wait(1800)

    def _scan_usb(self, letter: str):
        label = usb_watch.volume_label(letter)
        name = f"« {label} » ({letter}:)" if label else f"{letter}:"
        self.analyzer.log.info("Clé USB branchée : %s", name)
        self._notify("Clé USB", f"{name} branchée : analyse en cours…")
        res = usb_watch.inspect(f"{letter}:\\")
        problems = 0
        for path, sev, detail in res.findings:
            rep = Report(path=path, findings=[Finding("Clé USB", sev, detail)])
            self.analyzer._record(rep)
            self._on_watch_report(rep)
            problems += 1
        for f in res.risky:
            rep = self.analyzer.analyze_file(f)
            if rep.verdict != "propre":
                problems += 1
                self._on_watch_report(rep)
        threats = []
        if self.cfg.get("usb_defender_scan", True):
            d = defender.scan_path(f"{letter}:\\", timeout=3600)
            if d.is_threat:
                threats = d.threats
                problems += 1
                alerts.add("file", f"Defender a trouvé une menace sur {name}", ", ".join(d.threats) +
                           "\nDefender l'a déjà isolée.", f"usb-{letter}-" + ",".join(d.threats),
                           {"path": "", "sha256": "", "verdict": "malveillant",
                            "findings": [{"source": "Defender", "severity": "élevée", "detail": ", ".join(d.threats)}]})
                self._open_alerts()
            elif d.status != "propre":
                self.analyzer.log.warning("Analyse Defender de %s : %s", name, d.detail)
        more = " (analyse partielle : clé très remplie)" if res.truncated else ""
        summary = (f"{name} : {res.files_seen} fichiers, {len(res.risky)} programme(s) ou script(s) vérifié(s)"
                   f"{' + Defender' if self.cfg.get('usb_defender_scan', True) else ''}{more}")
        self.analyzer.log.info("Clé USB analysée — %s — %s", summary, f"{problems} problème(s)" if problems else "rien à signaler")
        journal.record("usb", name, files=res.files_seen, checked=len(res.risky), problems=problems, threats=threats)
        if problems:
            self._notify("Clé USB", f"{name} : {problems} élément(s) à vérifier" +
                         (f" — Defender : {', '.join(threats)}" if threats else ""))
        elif self.cfg.get("usb_notify_clean", True):
            self._notify("Clé USB", f"{summary}\nRien à signaler.")

    # ---------------------------------------------------------------- logiciels obsolètes
    def _software_loop(self):
        if self._stop.wait(600):
            return
        while not self._stop.is_set():
            if self.cfg.get("software_check", True):
                last = software.load_last()
                if last is None or time.time() - last[1] > 20 * 3600:
                    try:
                        before = {k.id for k in last[0]} if last else set()
                        pkgs = software.list_upgrades(self.cfg.get("software_ignored", []))
                        fresh = [k for k in pkgs if k.id not in before]
                        self.analyzer.log.info("Logiciels : %d mise(s) à jour disponible(s)", len(pkgs))
                        if fresh:
                            names = ", ".join(k.name for k in fresh[:3]) + ("…" if len(fresh) > 3 else "")
                            self._notify("Logiciels", f"{len(pkgs)} logiciel(s) à mettre à jour : {names}\n"
                                                      "Réglages → Logiciels")
                    except Exception as e:
                        self.analyzer.log.warning("Vérification des logiciels : %s", e)
            if self._stop.wait(3600):
                return

    # ---------------------------------------------------------------- bilan de sécurité
    def _posture_loop(self):
        if self._stop.wait(300):       # laisse Windows finir de démarrer
            return
        while not self._stop.is_set():
            if self.cfg.get("posture_watch", True):
                try:
                    rep = posture.collect()
                    if rep.checks:
                        regs = posture.regressions(posture.last_report(), rep)
                        posture.save(rep)
                        posture.close_fixed_alerts(rep)   # points corrigés depuis : l'alerte se ferme toute seule
                        for c in regs:
                            self.analyzer.log.warning("Bilan de sécurité : %s — %s", c.title, c.detail)
                            if alerts.add("posture", f"Sécurité : {c.title}", c.detail,
                                          f"{c.id}|{c.status}|{int(rep.date)}", {"check": c.to_dict()}):
                                self._notify("Bilan de sécurité", f"{c.title} : {posture.STATUS_LABEL[c.status].lower()}")
                        if regs:
                            self._open_alerts()
                except Exception as e:
                    self.analyzer.log.warning("Bilan de sécurité : %s", e)
            hours = max(1, int(self.cfg.get("posture_interval_h", 6)))
            if self._stop.wait(hours * 3600):
                return

    # ---------------------------------------------------------------- mises à jour
    def _update_loop(self):
        if self._stop.wait(90):
            return
        while not self._stop.is_set():
            try:
                n = updater.cleanup_installers()
                if n:
                    self.analyzer.log.info("Nettoyage : %d ancien(s) installateur(s) supprimé(s) du dossier temporaire", n)
            except Exception as e:
                self.analyzer.log.warning("Nettoyage des installateurs : %s", e)
            if self.cfg.get("yara_enabled") and self.cfg.get("community_rules") and updater.rules_due():
                try:
                    msg = updater.update_rules()
                    self.analyzer.log.info(msg)
                    self.analyzer.reload_rules()
                except Exception as e:
                    self.analyzer.log.warning("Mise à jour des règles : %s", e)
            if self.cfg.get("auto_update_check", True) and updater.update_repo(self.cfg) and updater.app_check_due():
                try:
                    upd = updater.check_app(self.cfg)
                    if upd and (self.update is None or upd.version != self.update.version):
                        self.update = upd
                        self._refresh()
                        self._notify("Mise à jour", f"La version {upd.version} est disponible (menu de l'icône).")
                except Exception as e:
                    self.analyzer.log.warning("Vérification des mises à jour : %s", e)
            if self._stop.wait(3600):
                return

    def _install_update(self):
        upd = self.update
        if not upd:
            return
        self._notify("Mise à jour", f"Téléchargement de la version {upd.version}…")
        path = updater.download_installer(upd)
        updater.install(path)
        self._notify("Mise à jour", "Installation en cours : Saint-Lambert redémarre dans un instant.")
        time.sleep(3)
        self._quit()

    # ---------------------------------------------------------------- actions du menu
    def _quick_scan(self):
        self._notify("Analyse rapide", "Analyse rapide Defender lancée…")
        r = defender.quick_scan()
        if r.is_threat:
            alerts.add("file", "Defender a trouvé une menace", ", ".join(r.threats), "quick-" + ",".join(r.threats),
                       {"path": "", "sha256": "", "verdict": "malveillant",
                        "findings": [{"source": "Defender", "severity": "élevée", "detail": ", ".join(r.threats)}]})
            self._notify("Analyse rapide", "Defender : " + ", ".join(r.threats))
        else:
            self._notify("Analyse rapide", "Terminée : rien à signaler" if r.status == "propre" else r.detail)

    def _update_signatures(self):
        r = defender.update_signatures()
        self._notify("Signatures", r.detail or r.status)

    def _toggle_watch(self, *_):
        running = self.watcher.running
        config.update(lambda c: c.__setitem__("watch_enabled", not running))
        self.cfg_mtime = 0

    # ---------------------------------------------------------------- configuration et alertes
    def _apply_config(self, new: dict):
        old, self.cfg = self.cfg, new
        if any(old.get(k) != new.get(k) for k in ANALYZER_KEYS):
            self.analyzer = Analyzer(new)
        else:
            self.analyzer.cfg = new
        restart = any(old.get(k) != new.get(k) for k in WATCH_KEYS) or self.watcher.analyzer is not self.analyzer
        if restart or new.get("watch_enabled") != self.watcher.running:
            self.watcher.stop()
            self.watcher = self._make_watcher()
            if new.get("watch_enabled"):
                self.watcher.start()
        self.analyzer.log.info("Configuration rechargée")
        self._refresh()

    def _config_loop(self):
        while not self._stop.wait(2):
            m = config.mtime()
            if m != self.cfg_mtime:
                self.cfg_mtime = m
                try:
                    self._apply_config(config.load())
                except Exception as e:
                    self.analyzer.log.exception("Rechargement de la configuration : %s", e)
            n = alerts.count()
            if n != self.n_alerts:
                self.n_alerts = n
                self._refresh()

    def _quit(self):
        self._stop.set()
        self.watcher.stop()
        self.icon.stop()

    def run(self):
        if self.cfg.get("watch_enabled"):
            self.watcher.start()
        self._refresh()
        for target in (self._config_loop, self._persistence_loop, self._update_loop, self._privacy_loop,
                       self._posture_loop, self._usb_loop, self._software_loop, self._network_loop,
                       self._report_loop, self._clip_loop, self._rmm_loop, self._defender_watch_loop,
                       self._backup_loop):
            threading.Thread(target=target, daemon=True).start()
        self.analyzer.log.info("%s démarré", APP_NAME)
        if self.n_alerts:
            launch("alerts")
        self.icon.run()


def main():
    lock = single_instance()
    if lock is None:   # déjà lancé : on ouvre simplement les réglages
        launch("settings")
        return
    TrayApp().run()
