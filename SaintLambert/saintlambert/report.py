"""Rapport hebdomadaire : ce que Saint-Lambert a vu et fait pendant la semaine, sur une seule page.

Produit un fichier HTML autonome (lisible dans n'importe quel navigateur, imprimable), rangé dans
%APPDATA%\\SaintLambert\\rapports-hebdo\\. La barre des tâches le génère chaque semaine (le lundi
à 9 h par défaut, ou au premier démarrage qui suit si le PC était éteint) et l'ouvre.
"""
from __future__ import annotations

import html
import json
import os
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

from . import APP_NAME, __version__, journal
from .config import APP_DIR, read_json, write_json
from .paths import IS_WINDOWS

REPORTS_DIR = APP_DIR / "rapports-hebdo"
STATE_FILE = APP_DIR / "rapport_state.json"
JOURS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
ALERT_KINDS = {"file": "Fichier", "startup": "Démarrage", "privacy": "Caméra / micro", "posture": "Bilan",
               "network": "Réseau", "clipboard": "ClickFix", "rmm": "Prise en main à distance", "defender": "Defender"}


# ================================================================ planification
def last_slot(now: datetime, weekday: int, hour: int) -> datetime:
    """Le dernier rendez-vous (jour et heure de la semaine) passé ou égal à maintenant."""
    slot = (now - timedelta(days=(now.weekday() - weekday) % 7)).replace(hour=hour, minute=0, second=0, microsecond=0)
    return slot if slot <= now else slot - timedelta(days=7)


def due(now: datetime, last_generated: float | None, weekday: int = 0, hour: int = 9) -> bool:
    if last_generated is None:
        return False        # première fois : on attend le prochain rendez-vous (« Générer maintenant » existe)
    return last_generated < last_slot(now, weekday, hour).timestamp()


def state() -> dict:
    return read_json(STATE_FILE, {}) or {}


def mark_generated(ts: float | None = None) -> None:
    write_json(STATE_FILE, {**state(), "last": ts or time.time()})


# ================================================================ collecte
def _parse_dt(s: str) -> float:
    try:
        return time.mktime(time.strptime(s[:19], "%Y-%m-%d %H:%M:%S"))
    except (ValueError, TypeError):
        return 0.0


def _analyses(since: float, until: float) -> list[dict]:
    from .logs import REPORTS_FILE
    out = []
    try:
        with REPORTS_FILE.open(encoding="utf-8") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if since <= _parse_dt(d.get("date", "")) < until:
                    out.append(d)
    except OSError:
        pass
    return out


def collect(since: float, until: float) -> dict:
    """Rassemble les données de la période (chaque source est facultative)."""
    data: dict = {"since": since, "until": until}
    analyses = _analyses(since, until)
    verdicts = Counter(a.get("verdict", "propre") for a in analyses)
    data["analyses"] = {"total": len(analyses), "propre": verdicts.get("propre", 0),
                        "suspect": verdicts.get("suspect", 0), "malveillant": verdicts.get("malveillant", 0),
                        "problems": [{"name": PureWindowsPath(a.get("path", "")).name or a.get("path", ""),
                                      "verdict": a.get("verdict"), "date": a.get("date", ""),
                                      "detail": (a.get("findings") or [{}])[0].get("detail", "")}
                                     for a in analyses if a.get("verdict") != "propre"][:30]}
    events = journal.read(since, until)
    data["alerts"] = [e for e in events if e.get("kind") == "alerte"]
    data["usb"] = [e for e in events if e.get("kind") == "usb"]
    data["updates"] = [e for e in events if e.get("kind") == "logiciel"]
    data["blocks"] = [e for e in events if e.get("kind") == "blocage"]
    data["defender_blocked"] = [e for e in events if e.get("kind") == "defender_bloque"]
    bilans = [e for e in events if e.get("kind") == "bilan" and e.get("total")]
    data["bilan_history"] = {"min": min((e["ok"], e["total"]) for e in bilans) if bilans else None,
                             "count": len(bilans)}
    try:
        from . import posture
        rep = posture.last_report()
        data["posture"] = None if rep is None else {
            "score": rep.score, "windows": rep.windows, "date": rep.date,
            "issues": [c.to_dict() for c in rep.checks if c.status in (posture.WARN, posture.BAD)]}
    except Exception:
        data["posture"] = None
    try:
        from . import quarantine
        data["quarantine"] = [{"name": i.name, "reason": i.reason, "date": i.date}
                              for i in quarantine.list_items() if since <= _parse_dt(i.date) < until]
    except Exception:
        data["quarantine"] = []
    try:
        from . import network_watch
        base = network_watch.load()
        data["network_learning"] = network_watch.learning(base)
        data["network_new"] = [p for p in network_watch.programs() if since <= float(p.get("first", 0)) < until]
    except Exception:
        data["network_learning"], data["network_new"] = False, []
    try:
        from . import software
        last = software.load_last()
        data["software_pending"] = [] if last is None else [
            {"name": k.name, "version": k.version, "available": k.available} for k in last[0]]
    except Exception:
        data["software_pending"] = []
    try:
        from . import threat_intel
        data["threat_ips"] = len(threat_intel.load_ips().get("ips") or {})
    except Exception:
        data["threat_ips"] = 0
    try:
        from . import config
        data["has_key"] = bool(config.load().get("malwarebazaar_auth_key"))
    except Exception:
        data["has_key"] = True
    try:
        from . import backup, config as _c
        st = backup.load_state()
        data["backup"] = {"configured": bool(_c.load().get("backup_repo_id")), "last": st.get("last"),
                          "files": st.get("files", 0), "size": st.get("size", 0), "errors": st.get("errors", 0),
                          "runs": [e for e in events if e.get("kind") == "sauvegarde"]}
    except Exception:
        data["backup"] = None
    _refresh_software_check(data)
    data["advice"] = advice(data)
    return data


def _refresh_software_check(data: dict) -> None:
    """Le bilan date parfois de quelques heures : on met le point « Logiciels à jour » au niveau de la
    liste la plus récente, pour que le rapport ne se contredise pas."""
    post = data.get("posture")
    if not post:
        return
    from . import posture
    pend = data.get("software_pending") or []
    c = posture._software({"software": {"count": len(pend), "names": [p["name"] for p in pend][:5]}})
    issues = [i for i in post["issues"] if i.get("id") != "software"]
    was_issue = len(issues) != len(post["issues"])
    if c.status in (posture.WARN, posture.BAD):
        issues.insert(0, c.to_dict())
    ok, total = post["score"]
    if was_issue and c.status == posture.OK:
        ok += 1
    elif not was_issue and c.status != posture.OK:
        ok -= 1
    post["issues"], post["score"] = issues, (ok, total)


def advice(d: dict) -> list[str]:
    tips = []
    for c in (d.get("posture") or {}).get("issues", []):
        if c.get("id") == "software" and d.get("software_pending"):
            continue                     # déjà dit plus bas, avec le chemin pour le faire
        tips.append(f"<b>{_e(c['title'])}</b> : {_e(c['detail'])}")
    n = len(d.get("software_pending") or [])
    if n:
        tips.append(f"<b>{n} logiciel{'s' if n > 1 else ''} à mettre à jour</b> : Réglages → Logiciels → "
                    "« Tout mettre à jour ».")
    if d.get("analyses", {}).get("malveillant") and not d.get("quarantine"):
        tips.append("<b>Des fichiers dangereux ont été trouvés</b> : vérifiez qu'ils ont bien été isolés "
                    "(Réglages → Quarantaine) ou supprimés.")
    bk = d.get("backup")
    if bk is not None:
        if not bk.get("configured"):
            tips.append("<b>Aucune sauvegarde</b> : un rançongiciel ou une panne de disque ferait tout perdre. "
                        "Réglages → Sauvegarde → « Choisir le disque… » (un disque USB externe suffit).")
        elif not bk.get("last") or time.time() - bk["last"] > 7 * 86400:
            days = int((time.time() - bk["last"]) / 86400) if bk.get("last") else None
            tips.append(f"<b>Sauvegarde trop ancienne</b> : {'aucune sauvegarde encore' if days is None else f'la dernière date de {days} jours'}"
                        ". Branchez le disque de sauvegarde : elle démarre toute seule.")
    if not d.get("has_key", True):
        tips.append("<b>Clé abuse.ch manquante</b> : sans elle, ni les empreintes, ni les liens, ni les serveurs "
                    "malveillants ne sont vérifiés. Réglages → Saint-Lambert → « Obtenir une clé gratuite ».")
    return tips


def headline(d: dict) -> tuple[str, str]:
    """(texte, couleur) du bandeau."""
    bad_alerts = sum(1 for a in d["alerts"] if a.get("verdict") == "malveillant" or a.get("reason") == "bad_ip"
                     or a.get("executed") or a.get("defender_kind") in ("exclusion", "protection_off", "detection",
                                                                          "tamper_blocked"))
    if bad_alerts or d["analyses"]["malveillant"]:
        return "Semaine agitée : des menaces ont été détectées", "#cf222e"
    if d["alerts"] or d["advice"]:
        n = len(d["advice"])
        return (f"Semaine calme, {n} point{'s' if n > 1 else ''} à regarder" if n else
                "Semaine calme, quelques alertes traitées"), "#bf8700"
    return "Semaine calme : rien à signaler", "#2da44e"


# ================================================================ rendu HTML
def _fmt_ts(ts: float, with_time: bool = True) -> str:
    return time.strftime("%d/%m/%Y %H:%M" if with_time else "%d/%m/%Y", time.localtime(ts))


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _table(headers: list[str], rows: list[list[str]], empty: str) -> str:
    if not rows:
        return f'<p class="empty">{_e(empty)}</p>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


CSS = """
:root{--red:#c8102e;--yellow:#f2c200;--ink:#1f2328;--muted:#656d76;--line:#d8dee4;--bg:#f4f5f7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
.page{max-width:920px;margin:0 auto;padding:32px 24px 48px}
header{display:flex;align-items:center;gap:14px;border-bottom:4px solid var(--red);padding-bottom:14px}
header .bar{width:8px;height:46px;background:var(--red);box-shadow:8px 0 0 var(--yellow)}
header h1{margin:0 0 0 10px;font-size:24px}header .sub{color:var(--muted);font-size:13px;margin-left:10px}
.banner{margin:22px 0;padding:16px 20px;border-radius:8px;color:#fff;font-size:19px;font-weight:600}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:8px}
.kpi{background:#fff;border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.kpi b{display:block;font-size:26px;line-height:1.2}.kpi span{color:var(--muted);font-size:12.5px}
section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:6px 20px 14px;margin-top:16px}
h2{font-size:16px;margin:14px 0 8px}p.empty{color:var(--muted);margin:4px 0 8px}
table{width:100%;border-collapse:collapse;font-size:13.5px}th{text-align:left;color:var(--muted);font-weight:600;
border-bottom:1px solid var(--line);padding:6px 8px}td{padding:6px 8px;border-bottom:1px solid #eef1f4;vertical-align:top}
.ok{color:#2da44e;font-weight:600}.warn{color:#bf8700;font-weight:600}.bad{color:#cf222e;font-weight:600}
ul.advice{margin:6px 0 4px;padding-left:20px}ul.advice li{margin:4px 0}
footer{color:var(--muted);font-size:12px;margin-top:22px;text-align:center}
@media print{body{background:#fff}section,.kpi{break-inside:avoid}}
"""


def render_html(d: dict) -> str:
    title, color = headline(d)
    since, until = d["since"], d["until"]
    period = f"du {_fmt_ts(since, False)} au {_fmt_ts(until - 1, False)}"
    post = d.get("posture")
    score = f"{post['score'][0]} / {post['score'][1]}" if post else "—"
    kpis = [(score, "points de sécurité au vert"), (d["analyses"]["total"], "fichiers analysés"),
            (len(d["alerts"]), "alertes"), (len(d["usb"]), "clés USB vérifiées"),
            (len(d["software_pending"]), "logiciels à mettre à jour")]
    kpi_html = "".join(f'<div class="kpi"><b>{_e(v)}</b><span>{_e(l)}</span></div>' for v, l in kpis)

    parts = []
    if d["advice"]:
        parts.append("<section><h2>À faire</h2><ul class='advice'>" +
                     "".join(f"<li>{t}</li>" for t in d["advice"]) + "</ul></section>")

    # Bilan
    hist = d.get("bilan_history") or {}
    low = hist.get("min")
    trend = (f"Point le plus bas de la semaine : {low[0]} sur {low[1]}." if low and post and tuple(low) != tuple(post["score"])
             else "Stable toute la semaine." if low else "")
    issues = post["issues"] if post else []
    rows = [[f'<span class="{"bad" if c["status"] == "bad" else "warn"}">{"À corriger" if c["status"] == "bad" else "À améliorer"}</span>',
             _e(c["title"]), _e(c["detail"])] for c in issues]
    parts.append(f"<section><h2>Bilan de sécurité : {score}</h2>"
                 f"<p class='empty'>{_e(post['windows']) + ' · ' if post else ''}{_e(trend)}</p>"
                 + _table(["État", "Point", "Détail"], rows, "Tous les points sont au vert.") + "</section>")

    # Sauvegarde
    bk = d.get("backup")
    if bk is not None:
        if not bk.get("configured"):
            note = "<span class='warn'>Pas encore configurée.</span>"
        elif not bk.get("last"):
            note = "<span class='warn'>Disque choisi, aucune sauvegarde encore.</span>"
        else:
            from .backup import human_size
            age = (time.time() - bk["last"]) / 86400
            cls = "ok" if age <= 7 else "warn" if age <= 14 else "bad"
            note = (f"<span class='{cls}'>Dernière sauvegarde le {_e(_fmt_ts(bk['last']))}</span> · "
                    f"{bk.get('files', 0)} fichiers, {_e(human_size(bk.get('size', 0)))}")
        rows = [[_e(_fmt_ts(r["t"])), _e(r.get("files", "")), _e(r.get("new_files", "")),
                 '<span class="ok">complète</span>' if not r.get("errors") else
                 f'<span class="warn">{_e(r["errors"])} fichier(s) non sauvegardé(s)</span>'] for r in bk.get("runs", [])]
        parts.append(f"<section><h2>Sauvegarde</h2><p class='empty'>{note}</p>"
                     + (_table(["Date", "Fichiers", "Nouveaux ou modifiés", "Résultat"], rows, "") if rows else "")
                     + "</section>")

    # Alertes
    by_kind = Counter(ALERT_KINDS.get(a.get("alert_kind"), a.get("alert_kind", "")) for a in d["alerts"])
    summary = ", ".join(f"{k} : {v}" for k, v in by_kind.most_common())
    nb = len(d.get("defender_blocked") or [])
    if nb:
        summary = (summary + " · " if summary else "") + f"Defender a bloqué {nb} action(s) suspecte(s)"
    rows = [[_e(_fmt_ts(a["t"])), _e(ALERT_KINDS.get(a.get("alert_kind"), "")), _e(a.get("title", "")),
             _e(a.get("message", "").split("\n")[0][:160])] for a in d["alerts"][-40:]]
    parts.append(f"<section><h2>Alertes ({len(d['alerts'])})</h2>" + (f"<p class='empty'>{_e(summary)}</p>" if summary else "")
                 + _table(["Date", "Type", "Alerte", "Détail"], rows, "Aucune alerte cette semaine.") + "</section>")

    # Fichiers
    a = d["analyses"]
    rows = [[_e(p["date"]), f'<span class="{"bad" if p["verdict"] == "malveillant" else "warn"}">{_e(p["verdict"])}</span>',
             _e(p["name"]), _e(p["detail"])] for p in a["problems"]]
    q = d.get("quarantine") or []
    parts.append(f"<section><h2>Fichiers analysés ({a['total']})</h2>"
                 f"<p class='empty'>{a['propre']} sans danger · {a['suspect']} suspect(s) · {a['malveillant']} dangereux"
                 f" · {len(q)} mis en quarantaine</p>"
                 + (_table(["Date", "Verdict", "Fichier", "Raison"], rows, "") if rows else "") + "</section>")

    # Clés USB
    rows = [[_e(_fmt_ts(u["t"])), _e(u.get("title", "")), _e(u.get("files", "")),
             '<span class="ok">rien à signaler</span>' if not u.get("problems") else
             f'<span class="bad">{_e(u["problems"])} problème(s)</span>'] for u in d["usb"]]
    parts.append("<section><h2>Clés USB et disques externes</h2>"
                 + _table(["Date", "Lecteur", "Fichiers", "Résultat"], rows, "Aucune clé USB branchée cette semaine.")
                 + "</section>")

    # Réseau
    rows = [[_e(PureWindowsPath(p.get("path", "")).name), _e(p.get("publisher") or "—"),
             '<span class="bad">bloqué</span>' if p.get("blocked") else '<span class="warn">signalé</span>'
             if p.get("alerted") else "signé" if p.get("signed") else "noté", _e(_fmt_ts(float(p.get("first", 0))))]
            for p in d["network_new"][:40]]
    net_note = ("Apprentissage en cours : les programmes habituels sont notés sans alerte. " if d.get("network_learning") else "") + \
        f"{d.get('threat_ips', 0)} serveurs malveillants connus surveillés."
    bad_ip = [x for x in d["alerts"] if x.get("reason") == "bad_ip"]
    if bad_ip:
        net_note += f" <span class='bad'>{len(bad_ip)} connexion(s) vers un serveur malveillant.</span>"
    parts.append(f"<section><h2>Réseau : nouveaux programmes connectés ({len(d['network_new'])})</h2>"
                 f"<p class='empty'>{net_note}</p>"
                 + _table(["Programme", "Éditeur", "État", "Première connexion"], rows, "Aucun nouveau programme.")
                 + "</section>")

    # Logiciels
    rows = [[_e(s["name"]), _e(s["version"]), _e(s["available"])] for s in d["software_pending"]]
    done = [u for u in d["updates"] if u.get("ok")]
    parts.append(f"<section><h2>Logiciels</h2><p class='empty'>{len(done)} mise(s) à jour installée(s) cette semaine"
                 + (" : " + _e(", ".join(u.get("title", "") for u in done[:8])) if done else "") + ".</p>"
                 + _table(["Logiciel à mettre à jour", "Installée", "Disponible"], rows,
                          "Tous les logiciels suivis par winget sont à jour.") + "</section>")

    return (f"<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{APP_NAME} — rapport {period}</title><style>{CSS}</style></head><body><div class='page'>"
            f"<header><div class='bar'></div><div><h1>{APP_NAME} — rapport de la semaine</h1>"
            f"<div class='sub'>{_e(period)}</div></div></header>"
            f"<div class='banner' style='background:{color}'>{_e(title)}</div><div class='kpis'>{kpi_html}</div>"
            + "".join(parts) +
            f"<footer>Généré le {_fmt_ts(time.time())} par {APP_NAME} {__version__} · données restées sur ce PC</footer>"
            "</div></body></html>")


# ================================================================ génération
def generate(days: int = 7, until: float | None = None, open_it: bool = False) -> Path:
    until = until or time.time()
    since = until - days * 86400
    journal.trim()
    from . import logs
    logs.trim_reports()
    d = collect(since, until)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    for old in sorted(REPORTS_DIR.glob("rapport-*.html"))[:-51]:      # un an de rapports suffit
        old.unlink(missing_ok=True)
    path = REPORTS_DIR / f"rapport-{time.strftime('%Y-%m-%d', time.localtime(until))}.html"
    path.write_text(render_html(d), encoding="utf-8")
    mark_generated(until)
    if open_it and IS_WINDOWS:
        os.startfile(str(path))  # type: ignore[attr-defined]
    return path


def summary_line(path: Path) -> str:
    return f"Rapport de la semaine prêt : {path.name}"
