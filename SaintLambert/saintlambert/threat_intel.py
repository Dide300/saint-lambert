"""Renseignement sur les menaces (abuse.ch, Suisse) : liens malveillants et serveurs de contrôle.

- URLhaus : liens qui distribuent des logiciels malveillants (vérification d'un lien, et de l'adresse
  d'origine de chaque téléchargement). Seul le lien est envoyé.
- ThreatFox : adresses IP de serveurs de contrôle (C2) des 7 derniers jours, téléchargées toutes les 6 h
  et comparées EN LOCAL aux connexions du PC (rien n'est envoyé).
- Feodo Tracker : liste libre de serveurs de contrôle de botnets, en complément.
URLhaus et ThreatFox utilisent la même clé Auth-Key que MalwareBazaar.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import requests

from .config import APP_DIR, FileLock, read_json, write_json

URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST = "https://urlhaus-api.abuse.ch/v1/host/"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
FEODO_LIST = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
UA = {"User-Agent": "SaintLambert/1.7"}

IPS_FILE = APP_DIR / "threat_ips.json"
URL_CACHE_FILE = APP_DIR / "cache_urlhaus.json"
URL_CLEAN_TTL = 24 * 3600
REFRESH_EVERY = 6 * 3600


@dataclass
class UrlVerdict:
    status: str            # "malveillant", "suspect" (site signalé), "inconnu", "erreur", "désactivé"
    detail: str = ""
    reference: str = ""

    @property
    def is_bad(self) -> bool:
        return self.status == "malveillant"


# ================================================================ URLhaus
def normalize_url(url: str) -> str:
    url = url.strip()
    if url and not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I):
        url = "http://" + url
    return url


def host_of(url: str) -> str:
    try:
        return (urlsplit(normalize_url(url)).hostname or "").lower()
    except ValueError:
        return ""


def _post(endpoint: str, data: dict, key: str, timeout: int = 15) -> dict:
    r = requests.post(endpoint, data=data, headers={"Auth-Key": key, **UA}, timeout=timeout)
    if r.status_code in (401, 403):
        raise PermissionError("Clé Auth-Key refusée par abuse.ch")
    r.raise_for_status()
    return r.json()


def interpret_url_reply(js: dict) -> UrlVerdict | None:
    """Réponse URLhaus /url/ → verdict (None = pas de résultat pour ce lien précis)."""
    qs = js.get("query_status", "")
    if qs == "ok":
        threat = (js.get("threat") or "malware_download").replace("_", " ")
        tags = ", ".join(js.get("tags") or [])
        state = {"online": "toujours en ligne", "offline": "hors ligne"}.get(js.get("url_status", ""), "")
        detail = f"Lien connu d'URLhaus ({threat}{', ' + tags if tags else ''})" + (f", {state}" if state else "")
        return UrlVerdict("malveillant", detail, js.get("urlhaus_reference", ""))
    if qs in ("no_results", "invalid_url"):
        return None
    raise RuntimeError(f"Réponse URLhaus : {qs or 'inattendue'}")


def interpret_host_reply(js: dict) -> UrlVerdict | None:
    qs = js.get("query_status", "")
    if qs == "ok":
        urls = js.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        n = int(js.get("url_count") or len(urls))
        if online == 0 and n and all(u.get("url_status") == "offline" for u in urls):
            return UrlVerdict("inconnu", f"Ce lien est inconnu ; le site a été signalé par le passé ({n} lien(s) "
                                         "malveillant(s), tous hors ligne)", js.get("urlhaus_reference", ""))
        return UrlVerdict("suspect", f"Ce lien précis est inconnu, mais le site a hébergé {n} lien(s) malveillant(s) "
                                     f"({online} encore en ligne). Prudence. Les grandes plateformes (GitHub, Discord, "
                                     "Dropbox…) y figurent souvent car des pirates s'en servent aussi.",
                          js.get("urlhaus_reference", ""))
    if qs in ("no_results", "invalid_host"):
        return None
    raise RuntimeError(f"Réponse URLhaus : {qs or 'inattendue'}")


def _cache_get(url: str) -> UrlVerdict | None:
    d = (read_json(URL_CACHE_FILE, {}) or {}).get(url)
    if not d:
        return None
    if d["status"] != "malveillant" and time.time() - d.get("t", 0) > URL_CLEAN_TTL:
        return None
    return UrlVerdict(d["status"], d.get("detail", ""), d.get("ref", ""))


def _cache_put(url: str, v: UrlVerdict) -> None:
    with FileLock("urlhaus"):
        c = read_json(URL_CACHE_FILE, {}) or {}
        if len(c) > 5000:     # on garde les plus récents
            c = dict(sorted(c.items(), key=lambda kv: kv[1].get("t", 0))[-3000:])
        c[url] = {"status": v.status, "detail": v.detail, "ref": v.reference, "t": time.time()}
        write_json(URL_CACHE_FILE, c)


def check_url(url: str, key: str, use_cache: bool = True, host_fallback: bool = True) -> UrlVerdict:
    """Le lien lui-même, puis (option) son site. Seul le lien quitte la machine.
    Pour les téléchargements, seul le lien exact compte (host_fallback=False) : les grandes plateformes
    (GitHub, Discord…) hébergent aussi des liens malveillants, le site seul ne prouve rien."""
    url = normalize_url(url)
    host = host_of(url)
    if not host or " " in url or not re.fullmatch(r"[a-z0-9._\-:\[\]]+", host) or ("." not in host and ":" not in host):
        return UrlVerdict("erreur", "Adresse invalide")
    ckey = url if host_fallback else "exact|" + url
    if use_cache and (c := _cache_get(ckey)):
        return c
    if not key:
        return UrlVerdict("désactivé", "Clé Auth-Key abuse.ch manquante (page Saint-Lambert)")
    try:
        v = interpret_url_reply(_post(URLHAUS_URL, {"url": url}, key))
        if v is None and host_fallback:
            v = interpret_host_reply(_post(URLHAUS_HOST, {"host": host_of(url)}, key))
        if v is None:
            v = UrlVerdict("inconnu", "Inconnu d'URLhaus : aucun signalement pour ce lien"
                           + (" ni pour ce site" if host_fallback else ""))
    except (requests.RequestException, ValueError, RuntimeError, PermissionError) as e:
        return UrlVerdict("erreur", str(e))
    if use_cache:
        _cache_put(ckey, v)
    return v


# ================================================================ adresses IP de serveurs de contrôle
def parse_feodo(text: str) -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            ip = line.split(",")[0].strip()
            if _is_ip(ip):
                out[ip] = {"malware": "botnet (Feodo Tracker)", "source": "Feodo Tracker"}
    return out


def parse_threatfox(js: dict) -> dict[str, dict]:
    out = {}
    data = js.get("data")
    for ioc in data if isinstance(data, list) else []:
        if ioc.get("ioc_type") not in ("ip:port", "ip"):
            continue
        ip = str(ioc.get("ioc", "")).rsplit(":", 1)[0].strip("[]") if ioc.get("ioc_type") == "ip:port" \
            else str(ioc.get("ioc", ""))
        if _is_ip(ip) and not is_shared(ip) and int(ioc.get("confidence_level") or 0) >= 50:
            out[ip] = {"malware": ioc.get("malware_printable") or ioc.get("malware") or "logiciel malveillant",
                       "source": "ThreatFox", "threat": ioc.get("threat_type", "")}
    return out


# Adresses partagées par des milliers de sites (hébergeurs et réseaux de diffusion) : une IP de ce type
# apparaît dans les listes dès qu'UN site malveillant y est hébergé, alors que le PC visitait un site
# normal. Elles sont ignorées pour éviter les fausses alertes (le filtrage par nom de site reste
# assuré par DNS4EU et URLhaus).
SHARED_RANGES = [ipaddress.ip_network(n) for n in (
    # Vercel
    "76.76.21.0/24", "66.33.60.0/24", "216.198.79.0/24", "64.29.17.0/24", "216.150.1.0/24", "216.150.16.0/24",
    "198.169.1.0/24", "198.169.2.0/24", "64.239.109.0/24", "64.239.123.0/24",
    # Cloudflare
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
    # Fastly, GitHub Pages, Netlify
    "151.101.0.0/16", "2a04:4e40::/32", "185.199.108.0/22", "2606:50c0::/32", "75.2.60.5/32", "99.83.231.61/32",
)]


def is_shared(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in SHARED_RANGES if n.version == a.version)


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def load_ips() -> dict:
    return read_json(IPS_FILE, {}) or {}


def refresh_due() -> bool:
    return time.time() - float(load_ips().get("date", 0)) > REFRESH_EVERY


def refresh_ips(key: str) -> str:
    """Télécharge les listes. Retourne un résumé pour le journal."""
    ips: dict[str, dict] = {}
    notes = []
    try:
        r = requests.get(FEODO_LIST, headers=UA, timeout=30)
        r.raise_for_status()
        f = parse_feodo(r.text)
        ips.update(f)
        notes.append(f"Feodo {len(f)}")
    except requests.RequestException as e:
        notes.append(f"Feodo indisponible ({e.__class__.__name__})")
    if key:
        try:
            r = requests.post(THREATFOX_API, data=json.dumps({"query": "get_iocs", "days": 7}),
                              headers={"Auth-Key": key, **UA}, timeout=60)
            if r.status_code in (401, 403):
                raise PermissionError("clé refusée")
            r.raise_for_status()
            t = parse_threatfox(r.json())
            ips.update(t)
            notes.append(f"ThreatFox {len(t)}")
        except (requests.RequestException, ValueError, PermissionError) as e:
            notes.append(f"ThreatFox indisponible ({e})")
    else:
        notes.append("ThreatFox : clé abuse.ch manquante")
    if ips or not load_ips().get("ips"):
        write_json(IPS_FILE, {"date": time.time(), "ips": ips, "notes": notes})
    return f"Listes de serveurs malveillants : {len(ips)} adresses ({', '.join(notes)})"


def lookup_ip(ip: str, table: dict | None = None) -> dict | None:
    if is_shared(ip):
        return None
    return ((table if table is not None else load_ips()).get("ips") or {}).get(ip)
