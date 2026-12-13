"""Utilitaires : normalisation des noms, parsing CPE, HTTP poli."""
import json
import re
import unicodedata
import time
from datetime import datetime, timezone

import httpx

from . import config

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalize(value):
    """Nom de vendor/produit comparable : minuscules, alnum, separateur unique.

    Les accents sont replies avant la normalisation (`Société Générale` ->
    `societe_generale`) : un vendor accentue ne doit pas devenir une chaine vide.
    """
    if value is None:
        return ""
    text = str(value).strip().lower()
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = text.replace("&", " and ")
    text = _NON_ALNUM.sub("_", text).strip("_")
    return text


def tokens(value):
    return [t for t in normalize(value).split("_") if t]


def parse_cpe(cpe):
    """cpe:2.3:a:vendor:product:... -> (part, vendor, product) ou None."""
    if not cpe or not cpe.startswith("cpe:2.3:"):
        return None
    parts = cpe.split(":")
    if len(parts) < 5:
        return None
    return parts[2], parts[3], parts[4]


def today_iso():
    """Date du jour en ISO, pour les horodatages d'export et de test."""
    return datetime.now(timezone.utc).date().isoformat()


def now_utc():
    return datetime.now(timezone.utc)


def iso(dt):
    if dt is None:
        return None
    if isinstance(dt, str):
        return dt
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_dt(value):
    """Accepte 2026-12-07T09:57:03.752Z, 2026-12-07T09:57:51.113 ou 2026-12-07."""
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def age_hours(published_iso, now=None):
    published = parse_dt(published_iso)
    if published is None:
        return None
    ref = now or now_utc()
    return (ref - published).total_seconds() / 3600.0


def http_get(url, timeout=60, retries=3, headers=None):
    hdrs = {"User-Agent": config.USER_AGENT}
    if headers:
        hdrs.update(headers)
    last = None
    for attempt in range(retries):
        try:
            resp = httpx.get(url, timeout=timeout, headers=hdrs, follow_redirects=True)
            if resp.status_code == 200:
                return resp
            last = "HTTP %s" % resp.status_code
            if resp.status_code in (403, 404):
                break
        except Exception as exc:  # noqa: BLE001
            last = repr(exc)
        time.sleep(1.5 * (attempt + 1))
    raise RuntimeError("GET %s a echoue : %s" % (url, last))


def http_get_json(url, **kwargs):
    return json.loads(http_get(url, **kwargs).text)


def nvd_headers():
    if config.NVD_API_KEY:
        return {"apiKey": config.NVD_API_KEY}
    return {}


def cve5_sleep():
    """CVE Services (MITRE) : pas de quota dur, on reste poli (5 req/s max)."""
    time.sleep(0.25)


def nvd_sleep():
    """Sans cle : 5 req/30 s -> 6.5 s entre requetes. Avec cle : 0.6 s (50/30 s)."""
    time.sleep(0.7 if config.NVD_API_KEY else config.NVD_SLEEP_WITHOUT_KEY)
