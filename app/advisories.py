"""Avis editeurs : les bulletins qui ne sont pas encore des CVE.

Le cas qui a lance le projet, la faille TeamViewer, venait d'un bulletin
editeur (TV-2026-1017). Beaucoup de correctifs sortent la avant qu'un CVE soit
attribue ; sans ce flux, l'outil arrive une semaine en retard sur le cas meme
qu'il est cense couvrir.

On lit des flux RSS/Atom generiques (aucune API proprietaire) et on filtre les
entrees qui parlent de securite.
"""
from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET

import httpx

from . import config, db, util

log = logging.getLogger(__name__)

# Editeurs dont on suit le flux de securite. `match` filtre les entrees qui nous
# interessent : un flux generaliste (blog) publie aussi des articles produit.
#
# URLs verifiees le 2026-12-14 : les flux historiques de php.net
# (`/security.rss`) et d'Apache (`security_announcements.rss`) renvoient 404.
# Ceux-ci repondent et sont de vrais flux de securite.
FEEDS = [
    {"source": "cert-fr", "url": "https://www.cert.ssi.gouv.fr/avis/feed/",
     "match": ()},
    {"source": "cert-fr-alerte", "url": "https://www.cert.ssi.gouv.fr/alerte/feed/",
     "match": ()},
    {"source": "oss-sec", "url": "https://seclists.org/rss/oss-sec.rss",
     "match": ()},
    {"source": "debian", "url": "https://www.debian.org/security/dsa-long",
     "match": ("cve", "vulnerab", "security")},
    {"source": "ubuntu", "url": "https://ubuntu.com/security/notices/rss.xml",
     "match": ("cve", "usn", "vulnerab")},
    {"source": "redhat", "url": "https://www.redhat.com/en/rss/blog/channel/security",
     "match": ("cve", "vulnerab", "security")},
    {"source": "wordpress", "url": "https://wordpress.org/news/category/security/feed/",
     "match": ("vulnerab", "security", "plugin", "core")},
    {"source": "python", "url": "https://blog.python.org/feeds/posts/default",
     "match": ("cve", "security", "vulnerab")},
]

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_TAGS = {"title": "{http://www.w3.org/2005/Atom}title", "link": "{http://www.w3.org/2005/Atom}link"}
# Namespaces courants dans les flux podcast/Atom mal formes.
NS = {"atom": "http://www.w3.org/2005/Atom", "content": "http://purl.org/rss/1.0/modules/content/"}


def _text(node, tag):
    """Texte d'un enfant, en ignorant le namespace (RSS 1.0, Atom, RDF)."""
    for child in node:
        if child.tag.rsplit("}", 1)[-1] == tag:
            return (child.text or "").strip() if child.text else ""
    return ""


def parse_feed(xml_text: str, match: tuple[str, ...] = ()) -> list[dict]:
    """Parse un flux RSS ou Atom et retourne les entrees interessantes."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        log.warning("flux illisible : %s", exc)
        return []

    entries = []
    for item in root.iter():
        # RSS 1.0/2.0 et RDF qualifient `item` par un namespace : on compare sur
        # le nom local, sinon un flux RSS 1.0 (Debian) sort zero entree.
        local = item.tag.rsplit("}", 1)[-1]
        if local not in ("item", "entry"):
            continue
        title = _text(item, "title")
        link = _text(item, "link")
        if not link:
            for child in item:
                if child.tag.endswith("link") and child.get("href"):
                    link = child.get("href")
                    break
        published = (_text(item, "pubDate") or _text(item, "published")
                     or _text(item, "updated") or _text(item, "date"))
        summary = _text(item, "description") or _text(item, "summary")
        summary = re.sub(r"<[^>]+>", "", summary)[:400]
        blob = ("%s %s" % (title, summary)).lower()
        if match and not any(k in blob for k in match):
            continue
        cve_ids = CVE_RE.findall("%s %s" % (title, summary))
        entries.append({
            "title": title, "url": link, "published": published,
            "summary": summary, "cves": [c.upper() for c in cve_ids],
        })
    return entries


def fetch_feed(url: str, match: tuple[str, ...] = ()) -> list[dict]:
    try:
        resp = httpx.get(url, timeout=30, follow_redirects=True,
                         headers={"User-Agent": config.USER_AGENT})
        resp.raise_for_status()
        return parse_feed(resp.text, match)
    except Exception as exc:  # noqa: BLE001
        log.warning("flux %s en echec : %r", url, exc)
        return []


def store(con, source: str, entries: list[dict]) -> int:
    """Upsert des avis. L'identifiant est (source, url) : stable dans le temps."""
    now = util.iso(util.now_utc())
    count = 0
    for entry in entries:
        key = "%s:%s" % (source, entry["url"] or entry["title"])
        con.execute(
            "INSERT INTO advisories (id, source, vendor, title, url, published, severity, "
            "summary, fetched_at) VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET title=excluded.title, summary=excluded.summary, "
            "fetched_at=excluded.fetched_at",
            (key, source, source, entry["title"], entry["url"], entry["published"],
             None, entry["summary"], now))
        count += 1
    con.commit()
    return count


def refresh_all(con, feeds=None) -> dict:
    """Rafraichit tous les flux et retourne le compte par editeur."""
    totals = {}
    for feed in (feeds or FEEDS):
        entries = fetch_feed(feed["url"], tuple(feed.get("match") or ()))
        totals[feed["source"]] = store(con, feed["source"], entries)
    return totals


def recent(con, limit: int = 50) -> list[dict]:
    rows = con.execute(
        "SELECT * FROM advisories ORDER BY COALESCE(published,'') DESC, id LIMIT ?",
        (limit,)).fetchall()
    return [dict(row) for row in rows]
