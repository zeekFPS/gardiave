"""Collecte incrementale : flux NVD "recent" et avis GitHub.

Le feed annuel sert a batir le catalogue une fois ; le feed "recent" porte les
8 516 dernieres CVE (mesure du 2026-12-13, 3 Mo compresses) et suffit a un
cycle horaire sans toucher au quota de l'API NVD.

Les avis GitHub (GHSA) couvrent les dependances npm/PyPI/Maven mieux que le
CPE : un avis porte l'ecosysteme et la plage de versions.
"""
from __future__ import annotations

import gzip
import json
import logging
from pathlib import Path

import httpx

from . import config, db, ingest, util

log = logging.getLogger(__name__)


def fetch_recent(dest: Path | None = None) -> Path:
    """Telecharge le feed NVD recent et retourne le chemin local."""
    dest = dest or (config.RAW_DIR / "nvdcve-recent.json.gz")
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp = httpx.get(config.NVD_RECENT_URL, timeout=180, follow_redirects=True,
                     headers={"User-Agent": config.USER_AGENT})
    resp.raise_for_status()
    dest.write_bytes(resp.content)
    log.info("feed recent : %s octets", len(resp.content))
    return dest


def ingest_recent(con, path: Path | None = None) -> int:
    """Charge le feed recent dans la base (upsert idempotent)."""
    path = path or (config.RAW_DIR / "nvdcve-recent.json.gz")
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    count = 0
    for wrapper in payload.get("vulnerabilities", []):
        cve_obj = wrapper.get("cve", {})
        cve_id = cve_obj.get("id")
        if not cve_id or cve_obj.get("vulnStatus") == "Rejected":
            continue
        score, version, severity = ingest._pick_cvss(cve_obj.get("metrics"))
        descriptions = {d.get("lang"): d.get("value")
                        for d in cve_obj.get("descriptions", []) or []}
        db.upsert_cve(con, {
            "id": cve_id, "title": None, "description": descriptions.get("en"),
            "published": cve_obj.get("published"),
            "last_modified": cve_obj.get("lastModified"),
            "cvss": score, "cvss_version": version, "severity": severity,
            "epss": None, "epss_date": None, "kev": 0, "kev_date": None,
            "kev_ransomware": None, "vendor_cna": 0,
            "has_versions": 1 if ingest._has_versions_nvd(cve_obj) else 0,
            "affected_json": None, "enriched": 0,
        })
        products = ingest._nvd_products(cve_obj) + ingest._nvd_affected_products(cve_obj)
        db.add_products(con, cve_id, products, "nvd")
        count += 1
    con.commit()
    return count


def fetch_github_advisories(since: str | None = None, ecosystem: str | None = None) -> list[dict]:
    """Avis GitHub (GHSA). Sans jeton : 60 requetes/heure, suffisant pour un cycle.

    `since` est au format ISO 8601 : on ne recupere que ce qui a bouge.
    """
    params = {"per_page": 100}
    if ecosystem:
        params["ecosystem"] = ecosystem
    if since:
        params["published"] = since
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": config.USER_AGENT}
    if config.GITHUB_TOKEN:
        headers["Authorization"] = "Bearer %s" % config.GITHUB_TOKEN
    try:
        resp = httpx.get(config.GH_ADVISORIES_URL, params=params, headers=headers,
                         timeout=60, follow_redirects=True)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        log.warning("avis GitHub en echec : %r", exc)
        return []
