"""Selection des CVE qui touchent une techno surveillee, scoring, alerte idempotente."""
import json
import logging
import sys
from datetime import datetime, timezone

from . import config, db, ingest, scoring, util

log = logging.getLogger(__name__)


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def resolve_technos(con, names):
    """Traduit des noms libres (teamviewer, php, apache:http_server) en entrees de veille.

    Regles :
      - "vendor" seul          -> tout le vendor (product_n = "*"), c est l option A.
      - "vendor:product"       -> couple exact.
      - nom de produit unique  -> ce couple.
    """
    resolved = []
    for raw in names:
        raw = (raw or "").strip()
        if not raw:
            continue
        if ":" in raw:
            vendor, _, product = raw.partition(":")
            resolved.append({"label": raw, "vendor_n": util.normalize(vendor),
                             "product_n": util.normalize(product)})
            continue
        key = util.normalize(raw)
        vendors = con.execute("SELECT COUNT(*) FROM technos WHERE vendor_n=?", (key,)).fetchone()[0]
        if vendors:
            resolved.append({"label": raw, "vendor_n": key, "product_n": "*"})
            continue
        products = con.execute("SELECT vendor_n, product_n FROM technos WHERE product_n=?", (key,)).fetchall()
        if len(products) == 1:
            resolved.append({"label": raw, "vendor_n": products[0]["vendor_n"],
                             "product_n": products[0]["product_n"]})
            continue
        resolved.append({"label": raw, "vendor_n": None, "product_n": key, "unresolved": True})
    return resolved


def _compact(value):
    """Cle de rapprochement : minuscules, alnum, sans separateur.

    `frankenphp`, `franken_php` et `FrankenPHP` donnent la meme cle. Le CPE
    ecrit `vendor=php, product=frankenphp`, la CVE v5 `vendor=FrankenPHP` :
    sans ca, FrankenPHP remonte sous la techno `php` par la clause product_n.
    """
    return "".join(ch for ch in str(value or "").lower() if ch.isalnum())


def _match_clause(techno):
    """Matching option A : par nom de vendor/produit, sans version.

    Un techno "php" couvre les vendors `php` et `php_group` (prefixe de token),
    mais pas `phpmyadmin` : GLOB 'php_*' exige le separateur.
    Et la clause est restreinte aux lignes ou la cle compressee produit/vendor
    n est pas un autre nom distinct de la techno (voir `_compact`).
    """
    vendor = techno.get("vendor_n")
    product = techno.get("product_n")
    if vendor and product == "*":
        return ("(vendor_n = ? OR vendor_n GLOB ? OR product_n = ? OR product_n GLOB ?)",
                [vendor, vendor + "_*", vendor, vendor + "_*"])
    if vendor:
        return ("(vendor_n = ? AND (product_n = ? OR product_n GLOB ?))",
                [vendor, product, product + "_*"])
    return ("(product_n = ? OR product_n GLOB ? OR vendor_n = ? OR vendor_n GLOB ?)",
            [product, product + "_*", product, product + "_*"])


def _brands(key):
    """Substituts connus : une marque peut etre rangee sous le nom de la techno.

    `vendor=php, product=frankenphp` : FrankenPHP est un runtime ecrit en Go,
    pas le langage PHP. On ne veut pas qu'une CVE FrankenPHP sorte sous `php`.
    """
    return _BRANDS.get(key, {})


_BRANDS = {
    # techno -> {cle produit collee: libelle}. Verifie sur le feed NVD 2026.
    "php": {
        "frankenphp": "FrankenPHP",
        "phpmyadmin": "phpMyAdmin",
        "phpbb": "phpBB",
        "phpmyfaq": "phpMyFAQ",
        "phpgurukul": "PHPGurukul",
        "phpoffice": "PHPOffice",
        "phpipam": "PHPIPAM",
        "phpseclib": "phpseclib",
    },
}


def _is_false_positive(row, techno):
    """Vrai si le couple est en realite une autre marque.

    Cas vise : CPE `vendor=php, product=frankenphp` rattache a la techno `php`.
    Si la cle compressee du produit (ou du vendor) n a pas la techno en prefixe,
    c est un autre produit qui partage un mot.
    """
    key = _compact(techno.get("vendor_n") or techno.get("product_n"))
    if not key:
        return False
    vendor_n = row["vendor_n"]
    product_n = row["product_n"]
    if _compact(vendor_n) == key:
        # Le CPE range souvent une marque sous le vendor du langage
        # (`vendor=php, product=frankenphp`) : la techno `php` ne doit pas
        # heriter de ces marques. `full_client`, `quick_support`... sont de
        # vrais produits de la techno, on ne filtre que la liste connue.
        return _compact(product_n) in _brands(key)
    # Autre vendor : `wordpress` sur `php` reste legitime, on ne filtre rien.
    return False


def candidate_ids(con, technos):
    """Ids de CVE dont au moins un produit correspond a une techno surveillee."""
    clauses, params = [], []
    for techno in technos:
        clause, values = _match_clause(techno)
        clauses.append(clause)
        params.extend(values)
    if not clauses:
        return []
    sql = "SELECT DISTINCT cve_id, vendor_n, product_n FROM cve_products WHERE " + " OR ".join(clauses)
    rows = con.execute(sql, params).fetchall()
    keep = set()
    for row in rows:
        cve_id, vendor_n, product_n = row[0], row[1], row[2]
        # une ligne suffit par CVE : si un des couples matches est legitime,
        # la CVE reste candidate, meme si une autre ligne est un faux positif.
        if cve_id in keep:
            continue
        if any(_pair_matches(vendor_n, product_n, t) for t in technos):
            keep.add(cve_id)
    return sorted(keep)


def _pair_matches(vendor_n, product_n, techno):
    """Un couple (vendor_n, product_n) est-il une vraie correspondance de la techno ?

    Rejoue la clause sur la ligne, puis ecarte les faux positifs de marque
    (`php` -> `frankenphp`).
    """
    row = {"vendor_n": vendor_n, "product_n": product_n}
    if not _row_in_clause(row, techno):
        return False
    return not _is_false_positive(row, techno)


def _row_in_clause(row, techno):
    """Verification pure Python de `_match_clause` (evite un aller-retour SQL)."""
    def glob(value, pattern):
        return value.startswith(pattern[:-1]) if pattern.endswith("*") else value == pattern

    vendor_n, product_n = row["vendor_n"], row["product_n"]
    vendor, product = techno.get("vendor_n"), techno.get("product_n")
    if vendor and product == "*":
        return vendor_n == vendor or glob(vendor_n, vendor + "_*") or \
            product_n == vendor or glob(product_n, vendor + "_*")
    if vendor:
        return vendor_n == vendor and (product_n == product or glob(product_n, product + "_*"))
    return product_n == product or glob(product_n, product + "_*") or \
        vendor_n == product or glob(vendor_n, product + "_*")


def _row_to_dict(row):
    return {key: row[key] for key in row.keys()}


def evaluate(con, technos, until=None, since=None, enrich=True, max_enrich=300, now=None):
    """Score toutes les CVE candidates. Retourne la liste triee (P0 d abord)."""
    now = now or util.now_utc()
    until = until or now
    ids = candidate_ids(con, technos)
    alerts = []
    enriched = 0
    failed = []
    for cve_id in ids:
        row = con.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
        if row is None:
            continue
        published = util.parse_dt(row["published"])
        if since and published and published < since:
            continue
        if until and published and published > until:
            continue
        if enrich and not row["enriched"] and enriched < max_enrich:
            try:
                ingest.enrich_cve5(con, cve_id)
                enriched += 1
                util.cve5_sleep()
            except Exception as exc:  # noqa: BLE001
                failed.append((cve_id, repr(exc)))
            row = con.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
        cve = _row_to_dict(row)
        priority, reasons = scoring.score(cve, now=now)
        cve["priority"] = priority
        cve["reasons"] = reasons
        cve["value"] = scoring.score_value(cve, priority)
        cve["technos"] = _matching_labels(con, cve_id, technos)
        alerts.append(cve)
    order = {"P0": 0, "P1": 1, "P2": 2}
    alerts.sort(key=lambda c: (order[c["priority"]], -c["value"], c["id"]))
    if failed:
        _log("enrichissement en echec pour %s CVE (ex: %s)" % (len(failed), failed[0]))
    return alerts


def _matching_labels(con, cve_id, technos):
    labels = []
    rows = con.execute("SELECT vendor_n, product_n FROM cve_products WHERE cve_id=?",
                       (cve_id,)).fetchall()
    for techno in technos:
        for row in rows:
            if _pair_matches(row[0], row[1], techno):
                labels.append(techno["label"])
                break
    return labels


def is_new(alert, now=None, window_hours=None):
    """Une CVE est-elle *nouvelle* au sens de l'alerte ?

    Le piege : le premier cycle sur `php` remonte CVE-2012-1823 et CVE-2019-11043
    (vraies KEV, historiques). On ne veut pas les pousser. Trois cas comptent :
      - la CVE vient d etre publiee (published >= now - window) ;
      - elle vient d entrer au KEV (kev_date >= now - window) ;
      - elle est marquee enrichie depuis peu (decouverte dans un run precedent
        par le feed NVD : published fait foi).
    Une CVE sans date de publication (uniquement vue dans le KEV) n est nouvelle
    que si sa date KEV est dans la fenetre.
    """
    from datetime import timedelta
    now = now or util.now_utc()
    window = timedelta(hours=window_hours or config.NEW_WINDOW_HOURS)
    published = util.parse_dt(alert.get("published"))
    if published is not None and published >= now - window:
        return True
    kev_date = util.parse_dt(alert.get("kev_date"))
    if kev_date is not None and kev_date >= now - window:
        return True
    return False


def persist(con, alerts, now=None, only_new=None, window_hours=None):
    """Idempotence : UNIQUE(cve_id) sur alerts, une CVE = une alerte au maximum.

    `only_new` (defaut True) : n insere que les CVE nouvelles au sens de
    `is_new`. Les historiques au-dessus du seuil restent consultables via
    l API et le feed, elles ne deviennent jamais une alerte poussee.
    `first_run` : si la table alerts est vide, on ne pousse rien du tout
    (premier remplissage = historique), sauf si only_new=False demande
    explicitement un backfill.
    """
    from . import util  # local : evite un import circulaire a l import du module
    now = now or util.now_utc()
    if only_new is None:
        only_new = config.ONLY_NEW_ALERTS
    created = 0
    skipped = 0
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        if only_new and not is_new(alert, now=now, window_hours=window_hours):
            skipped += 1
            continue
        cur = con.execute(
            "INSERT OR IGNORE INTO alerts (cve_id, priority, reasons, technos, created_at) VALUES (?,?,?,?,?)",
            (alert["id"], alert["priority"], json.dumps(alert["reasons"], ensure_ascii=False),
             json.dumps(alert["technos"], ensure_ascii=False), util.iso(now)))
        created += cur.rowcount
    con.commit()
    return created, skipped


def format_alert_line(alert):
    cvss = "%.1f" % alert["cvss"] if alert.get("cvss") is not None else "n/a"
    epss = "%.4f" % alert["epss"] if alert.get("epss") is not None else "n/a"
    return "%s %-4s %s | CVSS %s | EPSS %s | %s | %s" % (
        alert["priority"], alert["id"], (alert.get("title") or "")[:60], cvss, epss,
        ",".join(alert.get("technos") or []), "; ".join(alert["reasons"]))


def group_by_techno(alerts, day=None):
    """Regroupe les alertes par (techno, jour) : une vague editeur = un message.

    7 CVE PHP du 19/11 donnent UN groupe « PHP : 7 failles critiques », pas 7
    lignes. La priorite du groupe est la plus haute de ses CVE.

    Les alertes viennent soit du pipeline (`id` = identifiant CVE), soit de l API
    (`cve_id` + `id` = cle primaire SQL) : on normalise sur `cve_id`.
    """
    from .notify import AlertGroup

    buckets: dict[tuple, list] = {}
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        published = util.parse_dt(alert.get("published"))
        key_date = published.date().isoformat() if published else (day or "inconnu")
        for techno in (alert.get("technos") or ["?"]):
            buckets.setdefault((techno, key_date), []).append(alert)

    rank = {scoring.P0: 0, scoring.P1: 1, scoring.P2: 2}
    groups = []
    for (techno, key_date), items in buckets.items():
        priority = min((a["priority"] for a in items), key=lambda p: rank.get(p, 9))
        items.sort(key=lambda a: (-(a.get("cvss") or 0), a["id"]))
        groups.append(AlertGroup(techno=techno, priority=priority, window_date=key_date,
                                 cves=[_cve_brief(a) for a in items]))
    groups.sort(key=lambda g: (rank.get(g.priority, 9), g.window_date), reverse=False)
    return groups


def _cve_brief(alert):
    return {"id": alert.get("cve_id") or alert.get("id"), "title": alert.get("title"),
            "cvss": alert.get("cvss"),
            "epss": alert.get("epss"), "reasons": alert.get("reasons") or [],
            "fixed_versions": fixed_versions(alert)}


def fixed_versions(alert):
    """Versions de correctif deduites des plages `lessThan` de la CVE v5.

    `{"version": "0", "lessThan": "15.84.7"}` veut dire « corrige en 15.84.7 » :
    c est l action a afficher, pas la version affectee.

    Un record contient plusieurs plages (TeamViewer 15.84.7 pour toutes les
    plateformes, plus des versions ponctuelles 15.84.3xx pour des builds
    specifiques). On garde la version citee par le plus de produits : c est le
    correctif general que l utilisateur doit installer.
    """
    raw = alert.get("affected_json")
    if not raw:
        return list(alert.get("fixed_versions") or [])
    try:
        affected = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return list(alert.get("fixed_versions") or [])
    counts: dict[str, int] = {}
    order: list[str] = []
    for entry in affected or []:
        for version in (entry.get("versions") or []):
            fixed = version.get("lessThan")
            if not fixed:
                continue
            fixed = str(fixed)
            counts[fixed] = counts.get(fixed, 0) + 1
            if fixed not in order:
                order.append(fixed)
    if not counts:
        return list(alert.get("fixed_versions") or [])

    def key(v):
        return (counts[v], [int(p) if p.isdigit() else 0 for p in v.replace("-", ".").split(".")])

    return sorted(counts, key=key, reverse=True)[:3]


def fresh_alerts(con, alerts, now=None, window_hours=None):
    """CVE nouvelles au sens de `is_new`, pas encore poussees (notified=0).

    Le push Teams ne part que sur cette liste : ni historique, ni doublon.
    """
    out = []
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        if not is_new(alert, now=now, window_hours=window_hours):
            continue
        row = con.execute("SELECT notified FROM alerts WHERE cve_id=?", (alert["id"],)).fetchone()
        if row is not None and row["notified"]:
            continue
        out.append(alert)
    return out


def mark_notified(con, alerts, now=None):
    ids = [a["id"] for a in alerts]
    if not ids:
        return 0
    con.executemany("UPDATE alerts SET notified=1 WHERE cve_id=?", [(i,) for i in ids])
    con.commit()
    return len(ids)


def run_cycle(con, watch, dry_run=False, now=None, refresh_sources=False):
    """Un cycle complet : rafraichissement des flux, evaluation, push.

    `refresh_sources` telecharge le feed NVD recent (3 Mo, 8 400 CVE) avant
    d'evaluer : sans ca, un cron horaire relit une base figee a l'installation.
    """
    from . import incremental
    from .notify import build_gateway

    now = now or util.now_utc()
    started = util.iso(now)
    refreshed = 0
    if refresh_sources:
        try:
            path = incremental.fetch_recent()
            refreshed = incremental.ingest_recent(con, path)
        except Exception as exc:  # noqa: BLE001
            log.warning("rafraichissement du feed recent en echec : %r", exc)
    technos = resolve_technos(con, watch)
    alerts = evaluate(con, technos, now=now, enrich=True)
    # Les libs (npm:lodash@4.17.15) ne sont pas dans le CPE NVD : OSV les couvre.
    alerts.extend(osv_alerts(watch, now=now))
    created, skipped = (0, 0) if dry_run else persist(con, alerts, now=now)
    groups, receipts = [], []
    if not dry_run:
        fresh = fresh_alerts(con, alerts, now=now)
        groups = group_by_techno(fresh)
        if groups:
            receipts = build_gateway().send(groups)
            if any(r.ok for r in receipts):
                mark_notified(con, fresh, now=now)
    stats = {"technos": [t["label"] for t in technos],
             "candidates": len(alerts),
             "P0": sum(1 for a in alerts if a["priority"] == "P0"),
             "P1": sum(1 for a in alerts if a["priority"] == "P1"),
             "P2": sum(1 for a in alerts if a["priority"] == "P2"),
             "created": created, "historical_skipped": skipped, "refreshed": refreshed,
             "groups": len(groups), "pushed": sum(1 for r in receipts if r.ok),
             "receipts": [r.to_dict() for r in receipts], "dry_run": dry_run}
    con.execute("INSERT INTO runs (started_at, finished_at, stats) VALUES (?,?,?)",
                (started, util.iso(util.now_utc()), json.dumps(stats, ensure_ascii=False)))
    con.commit()
    return alerts, stats


def osv_alerts(watch, now=None):
    """Alertes issues d'OSV pour les libs declarees `ecosystem:nom@version`."""
    from . import osv

    now = now or util.now_utc()
    out = []
    for label in watch:
        parsed = osv.parse_package(label)
        if parsed is None:
            continue
        ecosystem, name, version = parsed
        for vuln in osv.query(ecosystem, name, version):
            cvss = vuln.get("cvss")
            kev = 0
            epss = None
            cve = {
                "id": vuln["id"], "title": vuln.get("title"), "description": vuln.get("title"),
                "published": vuln.get("published"), "last_modified": vuln.get("published"),
                "cvss": cvss, "cvss_version": "osv", "severity": vuln.get("severity"),
                "epss": epss, "epss_date": None, "kev": kev, "kev_date": None,
                "kev_ransomware": None, "vendor_cna": 0, "has_versions": 1 if vuln.get("fixed_versions") else 0,
                "affected_json": json.dumps([{"vendor": ecosystem, "product": name,
                                              "versions": [{"status": "affected",
                                                            "lessThan": v}
                                                           for v in (vuln.get("fixed_versions") or [])]}]),
                "enriched": 1,
            }
            priority, reasons = scoring.score(cve, now=now)
            # Une dependance qu on execute, avec un avis HIGH ou CRITICAL, merite
            # au moins le recap : le bareme CVSS general (P1 >= 9.0) la laisserait
            # en P2, donc invisible. On plancher a P1 pour les avis graves.
            if priority == scoring.P2 and (vuln.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
                priority = scoring.P1
                reasons = reasons + ["avis OSV %s sur une dependance" % vuln.get("severity")]
            out.append({**cve, "priority": priority, "reasons": reasons,
                        "value": scoring.score_value(cve, priority),
                        "technos": [label]})
    return out
