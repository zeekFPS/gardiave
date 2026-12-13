"""API Gardiave : lecture publique, ecriture protegee par ADMIN_PASSWORD."""
from __future__ import annotations

import json
import logging
import secrets
import threading
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import (advisories, channels, config, db, detect, export, pipeline,
               scheduler, tracking, util)

APP_DIR = Path(__file__).resolve().parent
UI_DIST = APP_DIR.parent / "ui" / "dist"
log = logging.getLogger(__name__)

# Empeche deux cycles simultanes : le cron et le bouton "lancer maintenant"
# peuvent tomber en meme temps, et deux cycles concurrents ecrivent les alertes
# en double.
_CYCLE_LOCK = threading.Lock()


def _looks_like_garbage(vendor_n: str) -> bool:
    """Vrai si le champ vendor contient une phrase au lieu d'un nom d'editeur.

    Le feed NVD a des lignes ou le champ `vendor` contient la description
    entiere de la CVE. Un vrai vendor fait quelques tokens, pas quinze.
    """
    tokens = (vendor_n or "").split("_")
    if len(tokens) > 6:
        return True
    return any(len(t) > 40 for t in tokens)


_FAMILY_CACHE: dict = {"key": None, "payload": None}


def _family_payload(con) -> dict:
    """Calcule (et met en cache) les familles a partir du catalogue en base.

    Sans cache, chaque requete recompilait 34 226 classifications et 70 regex :
    38 s de reponse mesurees. Le catalogue ne change qu'a l'ingestion, la cle
    de cache est donc (nombre de technos, nombre de vendors surveilles).
    """
    from .categories import classify
    from .families import family_buckets

    rows = con.execute("SELECT vendor_n, product_n FROM technos").fetchall()
    watched = {r["techno"] for r in con.execute("SELECT techno FROM inventory")}
    key = (len(rows), len(watched), sum(1 for r in rows if r[0]))
    if _FAMILY_CACHE["key"] == key:
        payload = dict(_FAMILY_CACHE["payload"])
        payload["watched"] = watched
        return payload

    cats = {"%s|%s" % (r[0], r[1]): classify(r[0], r[1]) for r in rows}
    clean = [(r[0], r[1]) for r in rows if not _looks_like_garbage(r[0])]
    buckets = family_buckets(clean, cats)
    _FAMILY_CACHE["key"] = key
    _FAMILY_CACHE["payload"] = {"buckets": buckets, "total": len(rows)}
    return {"buckets": buckets, "total": len(rows), "watched": watched}


def require_admin(x_admin_token: str | None = Header(default=None)):
    """Ecriture ouverte = non. Mot de passe unique en variable d'environnement."""
    if not config.ADMIN_PASSWORD:
        raise HTTPException(status_code=503,
                            detail="ADMIN_PASSWORD non configuré : écriture désactivée")
    if not x_admin_token or not secrets.compare_digest(x_admin_token, config.ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="token administrateur invalide")
    return True


class InventoryPayload(BaseModel):
    technos: list[str] = Field(default_factory=list, description="labels `vendor` ou `vendor:product`")


def create_app():
    app = FastAPI(title="gardiave", version="0.2.0",
                  description="Veille de failles par techno, alertes rares et justes.")

    @app.get("/health")
    def health():
        con = db.connect()
        try:
            return {"status": "ok",
                    "cves": con.execute("SELECT COUNT(*) FROM cves").fetchone()[0],
                    "technos": con.execute("SELECT COUNT(*) FROM technos").fetchone()[0],
                    "alerts": con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]}
        finally:
            con.close()

    # ---- catalogue -------------------------------------------------------
    @app.get("/technos")
    def technos(q: str = "", limit: int = Query(50, ge=1, le=500), offset: int = 0):
        con = db.connect()
        try:
            where, params = "", []
            if q:
                where = "WHERE vendor_n LIKE ? OR product_n LIKE ?"
                params = ["%" + q.lower() + "%", "%" + q.lower() + "%"]
            total = con.execute("SELECT COUNT(*) FROM technos " + where, params).fetchone()[0]
            rows = con.execute(
                "SELECT id, vendor, product, sources FROM technos " + where +
                " ORDER BY vendor_n, product_n LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
            return {"total": total, "items": [dict(row) for row in rows]}
        finally:
            con.close()

    # ---- inventaire (ce que l'utilisateur surveille) ---------------------
    @app.get("/inventory")
    def get_inventory():
        con = db.connect()
        try:
            rows = con.execute("SELECT techno, added_at FROM inventory ORDER BY techno").fetchall()
            return {"technos": [r["techno"] for r in rows], "items": [dict(r) for r in rows]}
        finally:
            con.close()

    @app.put("/inventory", dependencies=[Depends(require_admin)])
    def put_inventory(payload: InventoryPayload):
        from .util import normalize

        cleaned, rejected = [], []
        for raw in payload.technos:
            label = (raw or "").strip()
            if not label:
                continue
            if ":" in label:
                vendor, _, product = label.partition(":")
                if not normalize(vendor) or not normalize(product):
                    rejected.append(label)
                    continue
            elif not normalize(label):
                rejected.append(label)
                continue
            cleaned.append(label)
        con = db.connect()
        try:
            con.execute("DELETE FROM inventory")
            con.executemany("INSERT OR IGNORE INTO inventory (techno, added_at) VALUES (?, datetime('now'))",
                            [(label,) for label in cleaned])
            con.commit()
            return {"saved": len(cleaned), "rejected": rejected, "technos": cleaned}
        finally:
            con.close()

    # ---- categories (page de coche) --------------------------------------
    @app.get("/categories")
    def categories(watched_only: bool = False):
        """Categorise tout le catalogue, avec le compte de ce qui est surveille.

        La page de coche affiche ces categories en accordeon plutot que de
        demander a l'utilisateur de deviner un nom de vendor.
        """
        from .categories import CATEGORIES, classify

        con = db.connect()
        try:
            rows = con.execute("SELECT vendor_n, product_n FROM technos").fetchall()
            watched = {r["techno"] for r in con.execute("SELECT techno FROM inventory")}
        finally:
            con.close()

        buckets: dict[str, dict] = {
            key: {"key": key, "label": label, "description": desc, "count": 0,
                  "watched_count": 0, "vendors": []}
            for key, label, desc in CATEGORIES}
        for row in rows:
            key = classify(row["vendor_n"], row["product_n"])
            bucket = buckets[key]
            bucket["count"] += 1
            if row["vendor_n"] in watched:
                bucket["watched_count"] += 1
            if len(bucket["vendors"]) < 40 and row["vendor_n"] not in bucket["vendors"]:
                bucket["vendors"].append(row["vendor_n"])
        items = [b for b in buckets.values() if not watched_only or b["count"] > 0]
        return {"total": len(rows), "categories": items}

    @app.get("/categories/{key}")
    def category_detail(key: str, q: str = "", limit: int = Query(200, ge=1, le=2000),
                        offset: int = 0):
        """Les technos d'une categorie, filtrables : la liste a cocher."""
        from .categories import CATEGORY_LABELS, classify

        if key not in CATEGORY_LABELS:
            raise HTTPException(status_code=404, detail="catégorie inconnue")
        con = db.connect()
        try:
            rows = con.execute("SELECT vendor, product, vendor_n, product_n, sources FROM technos"
                               " ORDER BY vendor_n, product_n").fetchall()
            items = []
            for row in rows:
                if classify(row["vendor_n"], row["product_n"]) != key:
                    continue
                if q and q.lower() not in row["vendor_n"] and q.lower() not in row["product_n"]:
                    continue
                items.append({"vendor": row["vendor"], "product": row["product"],
                              "label": row["vendor_n"], "sources": row["sources"]})
            total = len(items)
            return {"key": key, "label": CATEGORY_LABELS[key], "total": total,
                    "items": items[offset:offset + limit]}
        finally:
            con.close()

    # ---- familles de produits (page de coche) ----------------------------
    @app.get("/families")
    def families(q: str = ""):
        """Le catalogue regroupe en familles lisibles, une case par famille.

        C'est la reponse au grain de coche : on ne veut pas 8000 cases pour PHP
        ni une case "microsoft" qui melange Office, Windows et Azure.
        """
        from .categories import CATEGORIES

        con = db.connect()
        try:
            payload = _family_payload(con)
        finally:
            con.close()

        watched = payload["watched"]
        needle = q.strip().lower()
        items = []
        for bucket in payload["buckets"].values():
            if needle and needle not in bucket["label"].lower() \
                    and not any(needle in v for v in bucket["vendors"]):
                continue
            items.append({
                "key": bucket["key"], "label": bucket["label"],
                "category": bucket["category"], "count": bucket["count"],
                "vendors": bucket["vendors"][:12],
                "watched": any(v in watched for v in bucket["vendors"]),
            })
        items.sort(key=lambda f: (-f["count"], f["label"]))
        counts: dict[str, int] = {}
        for item in items:
            counts[item["category"]] = counts.get(item["category"], 0) + 1
        return {"total": payload["total"], "families": items,
                "categories": [{"key": k, "label": lbl, "description": desc,
                                "count": counts.get(k, 0)} for k, lbl, desc in CATEGORIES]}

    @app.post("/families/{key:path}", dependencies=[Depends(require_admin)])
    def toggle_family(key: str, payload: dict):
        """Coche ou decoche une famille : ecrit tous ses vendors dans l'inventaire."""
        watch = bool(payload.get("watch", True))
        con = db.connect()
        try:
            buckets = _family_payload(con)["buckets"]
            bucket = buckets.get(key)
            if bucket is None:
                raise HTTPException(status_code=404, detail="famille inconnue")
            vendors = bucket["vendors"]
            if watch:
                con.executemany(
                    "INSERT OR IGNORE INTO inventory (techno, added_at) VALUES (?, datetime('now'))",
                    [(v,) for v in vendors])
            else:
                con.executemany("DELETE FROM inventory WHERE techno = ?", [(v,) for v in vendors])
            con.commit()
            saved = con.execute("SELECT COUNT(*) FROM inventory").fetchone()[0]
            return {"ok": True, "family": key, "watched": watch,
                    "vendors": vendors, "saved": saved}
        finally:
            con.close()

    # ---- configuration des canaux ----------------------------------------
    @app.get("/channels")
    def channels_list():
        con = db.connect()
        try:
            return {"channels": channels.channel_status(con)}
        finally:
            con.close()

    @app.post("/channels/{key}", dependencies=[Depends(require_admin)])
    def channels_set(key: str, payload: dict):
        con = db.connect()
        try:
            webhook = (payload.get("webhook") or "").strip()
            if not webhook:
                raise HTTPException(status_code=400, detail="webhook vide")
            if not webhook.startswith("https://"):
                raise HTTPException(status_code=400,
                                    detail="le webhook doit être une URL https")
            channels.set_channel(con, key, webhook)
            channels.apply_to_config(con)
            return {"ok": True, "key": key, "linked": True}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        finally:
            con.close()

    @app.delete("/channels/{key}", dependencies=[Depends(require_admin)])
    def channels_clear(key: str):
        con = db.connect()
        try:
            channels.clear_channel(con, key)
            return {"ok": True, "key": key, "linked": False}
        finally:
            con.close()

    @app.post("/channels/{key}/test", dependencies=[Depends(require_admin)])
    def channels_test(key: str):
        """Envoie une carte de test sur un seul canal et renvoie le recu."""
        from .notify import AlertGroup, build_gateway

        if key not in ("teams", "slack", "discord", "mail"):
            raise HTTPException(status_code=404, detail="canal inconnu")
        sample = AlertGroup(techno="gardiave", priority="P1", window_date=util.today_iso(),
                            cves=[{"id": "CVE-0000-0000", "title": "Message de test du canal %s" % key,
                                   "cvss": 9.0, "epss": 0.5, "reasons": ["test"],
                                   "fixed_versions": ["1.0.1"]}])
        receipts = build_gateway([key]).send([sample])
        return {"key": key, "receipts": [r.to_dict() for r in receipts]}

    # ---- cycle : frequence et lancement manuel ---------------------------
    @app.get("/cycle")
    def cycle_status():
        import threading

        con = db.connect()
        try:
            current = channels.get_schedule(con)
            last = con.execute("SELECT started_at, stats FROM runs ORDER BY id DESC LIMIT 1").fetchone()
            import json as _json
            return {
                "schedule": current,
                "schedules": [{"key": k, "label": label, "minutes": m}
                              for k, label, m in channels.SCHEDULES],
                "running": _CYCLE_LOCK.locked(),
                "last_run": dict(last) | {"stats": _json.loads(last["stats"] or "{}")} if last else None,
            }
        finally:
            con.close()

    @app.post("/cycle/schedule", dependencies=[Depends(require_admin)])
    def cycle_set_schedule(payload: dict):
        con = db.connect()
        try:
            key = channels.set_schedule(con, (payload.get("schedule") or "").strip())
            rescheduled = scheduler.reschedule(key)
            return {"ok": True, "schedule": key, "rescheduled": rescheduled}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    @app.post("/cycle/run", dependencies=[Depends(require_admin)])
    def cycle_run(background: bool = True):
        """Lance un cycle tout de suite, sans attendre le prochain creneau."""
        if _CYCLE_LOCK.locked():
            raise HTTPException(status_code=409, detail="un cycle est déjà en cours")

        def _work():
            con = db.connect()
            try:
                technos = scheduler.watch_list(con)
                pipeline.run_cycle(con, technos, dry_run=config.DRY_RUN,
                                   refresh_sources=config.REFRESH_SOURCES)
            except Exception:  # noqa: BLE001
                logging.getLogger("gardiave.api").exception("cycle manuel en echec")
            finally:
                con.close()

        if background:
            threading.Thread(target=lambda: (_CYCLE_LOCK.acquire(), _work(),
                                             _CYCLE_LOCK.release()), daemon=True).start()
            return {"started": True, "background": True}
        _CYCLE_LOCK.acquire()
        try:
            _work()
        finally:
            _CYCLE_LOCK.release()
        return {"started": True, "background": False}

    # ---- suivi d'etat des alertes ----------------------------------------
    @app.get("/tracking")
    def tracking_status():
        con = db.connect()
        try:
            tracking.ensure_rows(con)
            return {"counts": tracking.counts(con),
                    "statuses": [{"key": k, "label": label, "description": desc}
                                 for k, label, desc in tracking.STATUSES],
                    "backlog": tracking.backlog(con)}
        finally:
            con.close()

    @app.post("/alerts/{cve_id}/status", dependencies=[Depends(require_admin)])
    def alert_set_status(cve_id: str, payload: dict, x_admin_token: str | None = Header(default=None)):
        con = db.connect()
        try:
            try:
                return tracking.set_status(con, cve_id.upper(),
                                           (payload.get("status") or "").strip(),
                                           by=payload.get("by") or "admin",
                                           note=payload.get("note") or "")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    # ---- detection d'inventaire ------------------------------------------
    @app.post("/inventory/detect", dependencies=[Depends(require_admin)])
    def inventory_detect(payload: dict):
        """Analyse un manifeste colle (requirements.txt, package.json...) et
        propose les familles a cocher, sans rien ecrire."""
        content = payload.get("content") or ""
        filename = payload.get("filename") or "requirements.txt"
        if not content.strip():
            raise HTTPException(status_code=400, detail="contenu vide")
        found = detect.detect(filename, content)
        families = detect.to_families(found["packages"])
        return {**found, "families": families, "family_count": len(families)}

    @app.post("/inventory/import", dependencies=[Depends(require_admin)])
    def inventory_import(payload: dict):
        """Coche d'un coup les familles detectees dans un manifeste."""
        content = payload.get("content") or ""
        filename = payload.get("filename") or "requirements.txt"
        found = detect.detect(filename, content)
        families = detect.to_families(found["packages"])
        con = db.connect()
        try:
            con.executemany(
                "INSERT OR IGNORE INTO inventory (techno, added_at) VALUES (?, datetime('now'))",
                [(f,) for f in families])
            con.commit()
            total = con.execute("SELECT COUNT(*) FROM inventory").fetchone()[0]
            return {"imported": len(families), "families": families, "inventory_size": total}
        finally:
            con.close()

    # ---- avis editeurs ---------------------------------------------------
    @app.get("/advisories")
    def advisories_list(limit: int = Query(50, ge=1, le=500)):
        con = db.connect()
        try:
            return {"items": advisories.recent(con, limit)}
        finally:
            con.close()

    @app.post("/advisories/refresh", dependencies=[Depends(require_admin)])
    def advisories_refresh():
        con = db.connect()
        try:
            return {"totals": advisories.refresh_all(con)}
        finally:
            con.close()

    # ---- export ----------------------------------------------------------
    @app.get("/export.md")
    def export_markdown():
        con = db.connect()
        try:
            body = export.build_markdown(con)
        finally:
            con.close()
        return Response(content=body, media_type="text/markdown",
                        headers={"Content-Disposition":
                                 'attachment; filename="gardiave-rapport.md"'})

    @app.get("/export.pdf")
    def export_pdf():
        con = db.connect()
        try:
            body = export.build_pdf(con)
        finally:
            con.close()
        return Response(content=body, media_type="application/pdf",
                        headers={"Content-Disposition":
                                 'attachment; filename="gardiave-rapport.pdf"'})

    # ---- alertes ---------------------------------------------------------
    @app.get("/alerts")
    def alerts(priority: str = "", grouped: bool = False,
               limit: int = Query(50, ge=1, le=500), offset: int = 0):
        con = db.connect()
        try:
            where, params = "", []
            if priority:
                where = "WHERE a.priority = ?"
                params = [priority.upper()]
            rows = con.execute(
                "SELECT a.id, a.cve_id, a.priority, a.reasons, a.technos, a.created_at, a.notified,"
                " c.title, c.cvss, c.epss, c.published, c.affected_json FROM alerts a"
                " LEFT JOIN cves c ON c.id = a.cve_id " + where +
                " ORDER BY a.priority, c.cvss DESC LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                item["reasons"] = json.loads(item["reasons"] or "[]")
                item["technos"] = json.loads(item["technos"] or "[]")
                items.append(item)
            if grouped:
                from .pipeline import group_by_techno
                groups = group_by_techno(items)
                return {"groups": [g.to_dict() for g in groups], "items": items}
            return {"items": items}
        finally:
            con.close()

    @app.get("/runs")
    def runs(limit: int = Query(20, ge=1, le=200)):
        con = db.connect()
        try:
            rows = con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for row in rows:
                item = dict(row)
                item["stats"] = json.loads(item["stats"] or "{}")
                out.append(item)
            return {"items": out}
        finally:
            con.close()

    @app.get("/api/cve/{cve_id}")
    def cve(cve_id: str):
        con = db.connect()
        try:
            row = con.execute("SELECT * FROM cves WHERE id = ?", (cve_id.upper(),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="CVE inconnue")
            item = dict(row)
            item["products"] = [dict(p) for p in con.execute(
                "SELECT vendor_n, product_n, source FROM cve_products WHERE cve_id = ?",
                (cve_id.upper(),))]
            return item
        finally:
            con.close()

    # ---- notification ----------------------------------------------------
    @app.get("/notify/channels")
    def notify_channels():
        from .notify import build_gateway
        return {"configured": config.NOTIFY_CHANNELS,
                "channels": build_gateway().channels()}

    @app.post("/notify/test", dependencies=[Depends(require_admin)])
    def notify_test():
        from .notify import AlertGroup, build_gateway
        sample = AlertGroup(techno="gardiave", priority="P1", window_date="2026-12-13",
                            cves=[{"id": "CVE-0000-0000", "title": "Message de test du gateway",
                                   "cvss": 9.0, "epss": 0.5, "reasons": ["test"],
                                   "fixed_versions": ["1.0.1"]}])
        receipts = build_gateway().send([sample])
        return {"receipts": [r.to_dict() for r in receipts]}

    # ---- UI --------------------------------------------------------------
    if UI_DIST.exists():
        # Vite sort index.html + assets/ : le HTML est servi sur /, les fichiers
        # statiques sur /assets (base "./" dans vite.config.ts).
        if (UI_DIST / "assets").exists():
            app.mount("/assets", StaticFiles(directory=str(UI_DIST / "assets")), name="assets")
        app.mount("/app", StaticFiles(directory=str(UI_DIST), html=True), name="ui")

        @app.get("/")
        def index():
            return FileResponse(str(UI_DIST / "index.html"))

        @app.get("/cve/{cve_id}")
        def cve_page(cve_id: str):
            """Page HTML de la fiche CVE : le SPA la rend cote navigateur.

            La route JSON vit sur /api/cve/{id} : sans ca, le navigateur recevait
            le JSON brut au lieu de l'application.
            """
            return FileResponse(str(UI_DIST / "index.html"))
    else:
        @app.get("/")
        def index_placeholder():
            return {"service": "gardiave", "ui": "build React non présent", "docs": "/docs"}

    return app


app = create_app()
