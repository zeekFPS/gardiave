"""API Gardiave : lecture publique, ecriture protegee par ADMIN_PASSWORD."""
from __future__ import annotations

import json
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config, db

APP_DIR = Path(__file__).resolve().parent
UI_DIST = APP_DIR.parent / "ui" / "dist"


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

    @app.get("/cve/{cve_id}")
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
    else:
        @app.get("/")
        def index_placeholder():
            return {"service": "gardiave", "ui": "build React non présent", "docs": "/docs"}

    return app


app = create_app()
