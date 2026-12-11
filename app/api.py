"""API FastAPI. Sert aussi le build React (ui/dist) si present : un seul conteneur."""
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import config, db

APP_DIR = Path(__file__).resolve().parent
UI_DIST = APP_DIR.parent / "ui" / "dist"


def create_app():
    app = FastAPI(title="cve-watch", version="0.1.0",
                  description="Veille CVE par techno, alertes rares (option A : niveau vendor/produit).")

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

    @app.get("/alerts")
    def alerts(priority: str = "", limit: int = Query(50, ge=1, le=500), offset: int = 0):
        con = db.connect()
        try:
            where, params = "", []
            if priority:
                where = "WHERE priority = ?"
                params = [priority.upper()]
            rows = con.execute(
                "SELECT a.id, a.cve_id, a.priority, a.reasons, a.technos, a.created_at,"
                " c.title, c.cvss, c.epss, c.published FROM alerts a"
                " LEFT JOIN cves c ON c.id = a.cve_id " + where +
                " ORDER BY a.priority, c.cvss DESC LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                item["reasons"] = json.loads(item["reasons"] or "[]")
                item["technos"] = json.loads(item["technos"] or "[]")
                items.append(item)
            return {"items": items}
        finally:
            con.close()

    @app.get("/runs")
    def runs(limit: int = Query(20, ge=1, le=200)):
        con = db.connect()
        try:
            rows = con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return {"items": [dict(row) for row in rows]}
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
                "SELECT vendor_n, product_n, source FROM cve_products WHERE cve_id = ?", (cve_id.upper(),))]
            return item
        finally:
            con.close()

    if UI_DIST.exists():
        app.mount("/app", StaticFiles(directory=str(UI_DIST), html=True), name="ui")

        @app.get("/")
        def index():
            return FileResponse(str(UI_DIST / "index.html"))
    else:
        @app.get("/")
        def index_placeholder():
            return {"service": "cve-watch", "ui": "build React non present (Sprint 1)",
                    "docs": "/docs"}

    return app


app = create_app()
