"""Tests de l'API HTTP : routes de lecture, ecriture protegee, pagination."""
import json

import pytest
from fastapi.testclient import TestClient

from app import config, db


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Client FastAPI branche sur une base temporaire et un mot de passe connu."""
    path = tmp_path / "api.db"
    monkeypatch.setattr(config, "DB_PATH", path)
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "s3cret")
    con = db.connect(path)
    db.init_db(con)
    # jeu de donnees minimal mais realiste
    db.upsert_cve(con, {"id": "CVE-2026-125690", "title": "Critical RCE TeamViewer",
                        "cvss": 10.0, "epss": 0.0742, "published": "2026-12-07T10:00:00Z",
                        "kev": 0, "has_versions": 1})
    db.upsert_cve(con, {"id": "CVE-2026-115560", "title": "PHP session mismatch",
                        "cvss": 9.2, "epss": 0.881, "published": "2026-11-19T10:00:00Z",
                        "kev": 0, "has_versions": 1})
    db.add_products(con, "CVE-2026-125690", [("TeamViewer", "Full Client")], "cve5")
    db.add_products(con, "CVE-2026-115560", [("PHP Group", "PHP")], "cve5")
    con.executemany(
        "INSERT INTO alerts (cve_id, priority, reasons, technos, created_at) VALUES (?,?,?,?,?)",
        [("CVE-2026-125690", "P0", json.dumps(["KEV"]), json.dumps(["teamviewer"]), "2026-12-07T11:00:00Z"),
         ("CVE-2026-115560", "P1", json.dumps(["CVSS"]), json.dumps(["php"]), "2026-11-19T11:00:00Z")])
    for vendor, product in [("php", "php"), ("teamviewer", "teamviewer"), ("nginx", "nginx")]:
        con.execute("INSERT INTO technos (vendor, product, vendor_n, product_n, sources) "
                    "VALUES (?,?,?,?,?)", (vendor, product, vendor, product, "nvd"))
    con.commit()
    con.close()

    from app.api import create_app
    return TestClient(create_app())


def test_health(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["cves"] == 2 and body["alerts"] == 2


def test_technos_recherche(client):
    body = client.get("/technos", params={"q": "php"}).json()
    assert body["total"] == 1
    assert body["items"][0]["vendor"] == "php"


def test_technos_pagination(client):
    body = client.get("/technos", params={"limit": 2}).json()
    assert body["total"] == 3
    assert len(body["items"]) == 2
    suite = client.get("/technos", params={"limit": 2, "offset": 2}).json()
    assert len(suite["items"]) == 1


def test_technos_limite_invalide(client):
    assert client.get("/technos", params={"limit": 0}).status_code == 422
    assert client.get("/technos", params={"limit": 10_000}).status_code == 422


def test_alerts_par_priorite(client):
    body = client.get("/alerts", params={"priority": "P0"}).json()
    assert len(body["items"]) == 1
    assert body["items"][0]["cve_id"] == "CVE-2026-125690"
    assert body["items"][0]["reasons"] == ["KEV"]


def test_alerts_groupees(client):
    body = client.get("/alerts", params={"grouped": "1"}).json()
    assert "groups" in body
    assert {g["techno"] for g in body["groups"]} == {"php", "teamviewer"}
    teamviewer = [g for g in body["groups"] if g["techno"] == "teamviewer"][0]
    assert teamviewer["priority"] == "P0"
    assert teamviewer["cves"][0]["id"] == "CVE-2026-125690"


def test_cve_detail(client):
    body = client.get("/api/cve/CVE-2026-125690").json()
    assert body["cvss"] == 10.0
    assert body["products"][0]["vendor_n"] == "teamviewer"


def test_cve_insensible_a_la_casse(client):
    assert client.get("/api/cve/cve-2026-125690").status_code == 200


def test_cve_inconnue_404(client):
    assert client.get("/api/cve/CVE-1999-0001").status_code == 404


def test_inventory_lecture_vide(client):
    assert client.get("/inventory").json()["technos"] == []


def test_inventory_ecriture_sans_token_401(client):
    resp = client.put("/inventory", json={"technos": ["php"]})
    assert resp.status_code == 401


def test_inventory_ecriture_mauvais_token_401(client):
    resp = client.put("/inventory", json={"technos": ["php"]},
                      headers={"X-Admin-Token": "faux"})
    assert resp.status_code == 401


def test_inventory_ecriture_ok(client):
    resp = client.put("/inventory", json={"technos": ["php", "teamviewer"]},
                      headers={"X-Admin-Token": "s3cret"})
    assert resp.status_code == 200
    assert resp.json()["saved"] == 2
    assert client.get("/inventory").json()["technos"] == ["php", "teamviewer"]


def test_inventory_remplace_l_ancien_contenu(client):
    headers = {"X-Admin-Token": "s3cret"}
    client.put("/inventory", json={"technos": ["php", "nginx"]}, headers=headers)
    client.put("/inventory", json={"technos": ["teamviewer"]}, headers=headers)
    assert client.get("/inventory").json()["technos"] == ["teamviewer"]


def test_inventory_vendor_produit_accepte(client):
    resp = client.put("/inventory", json={"technos": ["apache:http_server"]},
                      headers={"X-Admin-Token": "s3cret"})
    assert resp.json()["saved"] == 1


def test_inventory_rejette_les_labels_vides(client):
    resp = client.put("/inventory", json={"technos": ["", "   ", ":::"]},
                      headers={"X-Admin-Token": "s3cret"})
    assert resp.json()["saved"] == 0
    assert resp.json()["rejected"]


def test_ecriture_desactivee_sans_mot_de_passe(client, monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
    resp = client.put("/inventory", json={"technos": ["php"]},
                      headers={"X-Admin-Token": "nimporte"})
    assert resp.status_code == 503


def test_notify_channels(client):
    body = client.get("/notify/channels").json()
    assert "configured" in body
    assert any(c["name"] == "dryrun" for c in body["channels"])


def test_notify_test_sans_token_401(client):
    assert client.post("/notify/test").status_code == 401


def test_notify_test_avec_token(client):
    resp = client.post("/notify/test", headers={"X-Admin-Token": "s3cret"})
    assert resp.status_code == 200
    assert resp.json()["receipts"][0]["channel"] == "dryrun"


def test_runs_vide(client):
    assert client.get("/runs").json()["items"] == []


def test_runs_parse_le_stats(client, tmp_path, monkeypatch):
    con = db.connect(config.DB_PATH)
    con.execute("INSERT INTO runs (started_at, finished_at, stats) VALUES (?,?,?)",
                ("2026-12-13T10:00:00Z", "2026-12-13T10:00:05Z",
                 json.dumps({"candidates": 132, "P0": 9})))
    con.commit()
    con.close()
    items = client.get("/runs").json()["items"]
    assert items[0]["stats"]["candidates"] == 132


def test_index_repond_selon_presence_du_build(client):
    """Avec ui/dist la racine sert le SPA, sans build elle decrit le service."""
    from app.api import UI_DIST

    resp = client.get("/")
    assert resp.status_code == 200
    if UI_DIST.exists():
        assert "Gardiave" in resp.text
        assert "text/html" in resp.headers["content-type"]
    else:
        assert resp.json()["service"] == "gardiave"


def test_openapi_disponible(client):
    spec = client.get("/openapi.json").json()
    for path in ("/health", "/technos", "/alerts", "/inventory", "/notify/channels"):
        assert path in spec["paths"]
