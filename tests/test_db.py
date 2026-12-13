"""Tests du schema et des primitives SQLite."""
import pytest

from app import db, util


def test_schema_cree_les_tables(con):
    tables = {row[0] for row in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    for expected in ("technos", "cves", "cve_products", "alerts", "runs", "inventory"):
        assert expected in tables


def test_init_db_est_idempotent(con):
    db.init_db(con)
    db.init_db(con)
    tables = {row[0] for row in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "cves" in tables


def test_upsert_cve_insere(con):
    db.upsert_cve(con, {"id": "CVE-2026-0001", "cvss": 9.8, "kev": 0})
    con.commit()
    row = con.execute("SELECT * FROM cves WHERE id='CVE-2026-0001'").fetchone()
    assert row["cvss"] == 9.8


def test_upsert_cve_met_a_jour(con):
    db.upsert_cve(con, {"id": "CVE-2026-0001", "cvss": 5.0, "kev": 0})
    db.upsert_cve(con, {"id": "CVE-2026-0001", "cvss": 9.9, "kev": 1})
    con.commit()
    row = con.execute("SELECT * FROM cves WHERE id='CVE-2026-0001'").fetchone()
    assert row["cvss"] == 9.9 and row["kev"] == 1
    assert con.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 1


def test_upsert_cve_champs_partiels_ne_ecrasent_pas_par_none(con):
    db.upsert_cve(con, {"id": "CVE-2026-0002", "title": "Titre", "cvss": 7.0})
    db.upsert_cve(con, {"id": "CVE-2026-0002", "title": "Titre", "cvss": 7.0})
    con.commit()
    row = con.execute("SELECT * FROM cves WHERE id='CVE-2026-0002'").fetchone()
    assert row["title"] == "Titre" and row["cvss"] == 7.0


def test_add_products_normalise(con):
    db.add_products(con, "CVE-2026-0001", [("Apache Foundation", "HTTP Server")], "nvd")
    con.commit()
    row = con.execute("SELECT * FROM cve_products").fetchone()
    assert row["vendor_n"] == "apache_foundation"
    assert row["product_n"] == "http_server"


def test_add_products_dedoublonne_dans_le_lot(con):
    db.add_products(con, "CVE-2026-0001", [("php", "php"), ("PHP", "PHP")], "nvd")
    con.commit()
    assert con.execute("SELECT COUNT(*) FROM cve_products").fetchone()[0] == 1


def test_add_products_ignore_les_vides(con):
    db.add_products(con, "CVE-2026-0001", [("", "php"), ("php", ""), (None, None)], "nvd")
    con.commit()
    assert con.execute("SELECT COUNT(*) FROM cve_products").fetchone()[0] == 0


def test_add_products_unicite_par_source(con):
    db.add_products(con, "CVE-2026-0001", [("php", "php")], "nvd")
    db.add_products(con, "CVE-2026-0001", [("php", "php")], "nvd")
    db.add_products(con, "CVE-2026-0001", [("php", "php")], "cve5")
    con.commit()
    assert con.execute("SELECT COUNT(*) FROM cve_products").fetchone()[0] == 2


def test_alerts_cve_id_unique(con):
    con.execute("INSERT INTO alerts (cve_id, priority, created_at) VALUES ('CVE-1','P0','x')")
    with pytest.raises(Exception):
        con.execute("INSERT INTO alerts (cve_id, priority, created_at) VALUES ('CVE-1','P1','y')")


def test_inventory_cle_primaire(con):
    con.execute("INSERT INTO inventory (techno) VALUES ('php')")
    con.execute("INSERT OR IGNORE INTO inventory (techno) VALUES ('php')")
    con.commit()
    assert con.execute("SELECT COUNT(*) FROM inventory").fetchone()[0] == 1


def test_connect_cree_le_dossier(tmp_path):
    target = tmp_path / "sous" / "dossier" / "base.db"
    con = db.connect(target)
    db.init_db(con)
    con.close()
    assert target.exists()


def test_wal_active(con):
    mode = con.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"
