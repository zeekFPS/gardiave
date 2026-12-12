"""Test d acceptation Sprint 0 : vrais enregistrements CVE v5 et vrais scores EPSS.

Cas imposes :
  - CVE-2026-125690 (TeamViewer, CVSS 10, EPSS 0.0742, hors KEV) doit sortir en P0.
  - la vague PHP de novembre 2026 doit sortir en P0/P1.
"""
import json
from datetime import timedelta

from app import pipeline, scoring, util

TEAMVIEWER = "CVE-2026-125690"
PHP_WAVE = ["CVE-2026-129481", "CVE-2026-115560", "CVE-2026-126714"]
PHP2SHELL = "CVE-2026-109618"


def _by_id(alerts):
    return {alert["id"]: alert for alert in alerts}


def test_catalogue_teamviewer_est_vendor_level(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    teamviewer = [t for t in technos if t["label"] == "teamviewer"][0]
    assert teamviewer["vendor_n"] == "teamviewer"
    assert teamviewer["product_n"] == "*", "option A : alerte au niveau vendor"


def test_teamviewer_sort_en_p0(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer"])
    alerts = _by_id(pipeline.evaluate(loaded, technos, enrich=False))
    alert = alerts[TEAMVIEWER]
    assert alert["priority"] == scoring.P0, alert["reasons"]
    assert alert["kev"] == 0, "le cas d ecole est bien hors KEV"
    assert alert["epss"] < 0.5, "EPSS seul ne suffirait pas"
    assert alert["cvss"] == 10.0
    assert any("mure" in reason for reason in alert["reasons"])


def test_vague_php_au_moins_p1(loaded):
    technos = pipeline.resolve_technos(loaded, ["php"])
    alerts = _by_id(pipeline.evaluate(loaded, technos, enrich=False))
    for cve_id in PHP_WAVE:
        assert cve_id in alerts, "%s non detectee" % cve_id
        assert alerts[cve_id]["priority"] in (scoring.P0, scoring.P1), alerts[cve_id]["reasons"]
    assert alerts["CVE-2026-115560"]["priority"] == scoring.P1  # EPSS 0.881 + CVSS 9.2
    assert alerts["CVE-2026-129481"]["priority"] == scoring.P1  # CVSS 9.2, EPSS 0.086


def test_php2shell_kev_sort_en_p0(loaded):
    technos = pipeline.resolve_technos(loaded, ["php"])
    alerts = _by_id(pipeline.evaluate(loaded, technos, enrich=False))
    assert alerts[PHP2SHELL]["priority"] == scoring.P0
    assert alerts[PHP2SHELL]["kev"] == 1


def test_idempotence_une_cve_une_alerte(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    alerts = pipeline.evaluate(loaded, technos, enrich=False)
    first = pipeline.persist(loaded, alerts)
    second = pipeline.persist(loaded, alerts)
    assert first == 5, first
    assert second == 0, second
    total = loaded.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert total == 5


def test_p2_jamais_persistee(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    alerts = pipeline.evaluate(loaded, technos, enrich=False)
    p2 = [a for a in alerts if a["priority"] == scoring.P2]
    pipeline.persist(loaded, alerts)
    for alert in p2:
        row = loaded.execute("SELECT 1 FROM alerts WHERE cve_id=?", (alert["id"],)).fetchone()
        assert row is None


def test_frankenphp_n_est_pas_php(loaded):
    """Le CPE range FrankenPHP sous vendor=php : ce n'est pas le langage."""
    loaded.execute("INSERT INTO cve_products (cve_id, vendor_n, product_n, source) "
                   "VALUES ('CVE-2026-125690', 'php', 'frankenphp', 'nvd')")
    loaded.commit()
    technos = pipeline.resolve_technos(loaded, ["php"])
    labels = pipeline._matching_labels(loaded, TEAMVIEWER, technos)
    assert labels == [], labels
