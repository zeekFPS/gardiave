"""Tests du module OSV et du scheduler."""
import json

import pytest

from app import config, db, osv, pipeline, scheduler


# --- OSV : parsing --------------------------------------------------------

@pytest.mark.parametrize("label,expected", [
    ("npm:lodash@4.17.15", ("npm", "lodash", "4.17.15")),
    ("pypi:requests", ("PyPI", "requests", None)),
    ("python:django@4.2", ("PyPI", "django", "4.2")),
    ("maven:org.apache.logging.log4j:log4j-core@2.14.1",
     ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")),
    ("go:github.com/gin-gonic/gin@1.7", ("Go", "github.com/gin-gonic/gin", "1.7")),
    ("rust:tokio@1.0", ("crates.io", "tokio", "1.0")),
])
def test_parse_package_valide(label, expected):
    assert osv.parse_package(label) == expected


@pytest.mark.parametrize("label", [
    "teamviewer", "php", "vendor:product", "npm:", ":lodash", "inconnu:x@1.0", "",
])
def test_parse_package_refuse(label):
    assert osv.parse_package(label) is None


def test_severity_vers_cvss():
    assert osv.SEVERITY_TO_CVSS["CRITICAL"] == 9.5
    assert osv.SEVERITY_TO_CVSS["HIGH"] == 8.0
    assert osv.SEVERITY_TO_CVSS["MODERATE"] == 5.5


# --- OSV : requete --------------------------------------------------------

class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("HTTP %s" % self.status_code)

    def json(self):
        return self._payload


def test_query_normalise_un_avis(monkeypatch):
    payload = {"vulns": [{
        "id": "GHSA-29mw-wpgm-hmr9",
        "aliases": ["CVE-2020-28500"],
        "summary": "ReDoS in lodash",
        "published": "2021-02-15T11:15:00Z",
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"ranges": [{"events": [{"fixed": "4.17.21"}]}]}],
    }]}
    monkeypatch.setattr(osv.httpx, "post", lambda *a, **k: FakeResponse(payload))
    results = osv.query("npm", "lodash", "4.17.15")
    assert len(results) == 1
    avis = results[0]
    assert avis["id"] == "CVE-2020-28500"          # la CVE, pas le GHSA
    assert avis["osv_id"] == "GHSA-29mw-wpgm-hmr9"
    assert avis["cvss"] == 5.5
    assert avis["fixed_versions"] == ["4.17.21"]
    assert avis["package"] == "npm:lodash@4.17.15"


def test_query_sans_alias_cve_garde_ghsa(monkeypatch):
    payload = {"vulns": [{"id": "GHSA-xxxx", "aliases": ["OSV-2021-1"],
                          "summary": "x", "database_specific": {"severity": "LOW"}}]}
    monkeypatch.setattr(osv.httpx, "post", lambda *a, **k: FakeResponse(payload))
    assert osv.query("npm", "x", "1.0")[0]["id"] == "GHSA-xxxx"


def test_query_liste_vide(monkeypatch):
    monkeypatch.setattr(osv.httpx, "post", lambda *a, **k: FakeResponse({}))
    assert osv.query("npm", "x", "1.0") == []


def test_query_echec_reseau_ne_leve_pas(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("reseau mort")
    monkeypatch.setattr(osv.httpx, "post", boom)
    assert osv.query("npm", "x", "1.0") == []


def test_query_http_500_ne_leve_pas(monkeypatch):
    monkeypatch.setattr(osv.httpx, "post", lambda *a, **k: FakeResponse({}, status=500))
    assert osv.query("npm", "x", "1.0") == []


# --- pipeline.osv_alerts --------------------------------------------------

def test_osv_alerts_ignore_les_technos_non_paquet(monkeypatch):
    appels = []
    monkeypatch.setattr(osv, "query", lambda *a: appels.append(a) or [])
    pipeline.osv_alerts(["php", "teamviewer", "nginx"])
    assert appels == []


def test_osv_alerts_transforme_en_alerte(monkeypatch):
    monkeypatch.setattr(osv, "query", lambda *a: [{
        "id": "CVE-2021-23337", "title": "Command Injection in lodash", "cvss": 8.0,
        "severity": "HIGH", "published": "2021-02-15T00:00:00Z",
        "fixed_versions": ["4.17.21"], "package": "npm:lodash@4.17.15"}])
    alerts = pipeline.osv_alerts(["npm:lodash@4.17.15"])
    assert len(alerts) == 1
    assert alerts[0]["id"] == "CVE-2021-23337"
    assert alerts[0]["technos"] == ["npm:lodash@4.17.15"]
    assert alerts[0]["priority"] in ("P0", "P1")
    assert pipeline.fixed_versions(alerts[0]) == ["4.17.21"]


# --- scheduler ------------------------------------------------------------

def test_watch_list_lit_l_inventaire(con):
    con.execute("INSERT INTO inventory (techno) VALUES ('php')")
    con.execute("INSERT INTO inventory (techno) VALUES ('nginx')")
    con.commit()
    assert scheduler.watch_list(con) == ["nginx", "php"]


def test_watch_list_repli_sur_la_variable(con, monkeypatch):
    monkeypatch.setattr(config, "WATCH_TECHNOS", "teamviewer,php")
    assert scheduler.watch_list(con) == ["teamviewer", "php"]


def test_watch_list_inventaire_prioritaire(con, monkeypatch):
    monkeypatch.setattr(config, "WATCH_TECHNOS", "teamviewer")
    con.execute("INSERT INTO inventory (techno) VALUES ('php')")
    con.commit()
    assert scheduler.watch_list(con) == ["php"]


def test_watch_list_vide(con, monkeypatch):
    monkeypatch.setattr(config, "WATCH_TECHNOS", "")
    assert scheduler.watch_list(con) == []


def test_scheduler_a_un_job(monkeypatch):
    monkeypatch.setattr(config, "SCHEDULE_HOURS", "8-20")
    sched = scheduler.build_scheduler("1h")
    jobs = sched.get_jobs()
    assert len(jobs) == 1 and jobs[0].id == "collecte"


def test_trigger_intervalle_sous_l_heure():
    trigger = scheduler.build_trigger("1m")
    assert trigger.interval.total_seconds() == 60


def test_trigger_cron_au_dela():
    trigger = scheduler.build_trigger("1d")
    assert "hour='8'" in str(trigger) or "hour=8" in str(trigger)


def test_business_hours():
    """Un intervalle de 1 min ne doit pas reveiller la nuit."""
    from datetime import datetime as dt
    from zoneinfo import ZoneInfo

    class FakeNow(dt):
        @classmethod
        def now(cls, tz=None):
            return dt(2026, 12, 14, 3, 0, tzinfo=ZoneInfo("Europe/Paris"))

    import app.scheduler as sch
    real = sch.datetime
    sch.datetime = FakeNow
    try:
        assert sch.business_hours_now() is False
    finally:
        sch.datetime = real


def test_osv_high_plancher_a_p1(monkeypatch):
    """Un avis HIGH sur une dependance ne doit pas tomber en P2 (invisible)."""
    monkeypatch.setattr(osv, "query", lambda *a: [{
        "id": "CVE-2021-23337", "title": "x", "cvss": 8.0, "severity": "HIGH",
        "published": "2021-02-15T00:00:00Z", "fixed_versions": ["4.17.21"],
        "package": "npm:lodash@4.17.15"}])
    alert = pipeline.osv_alerts(["npm:lodash@4.17.15"])[0]
    assert alert["priority"] == "P1"
    assert any("OSV" in r for r in alert["reasons"])


def test_osv_low_reste_p2(monkeypatch):
    monkeypatch.setattr(osv, "query", lambda *a: [{
        "id": "GHSA-1", "title": "x", "cvss": 3.0, "severity": "LOW",
        "published": "2021-02-15T00:00:00Z", "fixed_versions": [], "package": "npm:x@1"}]),
    alert = pipeline.osv_alerts(["npm:x@1"])[0]
    assert alert["priority"] == "P2"


def test_job_appelle_run_cycle(monkeypatch, tmp_path):
    from app import config as cfg
    monkeypatch.setattr(cfg, "DB_PATH", tmp_path / "sched.db")
    appels = {}
    monkeypatch.setattr(scheduler.pipeline, "run_cycle",
                        lambda con, technos, dry_run=False, refresh_sources=False: (appels.update(
                            {"technos": technos, "dry_run": dry_run,
                             "refresh": refresh_sources}) or ([], {})))
    con = db.connect(cfg.DB_PATH)
    db.init_db(con)
    con.execute("INSERT INTO inventory (techno) VALUES ('php')")
    con.commit()
    con.close()
    import app.scheduler as sch
    monkey_ok = True
    original = sch.business_hours_now
    sch.business_hours_now = lambda: True
    try:
        sch._job()
    finally:
        sch.business_hours_now = original
    assert appels["technos"] == ["php"]
    assert appels["dry_run"] == cfg.DRY_RUN


def test_job_ne_fait_rien_sans_techno(monkeypatch, tmp_path):
    from app import config as cfg
    monkeypatch.setattr(cfg, "DB_PATH", tmp_path / "vide.db")
    monkeypatch.setattr(cfg, "WATCH_TECHNOS", "")
    appels = []
    monkeypatch.setattr(scheduler.pipeline, "run_cycle",
                        lambda *a, **k: appels.append(1) or ([], {}))
    con = db.connect(cfg.DB_PATH)
    db.init_db(con)
    con.close()
    import app.scheduler as sch
    monkey_ok = True
    original = sch.business_hours_now
    sch.business_hours_now = lambda: True
    try:
        sch._job()
    finally:
        sch.business_hours_now = original
    assert appels == []


def test_job_avale_les_exceptions(monkeypatch, tmp_path):
    from app import config as cfg
    monkeypatch.setattr(cfg, "DB_PATH", tmp_path / "boom.db")

    def boom(*a, **k):
        raise RuntimeError("cycle casse")

    monkeypatch.setattr(scheduler.pipeline, "run_cycle", boom)
    con = db.connect(cfg.DB_PATH)
    db.init_db(con)
    con.execute("INSERT INTO inventory (techno) VALUES ('php')")
    con.commit()
    con.close()
    import app.scheduler as sch
    monkey_ok = True
    original = sch.business_hours_now
    sch.business_hours_now = lambda: True
    try:
        sch._job()
    finally:
        sch.business_hours_now = original  # ne doit pas lever
