"""Tests unitaires du scoring : chaque regle, seuils et cas limites."""
from datetime import timedelta

import pytest

from app import scoring, util


def make(**kwargs):
    base = {"id": "CVE-2026-0001", "kev": 0, "epss": None, "cvss": None,
            "published": util.iso(util.now_utc() - timedelta(days=5)),
            "has_versions": 1, "vendor_cna": 0}
    base.update(kwargs)
    return base


def test_kev_est_p0():
    priority, reasons = scoring.score(make(kev=1, cvss=5.0, epss=0.01))
    assert priority == scoring.P0
    assert any("KEV" in r for r in reasons)


def test_epss_090_est_p0():
    assert scoring.score(make(epss=0.90, cvss=4.0))[0] == scoring.P0
    assert scoring.score(make(epss=0.899, cvss=4.0))[0] == scoring.P1  # EPSS >= 0.5
    assert scoring.score(make(epss=0.4, cvss=4.0))[0] == scoring.P2


def test_cvss_10_mure_est_p0():
    assert scoring.score(make(cvss=10.0, has_versions=1))[0] == scoring.P0


def test_cvss_10_fraiche_n_est_pas_p0():
    fresh = make(cvss=10.0, published=util.iso(util.now_utc() - timedelta(hours=2)))
    priority, reasons = scoring.score(fresh)
    assert priority == scoring.P1, reasons


def test_cvss_10_sans_versions_n_est_pas_p0():
    assert scoring.score(make(cvss=10.0, has_versions=0))[0] == scoring.P1


def test_advisory_editeur_critique_est_p0():
    assert scoring.score(make(cvss=9.8, vendor_cna=1))[0] == scoring.P0
    assert scoring.score(make(cvss=9.8, vendor_cna=0))[0] == scoring.P1


def test_cvss_9_est_p1_et_9_0_limite():
    assert scoring.score(make(cvss=9.2))[0] == scoring.P1
    assert scoring.score(make(cvss=8.9))[0] == scoring.P2


def test_epss_05_est_p1():
    assert scoring.score(make(epss=0.51))[0] == scoring.P1
    assert scoring.score(make(epss=0.49))[0] == scoring.P2


def test_rien_est_p2_silencieux():
    priority, reasons = scoring.score(make(cvss=7.5, epss=0.1))
    assert priority == scoring.P2
    assert reasons == ["sous les seuils"]


def test_p0_prioritaire_sur_p1():
    priority, reasons = scoring.score(make(cvss=10.0, epss=0.95))
    assert priority == scoring.P0
    assert len(reasons) >= 2


def test_age_inconnu_ne_rend_pas_mure():
    assert scoring.is_mature(make(published=None)) is False
