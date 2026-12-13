"""Scoring : seuils exacts, combinaisons de signaux, cas limites."""
from datetime import timedelta

import pytest

from app import scoring, util


def make(**kw):
    base = {"id": "CVE-2026-0001", "kev": 0, "epss": None, "cvss": None,
            "published": util.iso(util.now_utc() - timedelta(days=5)),
            "has_versions": 1, "vendor_cna": 0}
    base.update(kw)
    return base


@pytest.mark.parametrize("epss,expected", [
    (0.999, scoring.P0),
    (0.9, scoring.P0),
    (0.8999, scoring.P1),
    (0.5, scoring.P1),
    (0.4999, scoring.P2),
    (0.0, scoring.P2),
])
def test_seuil_epss(epss, expected):
    assert scoring.score(make(epss=epss, cvss=5.0))[0] == expected


@pytest.mark.parametrize("cvss,expected", [
    (10.0, scoring.P0),
    (9.9, scoring.P1),
    (9.0, scoring.P1),
    (8.9, scoring.P2),
    (0.0, scoring.P2),
])
def test_seuil_cvss(cvss, expected):
    assert scoring.score(make(cvss=cvss))[0] == expected


def test_kev_prime_sur_tout():
    priority, reasons = scoring.score(make(kev=1, cvss=1.0, epss=0.001, has_versions=0))
    assert priority == scoring.P0
    assert "KEV" in reasons[0]


def test_tous_les_signaux_accumulent_les_raisons():
    priority, reasons = scoring.score(make(kev=1, epss=0.99, cvss=10.0))
    assert priority == scoring.P0
    assert len(reasons) == 3


def test_cve_mure_exige_versions_et_age():
    assert scoring.is_mature(make(cvss=10.0)) is True
    assert scoring.is_mature(make(cvss=10.0, has_versions=0)) is False
    recent = make(cvss=10.0, published=util.iso(util.now_utc() - timedelta(hours=1)))
    assert scoring.is_mature(recent) is False


def test_cve_sans_date_n_est_pas_mure():
    assert scoring.is_mature(make(published=None)) is False


def test_cvss_10_mure_sans_versions_reste_p1():
    assert scoring.score(make(cvss=10.0, has_versions=0))[0] == scoring.P1


def test_advisory_editeur_sous_9_5_est_p1():
    assert scoring.score(make(cvss=9.4, vendor_cna=1))[0] == scoring.P1


def test_advisory_editeur_sans_versions_n_est_pas_p0():
    assert scoring.score(make(cvss=9.8, vendor_cna=1, has_versions=0))[0] == scoring.P1


def test_rien_du_tout_est_p2():
    priority, reasons = scoring.score(make())
    assert priority == scoring.P2
    assert reasons == ["sous les seuils"]


def test_score_value_tri_stable():
    haut = scoring.score_value(make(cvss=9.8, epss=0.9), scoring.P0)
    bas = scoring.score_value(make(cvss=5.0, epss=0.1), scoring.P2)
    assert haut > bas


def test_score_value_sans_donnees():
    assert scoring.score_value({}, scoring.P2) == 0.0


def test_score_accepte_un_dict_vide():
    priority, _ = scoring.score({})
    assert priority == scoring.P2
