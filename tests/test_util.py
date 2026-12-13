"""Tests des utilitaires : normalisation, CPE, dates, HTTP poli."""
from datetime import datetime, timedelta, timezone

import pytest

from app import util


# --- normalize -------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("Apache Struts", "apache_struts"),
    ("struts2", "struts2"),
    ("org.apache.struts", "org_apache_struts"),
    ("Full Client v15.64 (Windows 7 & 8)", "full_client_v15_64_windows_7_and_8"),
    ("  PHP  ", "php"),
    ("A+B/C", "a_b_c"),
    ("a--b", "a_b"),
    ("ÀÉÎ", "aei"),
    ("", ""),
    (None, ""),
])
def test_normalize(raw, expected):
    assert util.normalize(raw) == expected


def test_normalize_and_commercial():
    assert util.normalize("Rock & Roll") == "rock_and_roll"


def test_tokens():
    assert util.tokens("Full Client v15") == ["full", "client", "v15"]
    assert util.tokens("") == []


# --- CPE -------------------------------------------------------------------

def test_parse_cpe_valide():
    parsed = util.parse_cpe("cpe:2.3:a:teamviewer:teamviewer:15.0:*:*:*:*:*:*:*")
    assert parsed == ("a", "teamviewer", "teamviewer")


def test_parse_cpe_os():
    parsed = util.parse_cpe("cpe:2.3:o:linux:linux_kernel:6.1:*:*:*:*:*:*:*")
    assert parsed == ("o", "linux", "linux_kernel")


@pytest.mark.parametrize("bad", ["", None, "cpe:/a:foo:bar", "nonsense", "cpe:2.3:a:onlytwo"])
def test_parse_cpe_invalide(bad):
    assert util.parse_cpe(bad) is None


# --- dates -----------------------------------------------------------------

@pytest.mark.parametrize("raw", [
    "2026-12-07T09:57:03.752Z",
    "2026-12-07T09:57:51.113",
    "2026-12-07",
])
def test_parse_dt_formats(raw):
    dt = util.parse_dt(raw)
    assert dt is not None and dt.year == 2026 and dt.month == 12


def test_parse_dt_naif_devient_utc():
    dt = util.parse_dt("2026-12-07T09:57:51")
    assert dt.tzinfo == timezone.utc


@pytest.mark.parametrize("bad", ["", None, "pas une date", "2026-13-45"])
def test_parse_dt_invalide(bad):
    assert util.parse_dt(bad) is None


def test_iso_et_parse_aller_retour():
    now = util.now_utc()
    assert util.parse_dt(util.iso(now)) == now.replace(microsecond=0)


def test_iso_none():
    assert util.iso(None) is None
    assert util.iso("deja une chaine") == "deja une chaine"


def test_age_hours():
    past = datetime.now(timezone.utc) - timedelta(hours=30)
    assert 29 < util.age_hours(util.iso(past)) < 31


def test_age_hours_sans_date():
    assert util.age_hours(None) is None
    assert util.age_hours("invalide") is None


def test_now_utc_est_conscient():
    assert util.now_utc().tzinfo is not None
