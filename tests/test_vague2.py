"""Tests de la vague 2 : canaux, cycle, suivi, detection, avis, export, utilisateurs."""
import json

import pytest

from app import (advisories, channels, config, db, detect, export, tracking,
                 users, util)


# --- canaux ---------------------------------------------------------------

def test_seal_et_unseal_aller_retour(monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "motdepasse-de-test")
    value = "https://hooks.example.com/services/abc123"
    sealed = channels.seal(value)
    assert value not in sealed
    assert channels.unseal(sealed) == value


def test_unseal_sans_mot_de_passe_ne_rend_rien(con, monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "abc")
    sealed = channels.seal("https://x.example/hook")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "autre")
    assert channels.unseal(sealed) == ""


def test_set_channel_et_statut(con, monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "pw-de-test")
    channels.set_channel(con, "teams", "https://hooks.example.com/teams")
    status = {c["key"]: c for c in channels.channel_status(con)}
    assert status["teams"]["linked"] is True
    assert status["teams"]["source"] == "ui"


def test_clear_channel(con, monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "pw-de-test")
    channels.set_channel(con, "slack", "https://hooks.example.com/slack")
    channels.clear_channel(con, "slack")
    status = {c["key"]: c for c in channels.channel_status(con)}
    assert status["slack"]["linked"] is False


def test_seal_refuse_sans_mot_de_passe(monkeypatch):
    """Sans cle de chiffrement, on refuse plutot que de stocker un webhook mort."""
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
    with pytest.raises(ValueError):
        channels.seal("https://x.example/hook")


def test_clear_channel_efface_aussi_la_config(con, monkeypatch):
    """Un canal delie depuis l'UI ne doit pas rester 'connecte' jusqu'au reboot."""
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "pw-de-test")
    monkeypatch.setattr(config, "SLACK_WEBHOOK_URL", "")
    channels.set_channel(con, "slack", "https://hooks.example.com/slack")
    channels.apply_to_config(con)
    assert config.SLACK_WEBHOOK_URL
    channels.clear_channel(con, "slack")
    assert config.SLACK_WEBHOOK_URL == ""
    status = {c["key"]: c for c in channels.channel_status(con)}
    assert status["slack"]["linked"] is False


def test_canal_inconnu_refuse(con):
    with pytest.raises(ValueError):
        channels.set_channel(con, "icq", "https://x.example")


def test_apply_to_config_injecte(con, monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(config, "TEAMS_WEBHOOK_URL", "")
    channels.set_channel(con, "teams", "https://hooks.example.com/teams")
    channels.apply_to_config(con)
    assert config.TEAMS_WEBHOOK_URL == "https://hooks.example.com/teams"


def test_quatre_canaux_declares():
    keys = [c["key"] for c in channels.CHANNELS]
    assert keys == ["teams", "slack", "discord", "mail"]


# --- frequence ------------------------------------------------------------

def test_schedule_defaut(con, monkeypatch):
    monkeypatch.setattr(config, "SCHEDULE_KEY", "1h")
    assert channels.get_schedule(con) == "1h"


def test_schedule_set_et_get(con):
    channels.set_schedule(con, "15m")
    assert channels.get_schedule(con) == "15m"


def test_schedule_invalide(con):
    with pytest.raises(ValueError):
        channels.set_schedule(con, "3s")


def test_sept_frequences():
    assert len(channels.SCHEDULES) == 7
    assert channels.SCHEDULE_MINUTES["1w"] == 10080


# --- suivi d'etat ---------------------------------------------------------

def test_etats_possibles():
    assert tracking.STATUS_KEYS == ["nouvelle", "en_cours", "patchee", "ignoree"]


def test_set_status_cree_puis_met_a_jour(con):
    con.execute("INSERT INTO alerts (cve_id, priority, created_at) VALUES ('CVE-1','P0','x')")
    con.commit()
    tracking.set_status(con, "CVE-1", "en_cours", by="paul")
    assert tracking.statuses(con, ["CVE-1"])["CVE-1"]["status"] == "en_cours"
    tracking.set_status(con, "CVE-1", "patchee", by="paul")
    assert tracking.statuses(con, ["CVE-1"])["CVE-1"]["status"] == "patchee"


def test_statut_inconnu_refuse(con):
    with pytest.raises(ValueError):
        tracking.set_status(con, "CVE-1", "peut_etre")


def test_ensure_rows_remplit_les_anciennes(con):
    con.execute("INSERT INTO alerts (cve_id, priority, created_at) VALUES ('CVE-2','P1','x')")
    con.commit()
    tracking.ensure_rows(con)
    assert tracking.counts(con)["nouvelle"] == 1


def test_backlog_exclut_les_traitees(con):
    con.executemany("INSERT INTO alerts (cve_id, priority, created_at) VALUES (?,?,'x')",
                    [("CVE-1", "P0"), ("CVE-2", "P1")])
    con.commit()
    tracking.set_status(con, "CVE-1", "patchee")
    backlog = tracking.backlog(con)
    assert [row["cve_id"] for row in backlog] == ["CVE-2"]


# --- detection d'inventaire ----------------------------------------------

def test_requirements_txt():
    text = "django==4.2.1\nrequests>=2.31\n# commentaire\n-r base.txt\n-e .\npillow[xml]\n"
    assert detect.detect_requirements_txt(text) == ["django", "requests", "pillow"]


def test_package_json():
    text = json.dumps({"dependencies": {"react": "^19", "lodash": "4"},
                       "devDependencies": {"vitest": "1"}})
    assert detect.detect_package_json(text) == ["lodash", "react", "vitest"]


def test_composer_json_ignore_php():
    text = json.dumps({"require": {"php": ">=8.1", "ext-json": "*", "monolog/monolog": "^3"}})
    assert detect.detect_composer_json(text) == ["monolog"]


def test_go_mod():
    text = "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/net v0.1.0\n)\n"
    assert "gin" in detect.detect_go_mod(text)
    assert "net" in detect.detect_go_mod(text)


def test_gemfile():
    text = "source 'https://rubygems.org'\ngem 'rails', '~> 7.0'\ngem \"puma\"\n"
    assert detect.detect_gemfile(text) == ["puma", "rails"]


def test_csv():
    text = "techno,note\nnginx,serveur web\nredis,cache\n"
    assert detect.detect_csv(text) == ["nginx", "redis"]


def test_detect_choisit_par_nom_de_fichier():
    result = detect.detect("src/requirements.txt", "flask==3.0\n")
    assert result["ecosystem"] == "PyPI"
    assert result["packages"] == ["flask"]


def test_format_inconnu_ne_plante_pas():
    result = detect.detect("notes.txt", "du texte")
    assert result["count"] == 0 and "error" in result


def test_to_families_mappe_les_connus():
    families = detect.to_families(["django", "psycopg2", "un-paquet-inconnu"])
    assert "django" in families
    assert "postgresql" in families
    assert "un-paquet-inconnu" in families


# --- avis editeurs -------------------------------------------------------

RSS = """<?xml version="1.0"?>
<rss version="2.0"><channel>
<item><title>PHP 8.4.28 security release</title><link>https://php.net/a</link>
<description>Fixes CVE-2026-115560 in the session serializer.</description>
<pubDate>Thu, 19 Nov 2026 10:00:00 GMT</pubDate></item>
<item><title>New conference announced</title><link>https://php.net/b</link>
<description>Nothing about bugs.</description></item>
</channel></rss>"""


def test_parse_feed_filtre_par_mot_cle():
    entries = advisories.parse_feed(RSS, ("security", "vulnerab"))
    assert len(entries) == 1
    assert entries[0]["cves"] == ["CVE-2026-115560"]


def test_parse_feed_sans_filtre_garde_tout():
    assert len(advisories.parse_feed(RSS, ())) == 2


def test_parse_feed_illisible():
    assert advisories.parse_feed("<pas du xml", ()) == []


def test_store_et_recent(con):
    entries = advisories.parse_feed(RSS, ())
    assert advisories.store(con, "php", entries) == 2
    rows = advisories.recent(con)
    assert len(rows) == 2
    assert rows[0]["source"] == "php"


def test_store_est_idempotent(con):
    entries = advisories.parse_feed(RSS, ())
    advisories.store(con, "php", entries)
    advisories.store(con, "php", entries)
    assert len(advisories.recent(con)) == 2


# --- export ---------------------------------------------------------------

def _prepare(con):
    con.execute("INSERT INTO alerts (cve_id, priority, technos, created_at) "
                "VALUES ('CVE-2026-1','P0','[\"php\"]','x')")
    con.execute("INSERT INTO inventory (techno) VALUES ('php')")
    con.commit()
    tracking.ensure_rows(con)


def test_markdown_contient_les_sections(con):
    _prepare(con)
    md = export.build_markdown(con)
    assert "# Rapport Gardiave" in md
    assert "Périmètre surveillé" in md
    assert "CVE-2026-1" in md
    assert "Suivi" in md


def test_pdf_est_un_pdf_valide(con):
    _prepare(con)
    pdf = export.build_pdf(con)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"/Type /Page" in pdf


def test_pdf_garde_les_accents(con):
    _prepare(con)
    pdf = export.build_pdf(con)
    assert b"G\\351n\\351r\\351" in pdf  # "Généré" en octal cp1252


def test_markdown_vers_texte_retire_les_liens(con):
    plain = export._markdown_to_plain("# T\n| a | b |\n|---|---|\n| [C](http://x) | y |")
    assert "[" not in plain
    assert "C" in plain and "y" in plain


# --- utilisateurs ---------------------------------------------------------

def test_hash_et_verify():
    stored = users.hash_password("motdepasse")
    assert users.verify_password("motdepasse", stored) is True
    assert users.verify_password("faux", stored) is False


def test_create_user_et_authenticate(con):
    users.create_user(con, "Paul", "motdepasse123", display_name="Paul-Victor", role="admin")
    found = users.authenticate(con, "paul", "motdepasse123")
    assert found["role"] == "admin"
    assert users.authenticate(con, "paul", "mauvais") is None


def test_mot_de_passe_trop_court(con):
    with pytest.raises(ValueError):
        users.create_user(con, "x", "court")


def test_role_inconnu(con):
    with pytest.raises(ValueError):
        users.create_user(con, "x", "motdepasse1", role="superadmin")


def test_perimetre_par_equipe(con):
    users.set_team_scope(con, "dev", ["php", "nginx"])
    assert users.team_scope(con, "dev") == ["nginx", "php"]
    users.set_team_scope(con, "dev", ["php"])
    assert users.team_scope(con, "dev") == ["php"]


def test_delete_user(con):
    users.create_user(con, "tmp", "motdepasse1")
    assert users.delete_user(con, "tmp") is True
    assert users.user_count(con) == 0
