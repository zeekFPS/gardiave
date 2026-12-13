"""CLI : chaque sous-commande repond et echoue proprement."""
import json

import pytest

from app import cli, config, db


@pytest.fixture()
def cli_db(tmp_path, monkeypatch):
    path = tmp_path / "cli.db"
    monkeypatch.setattr(config, "DB_PATH", path)
    monkeypatch.setattr(config, "RAW_DIR", tmp_path / "raw")
    con = db.connect(path)
    db.init_db(con)
    db.upsert_cve(con, {"id": "CVE-2026-125690", "title": "TV", "cvss": 10.0,
                        "epss": 0.0742, "published": "2026-12-07T10:00:00Z",
                        "kev": 0, "has_versions": 1})
    db.add_products(con, "CVE-2026-125690", [("TeamViewer", "Full Client")], "cve5")
    con.commit()
    con.close()
    return path


def _run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


def test_cli_init(cli_db, capsys):
    code, out = _run(capsys, "init")
    assert code in (0, None)
    assert cli_db.exists()


def test_cli_catalog(cli_db, capsys):
    code, out = _run(capsys, "catalog")
    assert code in (0, None)
    assert "catalogue" in out


def test_cli_dry_run(cli_db, capsys):
    code, out = _run(capsys, "dry-run", "--technos", "teamviewer", "--no-enrich")
    assert code in (0, None)
    assert "CVE-2026-125690" in out
    assert "recap" in out


def test_cli_dry_run_liste_les_technos(cli_db, capsys):
    _, out = _run(capsys, "dry-run", "--technos", "teamviewer,php", "--no-enrich")
    assert "teamviewer" in out and "php" in out


def test_cli_dry_run_persist(cli_db, capsys):
    _run(capsys, "dry-run", "--technos", "teamviewer", "--no-enrich", "--persist")
    con = db.connect(cli_db)
    assert con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    con.close()


def test_cli_dry_run_backfill(cli_db, capsys):
    _, out = _run(capsys, "dry-run", "--technos", "teamviewer", "--no-enrich",
                  "--persist", "--backfill")
    assert "historiques" in out


def test_cli_once_en_dry_run(cli_db, capsys):
    code, out = _run(capsys, "once", "--technos", "teamviewer", "--dry-run")
    assert code in (0, None)
    assert "stats" in out


def test_cli_sous_commande_inconnue(cli_db, capsys):
    with pytest.raises(SystemExit):
        cli.main(["commande-bidon"])
