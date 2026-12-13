"""Acces SQLite (stdlib, pas d ORM : le schema tient en 40 lignes, voir README)."""
import sqlite3
from pathlib import Path

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS technos (
  id INTEGER PRIMARY KEY,
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  cpe TEXT,
  sources TEXT,
  vendor_n TEXT NOT NULL,
  product_n TEXT NOT NULL,
  UNIQUE(vendor_n, product_n)
);
CREATE TABLE IF NOT EXISTS cves (
  id TEXT PRIMARY KEY,
  title TEXT,
  description TEXT,
  published TEXT,
  last_modified TEXT,
  cvss REAL,
  cvss_version TEXT,
  severity TEXT,
  epss REAL,
  epss_date TEXT,
  kev INTEGER DEFAULT 0,
  kev_date TEXT,
  kev_ransomware TEXT,
  vendor_cna INTEGER DEFAULT 0,
  has_versions INTEGER DEFAULT 0,
  affected_json TEXT,
  enriched INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cves_pub ON cves(published);
CREATE TABLE IF NOT EXISTS cve_products (
  cve_id TEXT NOT NULL,
  vendor_n TEXT NOT NULL,
  product_n TEXT NOT NULL,
  source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cp_vp ON cve_products(vendor_n, product_n);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cp_uniq ON cve_products(cve_id, vendor_n, product_n, source);
CREATE INDEX IF NOT EXISTS idx_cp_cve ON cve_products(cve_id);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY,
  cve_id TEXT NOT NULL UNIQUE,
  priority TEXT NOT NULL,
  reasons TEXT,
  technos TEXT,
  created_at TEXT NOT NULL,
  notified INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY,
  started_at TEXT,
  finished_at TEXT,
  stats TEXT
);
CREATE TABLE IF NOT EXISTS inventory (
  techno TEXT PRIMARY KEY,
  added_at TEXT
);
-- Configuration persistee (cle/valeur) : frequence du cycle, canaux, seuils.
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);
-- Suivi d'etat des alertes : chaque CVE alertee a un statut et un responsable.
CREATE TABLE IF NOT EXISTS alert_states (
  cve_id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'nouvelle',
  note TEXT,
  updated_by TEXT,
  updated_at TEXT
);
-- Utilisateurs (multi-utilisateurs) : un compte par personne.
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  team TEXT,
  created_at TEXT
);
-- Perimetre par equipe : une equipe surveille ses propres technos.
CREATE TABLE IF NOT EXISTS team_inventory (
  team TEXT NOT NULL,
  techno TEXT NOT NULL,
  added_at TEXT,
  PRIMARY KEY (team, techno)
);
-- Avis editeurs (bulletins hors CVE).
CREATE TABLE IF NOT EXISTS advisories (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  vendor TEXT,
  title TEXT,
  url TEXT,
  published TEXT,
  severity TEXT,
  summary TEXT,
  fetched_at TEXT
);
"""


# Colonnes ajoutees apres coup : ALTER TABLE tolere si elles existent deja.
MIGRATIONS = [
    ("alerts", "status", "TEXT DEFAULT 'nouvelle'"),
    ("alerts", "techno_key", "TEXT"),
]


def connect(path=None):
    db_path = Path(path or config.DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path), timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def init_db(con):
    con.executescript(SCHEMA)
    for table, column, ddl in MIGRATIONS:
        try:
            con.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, ddl))
        except sqlite3.OperationalError:
            pass  # colonne deja presente : c'est le cas normal au 2e demarrage
    con.commit()


def get_setting(con, key, default=None):
    row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(con, key, value):
    con.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))
    con.commit()


def get_settings(con, keys):
    rows = con.execute("SELECT key, value FROM settings WHERE key IN (%s)"
                       % ",".join("?" for _ in keys), list(keys)).fetchall()
    return {row["key"]: row["value"] for row in rows}


def upsert_cve(con, cve):
    """cve : dict deja normalise par les ingesteurs (cles = colonnes cves)."""
    cols = ["id", "title", "description", "published", "last_modified", "cvss", "cvss_version",
            "severity", "epss", "epss_date", "kev", "kev_date", "kev_ransomware", "vendor_cna",
            "has_versions", "affected_json", "enriched"]
    values = [cve.get(c) for c in cols]
    placeholders = ",".join("?" for _ in cols)
    assignments = ",".join("%s=excluded.%s" % (c, c) for c in cols[1:])
    con.execute("INSERT INTO cves (%s) VALUES (%s) ON CONFLICT(id) DO UPDATE SET %s"
                % (",".join(cols), placeholders, assignments), values)


def add_products(con, cve_id, products, source):
    """products : iterable de (vendor, product) bruts ; normalisation ici."""
    from .util import normalize
    seen = set()
    for vendor, product in products:
        vn, pn = normalize(vendor), normalize(product)
        if not vn or not pn or (vn, pn) in seen:
            continue
        seen.add((vn, pn))
        con.execute("INSERT OR IGNORE INTO cve_products (cve_id, vendor_n, product_n, source) VALUES (?,?,?,?)",
                    (cve_id, vn, pn, source))
