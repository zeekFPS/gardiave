# cve-watch

Veille de failles par techno, avec des alertes **rares mais justes**.
Sprint 0 : ingestion, catalogue CPE, scoring, `--dry-run`, API, Docker. L'UI React arrive au Sprint 1.

Licence MIT. Dépôt local uniquement pour l'instant (`~/projets/veille-cve`) : rien n'est poussé sur GitHub.

## Le problème

Les failles critiques arrivent dispersées, en anglais, et tout le monde relaie la même news 6 h plus tard.
Un outil qui alerte sur tout ne sert à rien. Le pari de cve-watch : **une CVE = au maximum une alerte**, et une alerte seulement si elle est vraiment actionnable.

Cas d'école : **CVE-2026-125690** (TeamViewer, 07/12/2026, CVSS 10, RCE non authentifiée, corrigée en 15.84.7).
EPSS 0.0742, absente du KEV, et **aucun CPE NVD** (`cpe:2.3:a:teamviewer:*` n'existe pas pour cette CVE).
Un outil qui matche les versions rate ce cas. cve-watch sort cette CVE en P0.

## Option A : alerte par techno, pas de matching de version

Une techno surveillée est un couple `vendor:product`, et le matching se fait **au niveau vendor** (prefixe de token).
`php` couvre `php` et `php_group`, jamais `phpmyadmin`. `teamviewer` couvre tous ses produits, quel que soit le CPE.
On ne compare jamais les numéros de version : trop fragile, et le cas TeamViewer prouve que ça rate.

## Démarrage

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env                     # renseigner TEAMS_WEBHOOK_URL / NVD_API_KEY
.venv/bin/python -m app.cli init
.venv/bin/python -m app.cli fetch --year 2026      # KEV + NVD gz (~42 Mo) + EPSS bulk (~2,9 Mo)
.venv/bin/python -m app.cli ingest --all --year 2026
.venv/bin/python -m app.cli catalog
.venv/bin/python -m app.cli dry-run --technos teamviewer,php --since 2026-11-01
```

Docker (port 8080 : 8000 et 10000 sont déjà pris sur le VPS) :

```bash
sudo docker compose -p veille-cve up -d --build
curl http://127.0.0.1:8080/health
# ingestion dans le conteneur :
sudo docker compose -p veille-cve run --rm cve-watch python -m app.cli fetch --year 2026
```

## Commandes

| Commande | Effet |
|---|---|
| `init` | crée la base SQLite |
| `fetch` | télécharge KEV, NVD gz de l'année, EPSS bulk |
| `ingest` | charge les fichiers locaux (upsert idempotent) |
| `catalog` | reconstruit le catalogue `vendor:product` |
| `dry-run --technos a,b --since AAAA-MM-JJ` | rejoue l'historique, n'écrit ni ne pousse rien (sauf `--persist`) |
| `once --technos a,b` | un cycle complet : score + persistance + push Teams |
| `serve` | API FastAPI + cron interne APScheduler |

## Scoring

| Priorité | Règle |
|---|---|
| P0 | dans le KEV |
| P0 | EPSS >= 0.9 |
| P0 | CVSS 10 sur une **CVE mûre** (publiée depuis >= 24 h **et** versions affectées documentées) |
| P0 | advisory éditeur critique (CNA éditeur, CVSS >= 9.5, versions documentées) |
| P1 | CVSS >= 9 |
| P1 | EPSS >= 0.5 |
| P2 | le reste : stocké, consultable, jamais poussé |

La règle « CVSS 10 + CVE mûre » existe parce que l'EPSS seul rate les CVSS 10 frais (0.0742 pour TeamViewer au 11/12).
Seuils surchargeables par `.env` (`EPSS_P0`, `EPSS_P1`, `CVSS_P0`, `CVSS_P1`, `CVE_MATURE_HOURS`).

Idempotence : `alerts.cve_id` est `UNIQUE`. Rejouer un cycle ne crée aucune alerte en double, et une CVE déjà alertée en P1 ne repasse pas en P0 plus tard : c'est voulu (une CVE = une alerte).

## Données (vérifiées le 11/12/2026)

- Feed NVD 2.0 2026 : 109 620 CVE, 108 094 après retrait des `Rejected` ; 6 790 triplets CPE `vulnerable=true` dont **6 785 couples `vendor:product`** et 2 257 vendors.
- KEV : **1 826 entrées** (release du 2026-12-11T20:18Z).
- EPSS bulk : 425 631 lignes (2026-12-11).
- Catalogue local après fusion CPE + KEV + `affected` CNA : **34 226 couples, 12 053 vendors** (le CPE seul ne suffit pas : la CVE TeamViewer n'y est pas).
- Base après ingestion : 109 672 CVE, 254 856 liens CVE-produit.

Sources : `https://www.cisa.gov/.../known_exploited_vulnerabilities.json`, `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz`, `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (ex-cyentia, redirige), `https://cveawg.mitre.org/api/cve/<CVE>`.

## Schéma SQLite

- `cves` : une ligne par CVE (CVSS max, EPSS, KEV, `has_versions`, `vendor_cna`, `enriched`).
- `cve_products` : liens CVE -> `(vendor_n, product_n)` normalisés, avec la source (`nvd`, `kev`, `cve5`).
- `technos` : catalogue dérivé de `cve_products` (clé `vendor_n, product_n`), jamais saisi à la main.
- `alerts` : `cve_id UNIQUE`, priorité, raisons JSON, technos concernées.
- `runs` : trace de chaque cycle (compteurs, horodatage).

## Choix pris seul pendant la nuit (à valider)

1. **`sqlite3` de la stdlib, pas SQLModel**. Le schéma tient en 40 lignes, zéro dépendance, et Postgres viendra par un adapter. À revoir si l'on veut des migrations Alembic.
2. **Catalogue élargi au CNA et au KEV**, pas seulement au CPE NVD : c'est la seule façon de rattacher la CVE TeamViewer à une techno.
3. **Matching par préfixe de token** (`php` -> `php`, `php_group`, pas `phpmyadmin`) : compromis entre le vendor strict (rate les variantes) et le `LIKE %php%` (trop bruyant).
4. **« CVE mûre » = 24 h + versions documentées** dans la CVE v5. Une CVE fraîche en CVSS 10 reste P1 le temps de la journée.
5. **Enrichissement CVE v5 à la demande**, uniquement pour les CVE candidates (4 req/s vers cveawg.mitre.org, qui n'a pas le quota NVD). Les feeds NVD gz restent la source de masse : pas de rate limit dessus.
6. **Listeners en variable d'env `WATCH_TECHNOS`** au Sprint 0, l'inventaire coché arrive au Sprint 1.
7. **P2 jamais persisté en alerte** : il reste lisible via `/cve/<id>` et le feed, mais ne pollue pas la table `alerts`.
8. **Pas de build React au Sprint 0** : FastAPI sert `ui/dist` dès qu'il existe ; en attendant `/` renvoie un JSON d'état.

## Tests

```bash
.venv/bin/pytest -q      # 17 tests
```

- `test_scoring.py` : chaque règle, seuils exacts (`EPSS 0.899` vs `0.9`, `CVSS 10` fraîche vs mûre, CNA éditeur).
- `test_acceptance.py` : vraies fixtures CVE v5 + vrais scores EPSS. TeamViewer 2026-125690 en P0, vague PHP de novembre en P1, PHP2Shell en P0 via KEV, idempotence, P2 non persisté, filtre de nouveauté (historique jamais alerté, entrée KEV récente alertée, push jamais rejoué), FrankenPHP exclu de `php`.

## API

`GET /health` · `GET /technos?q=&limit=&offset=` · `GET /alerts?priority=&limit=` · `GET /runs` · `GET /cve/{id}` · `GET /docs`

## Filtre de nouveauté (pas d'inondation au premier run)

`persist()` n'insère que les CVE **nouvelles** (`pipeline.is_new`) :
publiées dans les `NEW_WINDOW_HOURS` (défaut **720 h = 30 j**), ou entrées au KEV
dans cette fenêtre. Le reste est consultable (`/cve/<id>`, feed) mais ne part
jamais en alerte.

Mesuré le 12/12 sur `php` + `teamviewer` en base réelle : **16 CVE au-dessus du
seuil, 8 poussées, 8 ignorées**. Poussées = TeamViewer (07/12) + la vague PHP du
19/11. Ignorées = `CVE-2012-1823`, `CVE-2019-11043`, `CVE-2024-4577`,
PHP2Shell (21/10), etc.

`notified` (colonne `alerts`) garantit qu'une alerte déjà poussée ne repart
jamais. `--backfill` sur `dry-run --persist` force la persistance de l'historique
si on le veut explicitement.

**Défaut restant** : une vague éditeur (PHP du 19/11 = 7 CVE) produit 7 lignes le
même jour. Il faut un regroupement par techno et par jour dans le message
(« PHP : 7 failles critiques, correctif 8.4.28 ») avant le push Teams.

## Cron interne

APScheduler, `CronTrigger(day_of_week="mon-fri", hour="8-20", minute=0, tz=Europe/Paris)` : rien la nuit ni le week-end.

## Reste à faire

- Sprint 1 : UI React/Vite, combobox virtualisée sur les 34 k couples, page de coche, inventaire persistant (`POST /inventory`).
- Sprint 2 : push Teams réellement testé (webhook à créer côté Workflows), récap matinal P1, états vu/en cours/patché.
- Sprint 3 : OSV pour les libs, RSS éditeurs (dont les bulletins TeamViewer), auth + TLS, migration Azure.
- Nuances connues : `frankenphp` ne remonte plus sous `php` (correctif du 12/12, liste `_BRANDS` dans `app/pipeline.py`) ; une CVE KEV ancienne (sans date NVD) passe le filtre `--since` ; le feed NVD 2025 n'est pas encore ingéré.
- **Alerte de rétroactivité** : `persist()` insère toutes les CVE candidates au-dessus du seuil, historiques comprises. Un premier run sur `php` crée 9 alertes P0 dont `CVE-2012-1823` et `CVE-2019-11043`. Le module d'alerte doit filtrer sur `created_at` du run (une CVE n'est alertée que si elle est nouvelle ou nouvellement KEV), sinon la première semaine inonde le channel.
