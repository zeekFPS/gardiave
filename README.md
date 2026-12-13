# Gardiave

Veille de failles par techno, avec des alertes **rares mais justes**.
Nom : `gardiave` (0 collision GitHub, libre sur PyPI et npm, vérifié le 13/12/2026).

Licence MIT. Dépôt local pour l'instant (`~/projets/gardiave`) : rien n'est poussé sur GitHub.

## Le problème

Les failles critiques arrivent dispersées, en anglais, et tout le monde relaie la même news 6 h plus tard.
Un outil qui alerte sur tout ne sert à rien. Le pari de Gardiave : **une CVE = au maximum une alerte**, et une alerte seulement si elle est vraiment actionnable.

Cas d'école : **CVE-2026-125690** (TeamViewer, 07/12/2026, CVSS 10, RCE non authentifiée, corrigée en 15.84.7).
EPSS 0.0742, absente du KEV, et **aucun CPE NVD**. Un outil qui matche les versions rate ce cas. Gardiave la sort en P0.

## Ce qui est fait

| Bloc | État |
|---|---|
| Ingestion KEV + EPSS + NVD gz + CVE v5 | fait |
| Catalogue `vendor:product` dérivé du CPE (34 226 couples) | fait |
| Scoring P0/P1/P2 | fait |
| Filtre de nouveauté (30 j, KEV récent) + `notified` | fait |
| **Gateway de notification** (teams / mail / dryrun, stubs slack+discord) | fait |
| **Regroupement par techno** (7 CVE PHP = 1 message) | fait |
| **Versions de correctif extraites** (`lessThan` → « corrigé en 15.84.7 ») | fait |
| **Canaux Slack, Discord** (en plus de Teams/mail) | fait |
| **OSV pour les libs** (`npm:lodash@4.17.15`) | fait |
| API : `/inventory`, `/notify/channels`, `/notify/test` | fait |
| UI React | à faire |

**48 tests** (`pytest -q`), dont les quatre canaux testés contre un vrai serveur HTTP local.

## Démarrage

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env                     # renseigner ADMIN_PASSWORD, TEAMS_WEBHOOK_URL
.venv/bin/python -m app.cli init
.venv/bin/python -m app.cli fetch --year 2026
.venv/bin/python -m app.cli ingest --all --year 2026
.venv/bin/python -m app.cli catalog
.venv/bin/python -m app.cli dry-run --technos teamviewer,php --since 2026-11-01
```

Docker (port 8080 : 8000 et 10000 sont déjà pris sur le VPS) :

```bash
sudo docker compose -p gardiave up -d --build
curl http://127.0.0.1:8080/health
```

## Gateway de notification

Un contrat unique, plusieurs canaux. Un canal en panne ne bloque jamais les autres,
et l'échec est remonté (`Receipt`), jamais avalé.

```
AlertGroup (techno, jour, priorité, CVEs)
        │
        ▼
   Gateway.send(groups) ──► Notifier.send(groups) -> Receipt
        │                         ├── TeamsNotifier (Adaptive Card, Workflows)
        │                         ├── MailNotifier (SMTP)
        │                         └── DryRunNotifier (logs)
        └── stubs déclarés : slack, discord
```

`NOTIFY_CHANNELS=teams,slack,discord,mail` (liste séparée par des virgules). Défaut : `dryrun`.

Chaque canal a sa variable : `TEAMS_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`,
`DISCORD_WEBHOOK_URL`, et SMTP pour le mail. Un canal sans URL est ignoré au démarrage
avec un warning, jamais une erreur.

Points d'attention :
- **Teams** : les Office 365 Connectors (`webhook.office.com`) sont retirés depuis mai 2026.
  On poste une **Adaptive Card** au trigger Workflows « When a Teams webhook request is received ».
  Retry sur 429 et 5xx (3 tentatives), pas de retry sur 400/404.
- **Mail** : désactivé tant que `SMTP_HOST` et `MAIL_TO` sont vides. Un VPS nu qui envoie
  du mail direct finit en spam : il faut SPF + DKIM + DMARC, et de préférence un relais (Brevo, Resend).
  Un `noreply@` qui n'accepte pas de réponse dégrade encore la délivrabilité.

### Regroupement

Une vague éditeur est **un message, pas N lignes** :

```
P0 TEAMVIEWER : 1 faille critique — correctif 15.84.7, 15.64.12, 14.7.48883
P1 PHP : 7 failles critiques — correctif 8.5.13, 8.4.28, 8.3.37
```

Mesuré sur la base réelle : 8 alertes fraîches → **2 messages**.

Les versions de correctif sont déduites des plages `lessThan` de la CVE v5 (la version
citée par le plus de produits, pas la version affectée).

## Sécurité

Lecture publique, **écriture protégée** : `PUT /inventory` et `POST /notify/test` exigent
le header `X-Admin-Token` égal à `ADMIN_PASSWORD`. Si `ADMIN_PASSWORD` est vide,
l'écriture renvoie 503 au lieu de s'ouvrir. Une page qui écrit en base sans protection
se fait scanner en 48 h.

## Récupérer le webhook Teams (2 minutes)

Les webhooks « Office 365 Connector » n'existent plus (retirés en mai 2026). Il faut passer
par l'application **Workflows** de Teams :

1. Dans Teams, ouvrir le canal qui doit recevoir les alertes.
2. Cliquer sur `···` (Autres options) à côté du nom du canal, puis **Workflows**.
3. Chercher le modèle **« Publier dans un canal lorsqu'une demande de webhook est reçue »**
   (en anglais : *Post to a channel when a webhook request is received*).
4. Choisir le canal, donner un nom (ex. `Gardiave`), puis **Suivant** / **Ajouter un workflow**.
5. Teams affiche une **URL de webhook** (`https://prod-XX.west europe.logic.azure.com/workflows/...`).
   La copier tout de suite : elle n'est plus réaffichée en entier.
6. La mettre dans `.env` :

```bash
TEAMS_WEBHOOK_URL=https://prod-XX.../workflows/...
NOTIFY_CHANNELS=teams
```

7. Redémarrer et tester :

```bash
sudo docker compose -p gardiave up -d
curl -X POST http://127.0.0.1:8080/notify/test -H "X-Admin-Token: $ADMIN_PASSWORD"
```

Le message de test arrive dans le canal. Si tu obtiens `HTTP 202` côté serveur, c'est livré.

## API

`GET /health` · `GET /technos?q=` · `GET|PUT /inventory` · `GET /alerts?grouped=1`
· `GET /runs` · `GET /cve/{id}` · `GET /notify/channels` · `POST /notify/test` · `GET /docs`

## Reste à faire

- UI React : livrée (`ui/`, Vite + TanStack Virtual, 3 écrans, build multi-étapes Docker).
- Webhook Teams réel de bout en bout (testé ici contre un faux serveur local).
- RSS éditeurs, feed NVD 2025, implémentation OSV testée mais pas encore branchée sur un vrai inventaire de libs.
- Migration Azure quand le DSI valide (le compose est déjà portable).
