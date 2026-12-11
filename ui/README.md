# UI (Sprint 1)

Rien n'est construit ici au Sprint 0. Le backend sert `ui/dist` via FastAPI `StaticFiles`
dès que le build Vite existe, sans changer le Dockerfile.

Cible du Sprint 1 :
- Vite + React + TypeScript
- combobox virtualisée (`cmdk` + `@tanstack/react-virtual`) sur `GET /technos?q=` (6 785 couples)
- page de coche alimentant `POST /inventory` (à ajouter)
- feed filtré (`GET /alerts`) et historique (`GET /runs`)
- build copié dans `ui/dist`, `npm run build` puis `docker compose up --build`
