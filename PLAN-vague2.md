# Plan d'implémentation Gardiave — vague 2 (2026-12-14)

Validé par Paul-Victor. Tout est à implémenter d'affilée, sans revenir en arrière sauf blocage réel.

## Chantiers

1. **Multi-canal testable depuis l'UI** + page de configuration avec les logos des plateformes.
   Créer/lier un webhook depuis l'interface, envoyer un message de test par canal, état disponible/indisponible.
2. **Bouton « lancer un cycle maintenant »** + **fréquence personnalisable** (1 min, 5 min, 15 min, 1 h, 2 h, journée, semaine).
   La fréquence est stockée en base (pas seulement en env), le scheduler la relit.
3. **Page détail CVE** : fiche lisible, pas du JSON. Description, versions affectées, sources KEV/EPSS/GitHub, lien éditeur.
4. **Feed d'avis éditeurs** : bulletins qui ne sont pas encore des CVE (cas TeamViewer).
5. **Détection de l'inventaire réel** : import `requirements.txt`, `package.json`, `composer.json`, `go.mod`, CSV.
6. **Suivi d'état des alertes** : nouvelle / en cours / patchée / ignorée.
7. **Multi-utilisateurs** : compte par personne, périmètre par équipe.
8. **Export Markdown et PDF** du rapport de veille.

## Contraintes

- Ne jamais exposer le port 8080 à l'extérieur (localhost seulement).
- Pas de secrets dans le dépôt, `.env` hors git.
- Garder le style « terminal instrumenté » de la variante B.
- Tests à chaque chantier, pas à la fin. `pytest -q` avant chaque commit.
- Ne pas casser les 269 tests existants.
- SQLite, migration par `ALTER TABLE` tolérante (des données existent déjà).

## Journal

- 2026-12-14 : plan posé, démarrage de l'implémentation.
