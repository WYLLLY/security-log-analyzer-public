---
name: security-log-milestone
description: Implémenter un seul milestone explicitement autorisé de Security Log Analyzer avec TDD et vérification complète. Ne pas utiliser pour une simple préparation ou une revue seule.
---

# Implémenter un milestone de Security Log Analyzer

Lire le fichier AGENTS.md à la racine et le plan explicitement validé avant toute modification.
Identifier M1, M2 ou M3 et l'autorisation effective. Un plan proposé ou la création des skills n'autorise pas le code.
Si le plan local n'existe pas, utiliser uniquement une spécification de conversation explicitement validée ; ne pas créer de validation fictive.
Examiner les fichiers, branche, changements existants et vérifications disponibles.

## Travail attendu

- Traduire les critères du milestone en scénarios observables, positifs et négatifs, avec résultats attendus.
- Pour chaque tranche : écrire le test, conserver un Red comportemental significatif, implémenter Green minimal puis refactorer.
- Conserver la commande Red et la sortie avant Green dans les preuves du milestone. Ne pas utiliser une panne d'environnement comme Red.
- Garder les modèles et règles séparés des rendus et entrées/sorties ; ne pas ajouter de dépendance ou service sans nécessité démontrée dans le scope autorisé.
- Réutiliser les fixtures de référence, compléter leurs attentes sans les calculer avec le moteur testé.
- Pour les erreurs de lecture, streaming et exports, utiliser de vrais fichiers temporaires pytest, pas uniquement des mocks.
- Respecter les invariants de parsing, de corrélation et de rapport dans AGENTS.md ; les valeurs précises viennent du plan validé.

## Vérification et livraison

Utiliser `verification` pour la régression complète et les checks configurés. Les couches PostgreSQL/Redis/API sont non applicables ici.
Utiliser `git-workflow` pour commits/PR, sans fusion automatique.
Choisir les skills de revue spécialisés selon les composants modifiés ; faire effectuer la revue indépendante par un relecteur distinct.
Ne pas présenter sa propre inspection comme indépendante et ne pas déléguer une mutation non autorisée.

Livrer : milestone et critères couverts, chemins changés, preuves Red/Green/Refactor, commandes/résultats, limites, statut PR/CI/revue.
Toute vérification obligatoire en échec ou non exécutée empêche de déclarer le milestone vérifié.
S'arrêter à la frontière autorisée ; ne pas commencer le milestone suivant ni fusionner sans autorisation correspondante.
