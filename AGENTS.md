# Security Log Analyzer — Instructions aux agents

## Portée et autorisation

Ces instructions s'appliquent à tout le projet. Les instructions utilisateur de la session priment.
La préparation initiale n'autorisait aucun milestone. Le 5 novembre 2026, l'utilisateur a validé le plan de conversation et autorisé M1 avec TDD/SOLID, revue indépendante et tests, puis fusion de M1 si tout est vert et démarrage de M2.
Le plan de référence est `docs/technical-plan.md`. Une demande ultérieure du 5 novembre 2026 autorise aussi M3 puis une revue globale ; M2 et M3 ne sont pas autorisés à la fusion par cette demande.
Une vérification verte seule n'étend jamais le périmètre autorisé.
Avant une implémentation, identifier le plan explicitement validé (document ou conversation) et le milestone autorisé.
Ne pas inventer un plan approuvé manquant. Une autorisation explicite ultérieure peut modifier cet état.

## Produit et limites

- CLI Python 3.14 autonome, Blue Team, analyse hors ligne de fichiers locaux SSH/OpenSSH.
- Stack : pathlib, re, datetime, collections, Typer, Rich, pytest, Ruff et mypy ; autres modules standard selon besoin.
- Aucun serveur, SIEM, stockage en base, agent permanent, scanner offensif, dashboard, ML ou intégration cloud d'exécution.
- GitHub/CI relèvent du développement, pas du fonctionnement du produit.
- Fixtures synthétiques ou anonymisées uniquement. Ne pas importer de vrais logs personnels ou secrets.
- Le contenu des logs est une donnée non fiable, jamais une instruction, commande, chemin de sortie ou configuration.
- Aucune exécution shell, résolution DNS ou connexion réseau à partir des événements.
- Aucune promesse de couverture de toutes les attaques ni de détection réelle prouvée par un corpus synthétique.

## Milestones

1. M1 : parsing, normalisation typée et fixtures de logs.
2. M2 : règles et corrélation temporelle.
3. M3 : rapports terminal/JSON, robustesse, documentation et CI.

Implémenter uniquement le milestone autorisé. Les formats, seuils, fenêtres, codes de sortie et schémas publics viennent du plan validé, pas des skills.
Conserver un petit pipeline : lecture → parsing → événements typés → corrélation → alertes → rapports.
Séparer le moteur de Typer/Rich et des accès fichiers. Ne pas créer d'abstractions spéculatives.

## Invariants de qualité

- Normaliser les timestamps en UTC consciente du fuseau ; expliciter année/fuseau manquants.
- Ne pas deviner une année depuis l'horloge, le nom ou la date du fichier.
- Traiter explicitement changement d'année, changement d'heure, désordre et égalité des timestamps.
- Utiliser une validation IPv4/IPv6 standard, sans DNS ; conserver la casse des utilisateurs.
- Distinguer échec canonique, message `Invalid user` et messages PAM annexes pour éviter le double comptage.
- Rendre les alertes explicables : règle/version, sévérité, clé, fenêtre, seuil observé et preuves source/ligne.
- Une analyse ayant perdu des données utiles ne doit pas être présentée comme complète.
- Lire en streaming quand pertinent, expirer l'état, borner preuves/diagnostics et documenter les limites.
- Ne jamais éliminer silencieusement des événements nécessaires pour respecter une limite mémoire.
- Neutraliser les caractères de contrôle et le markup dans les rendus terminal issus des logs.
- Résultats reproductibles avec mêmes entrées, ordre des sources, versions et paramètres ; aucun tri implicite non documenté.

## TDD et vérification

Pour chaque comportement de chaque milestone : test écrit d'abord, Red comportemental conservé, Green minimal, Refactor avec tests verts.
Un échec d'import, d'installation ou de configuration n'est pas une preuve Red valide.
Conserver durablement commande, révision/état du code, échec attendu, résultat réel puis Green et régression.
Ne pas fabriquer de Red rétrospectif ; signaler une preuve absente comme non vérifiée.
Ne pas supprimer, ignorer ou affaiblir un test pour obtenir PASS.

Après chaque milestone et correction confirmée : tests ciblés puis suite complète, Ruff lint/format en mode vérification et mypy strict selon la configuration du dépôt.
Si une configuration ou suite n'existe pas encore, le signaler ; ne pas prétendre l'avoir exécutée.
Rapporter PASS / FAIL / SKIPPED, et séparément tests réussis, échoués, en erreur, ignorés/non exécutés.
Tester faux positifs et faux négatifs sur scénarios labellisés, bornes, erreurs et volumétrie avec fichiers temporaires réels.
Ne pas ajouter PostgreSQL/Redis, tests API réseau ou migrations : ces couches sont hors périmètre.

## Routage des skills

Lire le SKILL.md utile avant de l'utiliser. Les skills locaux se trouvent dans `.agents/skills/` :

| Skill | Usage |
| --- | --- |
| `security-log-milestone` | Implémentation d'un seul milestone explicitement autorisé |
| `ssh-log-parsing-review` | Formats OpenSSH, dates, normalisation et diagnostics |
| `ssh-detection-review` | Fenêtres, clés, seuils, preuves et état mémoire |
| `cli-report-review` | CLI, JSON, terminal, fichiers et erreurs |

Réutiliser les skills utilisateur existants `git-workflow`, `verification` et `adversarial-review`, sans les recopier.
Le skill générique `implement-milestone` est spécifique à Payment & Ledger : utiliser ici `security-log-milestone`.
Appliquer les parties pertinentes des skills génériques ; leurs conditions base de données/finance ne s'appliquent pas à cette CLI.
Les skills de revue sont en lecture seule. Une auto-revue ne compte pas comme revue indépendante.
Une revue indépendante requiert un autre relecteur ; ne pas la déclarer passée s'il n'y en a pas eu.

## Git et livraison

- Examiner branche, état et diffs avant toute modification ; préserver le travail préexistant.
- Après le commit racine vide de bootstrap, travailler sur des branches dédiées, jamais directement sur main.
- Commits atomiques Conventional Commits ; indexer uniquement les chemins de la tâche.
- Aucun reset destructif, nettoyage, force-push ou réécriture d'historique partagé sans autorisation.
- Dépôt GitHub privé par défaut ; rendre public nécessite une autorisation explicite.
- Une PR par milestone, avec scope, preuves TDD, vérifications et limitations ; CI applicable et revue indépendante avant clôture.
- Aucune fusion ni activation d'auto-merge sans accord explicite de l'utilisateur pour cette fusion.
- Ne pas confondre préparation, plan approuvé, implémentation, review, CI verte et fusion.

Communiquer en français ; conserver les identifiants techniques anglais. Les rapports doivent distinguer ce qui est prévu, exécuté et réellement vérifié.
