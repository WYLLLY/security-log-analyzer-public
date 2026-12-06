# Security Log Analyzer — Plan technique

Statut : plan de conversation validé par la demande utilisateur du 5 novembre 2026 autorisant M1, sa revue indépendante, ses tests, sa fusion conditionnelle au vert puis M2. La préparation Git/skills est incluse dans M1. Demande ultérieure : M3 puis revue globale autorisés, sans fusion de M2/M3.

## Architecture et périmètre

CLI autonome Python 3.14, pathlib/re/datetime/collections, Typer/Rich, pytest/Ruff/mypy. Autres modules standard : dataclasses, enum, ipaddress, zoneinfo, heapq, hashlib, json, tempfile. Aucun serveur, agent permanent, scanner offensif, ML, base, dashboard ou cloud d'exécution.

Pipeline : lecture bornée → parsing → modèle typé UTC → fusion chronologique → moteur de règles → rapports. SOLID pragmatique : responsabilités séparées, dépendances vers les modèles et itérables plutôt que vers le rendu ou les fichiers ; pas d'interfaces abstraites spéculatives.

## Contrats communs

- Deux enveloppes rsyslog : traditionnelle `Nov  5 10:00:00 host sshd[1]: ...` et moderne `2026-11-05T10:00:00.123456+01:00 host sshd-session[1]: ...`. Pas de support général RFC 5424, journald, JSON journalctl ou gzip.
- Tags `sshd`, `sshd-session`, `sshd-auth`, avec PID. Messages `Accepted`/`Failed` pour password, publickey, keyboard-interactive et keyboard-interactive/pam ; variante invalid user et message autonome `Invalid user`.
- Compter uniquement les échecs canoniques. Invalid user autonome, PAM annexe, sessions, déconnexions, Partial et Postponed ne sont pas des échecs supplémentaires. Messages SSH inconnus diagnostiqués ; bruit non SSH ignoré.
- Modèles immuables : Event (source/ligne, UTC, hôte, IP, utilisateur, résultat, type, méthode, indicateur invalid_user, port/PID), Diagnostic et Ignored. Pas de ligne brute conservée.
- Année et fuseau IANA obligatoires pour le traditionnel ; année unique explicite, aucun rollover implicite ni usage de l'horloge/mtime pour dater. Traversées d'année : utiliser RFC 3339. Heures locales ambiguës/inexistantes rejetées. Offsets modernes prioritaires, fractions de 1 à 6 chiffres, pas de seconde intercalaire ni offset inconnu -00:00.
- IPv4/IPv6 littérales validées sans DNS, IPv6 canonique sans scope `%interface`, hôte en minuscules et utilisateur sensible à la casse.
- Entrées stables hors ligne, lecture ligne par ligne UTF-8 stricte, limite 64 Kio (terminaison incluse), diagnostics pour encodage/syntaxe/longueur. Modification détectée d'un fichier bloquante.
- Chaque fichier chronologique en UTC ; fusion streaming stable par timestamp, ordre des sources puis ligne. Retour en arrière bloquant. Même fichier physique répété refusé ; pas de déduplication heuristique entre copies distinctes.
- Maximum 32 sources à la CLI. État actif plafonné à 100 000 événements et clés, ajustable par `--max-active-events` ; arrêt explicite si dépassé, aucune éviction prématurée.
- Jusqu'à 20 preuves par alerte et 20 diagnostics détaillés, totaux exacts et troncature indiquée. Alertes spoulées temporairement pour ne pas toutes les charger en mémoire.
- Aucun contenu de log exécuté ; pas de shell, DNS ou réseau au runtime. Échapper contrôles et markup dans le terminal. Fixtures synthétiques/anonymisées uniquement.

## M1 — Parsing, normalisation et fixtures

Modules : models, timestamps, parser, reader. API de bibliothèque : `parse_timestamp`, `parse_line`, `iter_records_from_stream`, `iter_records`. Pas de moteur ni de CLI publique dans M1.

Formats et paramètres : les deux enveloppes ci-dessus, contexte année/fuseau et taille maximale de ligne. Résultats typés Event/Diagnostic/Ignored ; contexte traditionnel manquant ou invalide bloquant, mauvaise date d'une ligne diagnostiquée.

Tests : trois tags, trois méthodes et variante PAM, succès/échecs/utilisateur invalide, bruit sans double comptage, IP et ports invalides, suffixes supportés, dates/offsets/DST/bissextiles, CRLF/EOF, UTF-8 invalide, lecture bornée et paresseuse, fichier absent/vide/modifié. Fixtures bénigne et suspecte avec événements attendus indépendants du parseur.

Acceptation : égalité des événements attendus, provenance correcte, aucune date dépendante de l'environnement, streaming démontré, TDD significatif enregistré, régression complète, Ruff/mypy et CI verts, revue indépendante sans finding bloquant.

## M2 — Détection et corrélation

Modules : config, merge, rules, engine. Formats inchangés ; moteur sur itérables Event et sortie d'Alert sans Typer/Rich.

| Règle | Clé | Défaut | Sévérité |
| --- | --- | --- | --- |
| SSH-001 | hôte/IP | 10 échecs / 300 s | medium |
| SSH-002 | hôte/IP | 5 comptes distincts en échec / 600 s | high |
| SSH-003 | hôte/IP/compte | réussite après 5 échecs / 900 s | high |

Échecs password et keyboard-interactive comptés par défaut ; publickey uniquement sur option explicite. Tous les succès reconnus peuvent déclencher SSH-003.
SSH-001/002 : fenêtre fermée `[t-W,t]`, émission au franchissement et réarmement après retour sous le seuil. SSH-003 : `[t-W,t)`, échecs strictement postérieurs à la dernière réussite du même triplet ; chaque réussite clôt la séquence. Échecs à timestamp égal à la réussite exclus. Les règles sont indépendantes.

Paramètres : trois paires seuil/fenêtre (seuil entier >=2, fenêtre entière >0 secondes), inclusion publickey, plafond d'état. Les seuils ne peuvent excéder le plafond. Configuration validée avant consommation ; valeurs effectives et version des règles dans les alertes/rapports.

Alert : ID règle + événement déclencheur (unique dans le rapport), version, sévérité, clé, instant, période observée, seuil/fenêtre, comptes/compteurs exacts, explication, preuves Event limitées avec indicateur de troncature. Réussite toujours conservée dans les preuves SSH-003, utilisateurs distincts privilégiés pour SSH-002.

Tests : seuil -1/exact/+1, bornes et égalités, expiration/réarmement, méthodes, isolation des clés/hôtes, succès avant/après/hors fenêtre/autre compte/intermédiaire, chevauchement de règles, fusion de fichiers triés, désordre/doublons, expiration des clés/état, limite atteinte et preuves bornées.
Acceptation : ensemble exact des alertes sur scénarios labellisés, faux positifs et faux négatifs du corpus connus rapportés séparément, déterminisme, absence de perte silencieuse, preuves TDD et régression/CI/revue vertes.

## M3 — CLI, rapports, robustesse, documentation et CI

Modules : cli et reporting. Point d'entrée `security-log-analyzer analyze FILE...` ; formats/règles inchangés.
Options : `--year`, `--timezone`, `--failures-threshold/window`, `--accounts-threshold/window`, `--success-failures-threshold`, `--success-window`, `--include-publickey-failures`, `--max-active-events`, `--format terminal|json`, `--json-output PATH` (rapport terminal avec fichier JSON), help/version.

JSON schema_version 1.0 : tool_version, ruleset_version, complete, inputs avec SHA-256, effective_config, summary, diagnostics, alerts contenant les preuves normalisées. UTC avec six décimales/Z, ordre stable, pas d'heure de génération ni durée variable. stdout JSON pur, erreurs techniques stderr. Publication atomique sans écrasement, destination distincte des sources, nettoyage temporaires.

Codes : 0 complet sans alerte, 1 complet avec alertes, 2 erreur bloquante, 3 partiel (prioritaire sur les alertes), notamment aucune donnée exploitable ou lignes SSH rejetées/non supportées. Aucun rapport faussement complet après erreur bloquante.

Tests : CliRunner + point d'entrée installé, JSON valide/stable, parité terminal/JSON, statuts, entrées invalides, permissions, sorties et changements de source, contrôles ANSI/OSC/markup inertes, absence de shell/DNS/réseau, streaming jusque dans les rapports. Mesure mémoire 10k/100k lignes à état constant (croissance <10 Mio) ; benchmark séparé 1M lignes avec environnement/durée/débit/mémoire enregistrés.
Acceptation : démonstrations depuis installation propre Linux Python 3.14, documentation exacte, tests/Ruff/mypy/installation/CI et revue indépendante verts. CI minimale dès M1, complétée en M3.

## Démonstrations et limites

Exemple : `SSH-001 medium — srv-demo / 198.51.100.23 : 10 échecs en 300 s, événements source/ligne listés`.
Exemple : `SSH-002 high — même source : 5 comptes distincts en 600 s, compteurs et preuves par utilisateur`.
Exemple : `SSH-003 high — alice / 198.51.100.25 : 5 échecs puis Accepted publickey dans 900 s ; corrélation, pas preuve de compromission`.

Démos prévues : trafic bénin sans alerte ; trois motifs simulés ; variation des seuils/fenêtres ; analyse partielle avec diagnostics ; corrélation entre fichiers ; refus du désordre ; volume et comparaison octet pour octet des exports JSON.
Corpus négatif : faute isolée, plusieurs clés légitimes, seuil non atteint, attaques hors fenêtre, hôte/IP/compte distinct. Corpus positif : franchissements exacts et succès après échecs, répartis aussi entre fichiers.

TDD strict Red → Green → Refactor à chaque tranche, Red comportemental durable avant code utile ; pas d'échec d'import/setup présenté comme Red. Régression complète après corrections, sans affaiblir des tests. Commits atomiques, branches dédiées, PR, revue indépendante et CI. L'autorisation actuelle permet la fusion de M1 uniquement si tout est vert, puis M2 ; aucune fusion de M2 n'en découle. Une demande ultérieure autorise M3 puis revue globale, sans autoriser sa fusion.

Limites : attaques lentes/distribuées, journaux incomplets/falsifiés, formats non supportés, NAT/bastions, copies de logs, précision temporelle. Aucune promesse de détecter toutes les attaques, aucun taux synthétique présenté comme efficacité réelle, aucune attribution d'intention ni blocage automatique.
