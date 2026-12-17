# Security Log Analyzer

This Python CLI reads SSH logs offline and emits timestamped alerts with source
evidence. The examples and benchmarks use synthetic logs. See the installation
commands below for a local run.

CLI Python 3.14 Blue Team pour analyser hors ligne des logs SSH/OpenSSH. Elle fournit des alertes explicables et leurs preuves source/ligne ; elle ne prouve pas une compromission et ne détecte pas toutes les attaques.

Les trois jalons couvrent le parsing, la détection et les rapports. L’analyse reste locale et hors ligne. Les fixtures sont exclusivement synthétiques.

## Installation et utilisation

Linux avec base IANA, Python 3.14 et pip. Développement également vérifié sur macOS. Windows non supporté : lecture non bloquante de fichiers réguliers et publication par lien atomique ciblent POSIX.

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install --upgrade pip==26.2
.venv/bin/python -m pip install -r requirements-dev.lock
.venv/bin/python -m pip install --no-build-isolation --no-deps .
.venv/bin/security-log-analyzer --version
.venv/bin/security-log-analyzer analyze --help

# Traditionnel : année et fuseau explicites.
.venv/bin/security-log-analyzer analyze tests/fixtures/benign.log --year 2026 --timezone UTC

# Trois signaux synthétiques : code 1 attendu.
.venv/bin/security-log-analyzer analyze tests/fixtures/detection-positive.log
.venv/bin/security-log-analyzer analyze tests/fixtures/detection-positive.log --format json
.venv/bin/security-log-analyzer analyze tests/fixtures/detection-positive.log --json-output report.json

# Modification de sensibilité : code 1 reste possible pour les autres règles.
.venv/bin/security-log-analyzer analyze tests/fixtures/detection-positive.log --failures-threshold 20 --failures-window 60
```

L'analyse installée n'utilise pas le réseau et ne demande pas de privilèges administrateur. Pour développer, installer avec `-e .`. Plusieurs fichiers peuvent suivre `analyze` : chacun doit être chronologique en UTC, avec fusion stable par timestamp puis ordre des sources et ligne, 32 fichiers maximum. Le même fichier physique, symlink ou hardlink répété est refusé ; les copies distinctes de contenu ne sont pas dédupliquées.

## Formats et dates

```text
Nov  5 10:00:00 srv-demo sshd[1201]: Failed password for alice from 198.51.100.23 port 45001 ssh2
2026-11-05T10:00:00.123456+01:00 srv-demo sshd-session[1201]: Accepted publickey for alice from 2001:db8::23 port 45002 ssh2
```

Enveloppes rsyslog traditionnelle et RFC 3339, tags sshd/sshd-session/sshd-auth avec PID. Méthodes password/publickey/keyboard-interactive[/pam]. Messages Invalid user autonomes, PAM annexes, sessions, déconnexions, Partial et Postponed non comptés comme échecs supplémentaires. Messages SSH inconnus diagnostiqués.

Année unique et fuseau IANA explicites pour le traditionnel, sans horloge/mtime, rollover ou DST ambigu deviné. Utiliser RFC 3339 pour traverser une année ou désambiguïser une heure. Le décalage explicite prime sur les options ; six décimales maximum, pas de seconde intercalaire ni offset inconnu -00:00. UTF-8 strict, lignes de 64 Kio maximum terminaison incluse, LF/CRLF et EOF sans saut final acceptés. IPv4/IPv6 littérales sans DNS/scope interface, utilisateur sensible à la casse. Pas de support général RFC 5424, journal binaire, JSON journalctl ou gzip.

## Règles

| ID | Défaut | Clé | Sévérité |
| --- | --- | --- | --- |
| SSH-001 | 10 échecs en 300 s | hôte/IP | medium |
| SSH-002 | 5 comptes distincts en échec en 600 s | hôte/IP | high |
| SSH-003 | réussite après 5 échecs en 900 s | hôte/IP/compte | high |

SSH-001/002 utilisent `[t-W,t]`, émission au franchissement, réarmement après retour sous le seuil. SSH-003 utilise `[t-W,t)`, sans échecs simultanés ni antérieurs/égaux à la dernière réussite du triplet. Chaque réussite clôt la séquence. Password/keyboard-interactive comptés par défaut ; `--include-publickey-failures` inclut publickey. Tous les succès reconnus sont éligibles pour SSH-003. Ces seuils de démonstration ne sont pas une calibration réelle.

Options : `--failures-threshold`, `--failures-window`, `--accounts-threshold`, `--accounts-window`, `--success-failures-threshold`, `--success-window`. Seuils entiers >=2, fenêtres entières positives (secondes). `--max-active-events` : plafond des échecs encore utiles à au moins une règle et des clés hôte/IP/compte vues dans la plus longue fenêtre, 100 000 par défaut ; seuils compatibles requis. Dépassement bloquant, aucune suppression silencieuse d'événement pertinent.

La fixture positive produit exactement SSH-002 à la ligne 5, SSH-001 à la ligne 10, SSH-003 à la ligne 11. La fixture bénigne n'émet aucune alerte. Les tests négatifs et positifs mesurent uniquement ces scénarios connus, sans taux de précision réelle.

## Rapports

| Code | Signification |
| --- | --- |
| 0 | Complet, sans alerte |
| 1 | Complet, avec alertes |
| 2 | Erreur bloquante : arguments, lecture, contexte, ordre, ressources ou écriture |
| 3 | Partiel, prioritaire sur les alertes ; également aucune donnée SSH exploitable |

Toute ligne rejetée ou message SSH non supporté rend l'analyse partielle. Le bruit non SSH ignoré et un fichier vide parmi d'autres sources exploitables ne sont pas des pertes en eux-mêmes. Aucune alerte ne signifie jamais absence d'attaque.

Le terminal affiche paramètres, sources/empreintes, diagnostics et alertes avec instant, période, déclencheur et preuves. JSON `schema_version=1.0` : tool_version, ruleset_version, complete, inputs (source_id/path/SHA-256), effective_config, summary, diagnostics (total/by_code/examples/truncated), alerts (identifiant, règle/version, sévérité, clé, instant/période, seuil/fenêtre, compteurs, explication, preuves Event normalisées avec source/ligne/ID).

Jusqu'à 20 preuves par alerte et 20 diagnostics détaillés, totaux exacts et troncature explicite ; réussite toujours conservée pour SSH-003. UTC six décimales/Z. Mêmes fichiers, chemins, ordre et paramètres : même JSON sans heure de génération ni durée variable. Pas de ligne brute ou empreinte de clé SSH recopiée.

Alertes spoulées temporairement, sorties par fragments. Aucune sortie métier avant analyse complète des sources. `--json-output` réservé au terminal, publication atomique sans écraser une destination existante ; prévoir droits et espace disque. La redirection shell de stdout suit les règles ordinaires du shell, sans cette protection atomique.

Sources stables hors ligne, lecture bornée à leur taille initiale, SHA-256 des octets lus, contrôle final des métadonnées. Ce mécanisme détecte des changements ordinaires, pas un adversaire contrôlant fichiers et métadonnées. Le terminal neutralise contrôles/markup ; les consommateurs JSON doivent eux aussi traiter les valeurs comme non fiables.

## Vérification

```sh
.venv/bin/python -m pytest
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/python scripts/benchmark.py --output benchmark-local.json
.venv/bin/python scripts/benchmark.py --profile skewed --output benchmark-skewed.json
```

The `skewed` profile checks alerts and their evidence, then separately measures peak SSH-002 crossing latency at 44, 1,004 and 10,004 active failures (maximum of three samples, excluding parsing and serialization).

TDD Red → Green → Refactor, modèles immuables, parsing sans I/O, moteur indépendant du rendu et orchestration séparée. Voir le [résumé de vérification](docs/verification.md) et le [plan technique](docs/technical-plan.md).

Benchmark million : scénario bénin à état borné, pas une garantie générale de débit/RSS. Tests mémoire 10k/100k et rendu fragmenté de 2 000 alertes. Limites : attaques lentes/distribuées, NAT/bastions, logs manquants/falsifiés, variantes inconnues, doublons et précision temporelle. Aucune attribution d'intention, commande, DNS, réseau ou action de blocage issue des logs.

Les entrées sont limitées à 1 Gio cumulé par exécution, et le fichier temporaire
d’alertes à 128 Mio. Dépasser un plafond arrête l’analyse sans publier de rapport
partiel. Segmenter les gros journaux en conservant un recouvrement adapté aux
fenêtres de détection. Les rapports peuvent contenir chemins, adresses IP et
identifiants SSH : ne pas les diffuser sans relecture et anonymisation.
