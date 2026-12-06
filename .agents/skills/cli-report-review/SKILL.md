---
name: cli-report-review
description: Revoir en lecture seule la CLI, les rapports terminal/JSON et la robustesse des fichiers de Security Log Analyzer. Utiliser pour M3 ou des changements de sortie et de diagnostics.
---

# Revue CLI et rapports

Lire AGENTS.md et le contrat CLI/JSON validé. Ne pas inventer de codes de sortie ou de politique d'écrasement.
Ne pas modifier les sources ni produire d'artefacts dans le dépôt ; utiliser un répertoire temporaire pour les invocations.

## Contrats à vérifier

- Vérifier aide, version, options, validation des fenêtres/seuils, contexte temporel et point d'entrée installé.
- Distinguer analyse complète sans alerte, analyse avec alertes, analyse partielle et erreur bloquante.
- Vérifier la priorité des statuts, notamment analyse partielle contenant des alertes ou n'ayant aucun événement exploitable.
- En mode JSON, stdout doit rester du JSON exploitable ; diagnostics techniques sur stderr selon le contrat.
- Comparer terminal/JSON sur règle, sévérité, paramètres, compteurs, période et preuves.
- Vérifier version du schéma/ruleset, UTC sérialisée, ordre stable, configuration effective et provenance.
- Comparer deux exports des mêmes entrées ; les métadonnées volatiles ne doivent pas casser le contrat de reproductibilité.
- Vérifier les plafonds de preuves/diagnostics, compteurs exacts et indicateurs explicites de troncature.
- Injecter des valeurs contenant markup Rich, ESC/OSC, contrôles et retours à la ligne ; vérifier qu'elles restent des données inertes.
- Vérifier fichiers manquants, non réguliers, vides, illisibles, sortie identique à l'entrée, destination existante et erreur d'écriture.
- Vérifier publication complète selon le contrat, gestion des temporaires, changement d'entrée pendant lecture et absence de rapport faussement complet après échec.
- Inspecter le streaming jusqu'au rendu : pas de read_text/readlines/list/json.load sur l'ensemble des logs ou alertes sans justification bornée.
- Ne pas recopier dans les rapports des secrets, clés ou lignes brutes non nécessaires ; aucune exécution de commande ou requête réseau issue du contenu.

## Restitution

Utiliser CliRunner pour les scénarios ciblés et un vrai point d'entrée installé si disponible ; distinguer ces preuves.
Pour chaque finding : sévérité, fichier/ligne, commande, données synthétiques minimales, attendu/réel, impact et test requis.
Rapporter les tests exécutés, les erreurs d'environnement et les vérifications non exécutées sans les assimiler à PASS.
Ne pas corriger ni fusionner dans une mission de revue seule. Une revue de ce skill par l'auteur reste une auto-revue.
