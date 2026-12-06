---
name: ssh-log-parsing-review
description: Revoir en lecture seule le parsing SSH/OpenSSH, les horodatages et la normalisation de Security Log Analyzer. Utiliser pour M1 ou des changements de formats et de lecture.
---

# Revue du parsing SSH

Lire AGENTS.md et le contrat de formats validé. Relever la révision et le périmètre inspectés.
Ne pas modifier le code ni les fixtures du dépôt ; utiliser des fichiers temporaires pour les contre-exemples.

## Propriétés à éprouver

- Une enveloppe système ne suffit pas : vérifier le tag SSH et la grammaire du message, avec motifs ancrés et coût regex maîtrisé.
- Distinguer `Accepted`, `Failed`, `Invalid user`, messages PAM, authentification partielle et déconnexion.
- Vérifier qu'un message annexe ne devient pas un second échec d'une tentative journalisée.
- Vérifier utilisateurs invalides, méthodes reconnues, suffixes, IPv4/IPv6, ports et provenance source/ligne.
- Contrôler que les champs trompeurs ou tronqués ne deviennent pas un événement valide par une correspondance partielle.
- Éprouver année absente, mois indépendants de la locale, années bissextiles, offset explicite, fractions et conversion UTC.
- Vérifier ambiguïté/inexistence au changement d'heure, changement d'année et régression temporelle selon le contrat ; aucune inférence depuis l'horloge ou mtime.
- Vérifier lignes malformées, UTF-8 invalide, CRLF, EOF sans saut de ligne et ligne démesurée sans allocation globale.
- Vérifier qu'une donnée non exploitable est diagnostiquée, qu'un bruit explicitement ignoré reste distinct et que les compteurs ne masquent pas une couverture partielle.
- S'assurer que le lecteur reste incrémental et ne conserve pas les lignes brutes inutilement.

## Preuves et verdict

Comparer chaque fixture à des attentes définies indépendamment du parseur.
Exécuter les tests pertinents disponibles et proposer des contre-exemples bénins et suspects, sans changer la grammaire supportée pour fabriquer un finding.
Pour chaque finding : sévérité, fichier/ligne, entrée minimale, attendu/réel, impact, couverture existante et test de régression requis.
Distinguer bug, limite documentée et manque de preuve. Signaler les checks non exécutés.
Un verdict sans finding doit préciser les formats, invariants et scénarios réellement inspectés ; ne pas affirmer une couverture de tous les logs Linux.
