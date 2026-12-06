---
name: ssh-detection-review
description: Revoir en lecture seule les règles SSH et leur corrélation temporelle dans Security Log Analyzer. Utiliser pour M2 ou des changements de seuils, fenêtres, preuves et état actif.
---

# Revue du moteur de détection

Lire AGENTS.md, les règles du plan validé et les attentes des scénarios.
Ne pas modifier le code ni les résultats attendus. Les seuils et conventions du plan priment sur des valeurs supposées usuelles.

## Scénarios déterminants

- Éprouver seuil moins un, seuil exact, dépassement, expiration, réarmement et séquence persistante pour chaque règle.
- Vérifier que les comptes distincts ne sont pas confondus avec le nombre total d'échecs.
- Éprouver clés hôte/IP/utilisateur, isolation des hôtes et absence de mélange entre sources indépendantes.
- Vérifier la sélection des méthodes d'échec et le rôle des messages non comptabilisables.
- Construire réussite avant/après échecs, réussite sur un autre compte, réussite intermédiaire et égalités de timestamp.
- Contrôler précisément bornes inclusives/exclusives et conversion UTC ; aucune utilisation du temps de traitement.
- Tester la même séquence dans un seul fichier puis répartie entre fichiers triés ; examiner chevauchement, doublons et désordre selon le contrat.
- Comparer l'ordre déterministe de fusion et les identifiants d'alertes sur deux exécutions identiques.
- Vérifier que chaque explication correspond à la condition réelle et que les événements justificatifs appartiennent à la bonne clé/fenêtre.
- Tester expiration des deques/counters/clés, état après des réussites et flux à forte cardinalité.
- Une limite atteinte doit être explicite ; aucune éviction prématurée ni troncature cachée des preuves.

## Évaluation

Employer des scénarios synthétiques labellisés avec un ensemble exact d'alertes attendues, pas seulement un nombre global.
Rapporter séparément faux positifs et faux négatifs du corpus connu ; ne pas extrapoler une précision sur des attaques réelles.
Contrôler les cas bénins : faute isolée, IP partagée, plusieurs clés, événements répartis ou hors fenêtre.
Pour un finding : sévérité, localisation, chronologie minimale, configuration, résultat attendu/réel, impact et test requis.
Ne pas qualifier de bug une attaque explicitement hors du périmètre ; documenter sa limite.
Donner un verdict étayé, les tests exécutés et les points non vérifiés. La revue ne vaut pas autorisation de correction ou de fusion.
