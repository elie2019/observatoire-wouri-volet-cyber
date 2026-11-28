# Déclaration d'usage d'outils d'IA — Volet cybersécurité

**Outil utilisé** : Claude (Anthropic), assistant de programmation, le 28 novembre 2026.

## Demandes faites
1. Réaliser le volet cybersécurité (versions de base et approfondie) : identification du robot du
   3 novembre, mesures de protection, règle de détection avec mesure des faux positifs, vérification
   d'usurpation, croisement inventaire × NVD × CERT-FR, analyse de ma trace.
2. Rédiger le rapport, le carnet de bord et un document d'explications avec questions de soutenance.

## Résultats conservés
- Code : `client_wouri.py`, `journal.py`, `detection.py`, `usurpation.py`, `vulnerabilites.py`,
  `main.py`, `tests/test_regles.py` (générés par l'IA, exécutés sur mon poste).
- Données et résultats : produits par l'exécution réelle du code (journaux téléchargés par HTTP,
  réponses NVD et CERT-FR en cache, base SQLite, fichiers de `sorties/`).
- Règles nginx et fail2ban : générées par le code, **non testées sur un vrai serveur**.

## Vérifications effectuées
- Exécution complète : 9 requêtes, 0 × 429, 5 jetons de contrôle en base.
- Les chiffres du rapport ont été recontrôlés contre `sorties/*.json` et `*.csv`.
- 6 tests automatiques réussis (`python -m pytest -q tests`).
- Répétition de l'épreuve « nouvelle graine » sur 4 graines et de l'épreuve « version 2 du site » :
  le robot est retrouvé à chaque fois, 0 faux positif.
- À faire par moi : relire le code pour pouvoir l'expliquer, vérifier 2 ou 3 CVE sur nvd.nist.gov.

## Point de transparence
Pendant le développement, l'IA a lu `serveur.py` et `donnees.py` du site pour connaître les routes et
la liste des produits possibles de l'inventaire (afin que la table CPE de `vulnerabilites.py` les
couvre tous). **L'observatoire, lui, ne lit ni n'importe aucun fichier du site** : tout passe par HTTP,
et l'identification du robot repose sur le comportement observé dans le journal, sans valeur codée.

## Limites de l'usage
L'IA n'a pas eu accès à ma fiche personnelle (`fiche.env`) : les résultats sont ceux du mode
entraînement. Aucune donnée d'un autre étudiant n'a été utilisée ; le code du site n'a pas été modifié.
