# Carnet de bord — Volet cybersécurité

| # | Étape | Erreur / constat | Cause | Correction |
|---|---|---|---|---|
| 1 | Repérage | robots.txt : `Disallow: /dsi/` et `/compte`, `Crawl-delay: 1` | espace privé de la DSI | accès authentifié autorisé nommément (`AUTORISATIONS_EXPLICITES`), journalisé ; délai 1 s |
| 2 | Connexion | le POST `/connexion` exige un champ caché `csrf` | protection CSRF du formulaire | lecture du jeton sur la page `/connexion` avant l'envoi |
| 3 | Connexion | la redirection vers `/compte` contournerait le contrôle robots.txt | `requests` suit les redirections tout seul | `allow_redirects=False` sur le POST, on vérifie l'en-tête `Location` |
| 4 | Analyse | compter « par minute d'horloge » donnait 345/min | un pic à cheval sur deux minutes est coupé en deux | fenêtre **glissante** de 60 s → 348/min |
| 5 | Analyse | première idée : repérer le robot par son User-Agent | dans d'autres graines, le robot se fait passer pour Chrome ou Googlebot | identification par le **comportement** (débit aberrant par IP) |
| 6 | Stockage | `sqlite3.OperationalError: near "%"` | colonne nommée `taux_blocage_robot_%` | noms de colonnes entre guillemets |
| 7 | NVD | 471 CVE pour Ubuntu 20.04 (autre graine) | le CPE d'un système correspond à tous les paquets | signalé comme limite ; à filtrer par paquet installé |
| 8 | NVD | CVE-2020-29396 rattachée à Python | concerne Odoo (écrit en Python) : erreur de correspondance CPE | faux positif documenté |
| 9 | CERT-FR | pas de moteur de recherche exploitable (`/search/` → 404) | — | croisement par les alertes (export JSON) + avis du volet IA |
| 10 | Répétition | test de la nouvelle graine : 4 instances du site (code inchangé) lancées avec la variable `WOURI_GRAINE` (ports 8011-8014) | préparer l'épreuve pratique | 4/4 robots trouvés, 0 faux positif, 2 faux Googlebot détectés |
| 11 | Répétition | site en version 2 : `/dsi/api/inventaire` → 404 | API renommée `/dsi/api/v2/composants`, champs renommés | repli automatique sur l'API v2 et conversion des champs |
| 12 | Trace | mes accès montrent 3 User-Agents différents + Edge | essais successifs ; Playwright n'utilisait pas mon UA | un UA unique dans `.env` ; fixer `user_agent` du contexte Playwright |
| 13 | Outillage (poste) | DLL bloquées (pydantic 2, lxml), Chromium de Playwright bloqué, Git « Bad Image » | stratégie de contrôle des applications Windows | versions pur Python ; `channel="msedge"` ; dépôt envoyé sur GitHub par l'API |
