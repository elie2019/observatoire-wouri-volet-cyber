# Observatoire du SI de la Librairie Wouri — Volet cybersécurité

Identifier le robot responsable du ralentissement du **3 novembre 2026**, écrire une **règle de
détection** qui l'isole sans bloquer les visiteurs ni le robot d'indexation (faux positifs mesurés),
vérifier une éventuelle **usurpation d'identité de robot**, **croiser l'inventaire du SI avec la NVD
et le CERT-FR**, et analyser **notre propre trace** dans le journal du site.

## Fichiers
| Fichier | Rôle |
|---|---|
| `client_wouri.py` | Client HTTP poli : robots.txt + Crawl-delay, User-Agent de la fiche, Retry-After, connexion (CSRF), table `controles` |
| `journal.py` | Lecture du journal (format combined), profil de chaque IP, identification du robot **sans valeur codée en dur** |
| `detection.py` | Règle R1 (> 60 requêtes / 60 s par IP, robots vérifiés exclus), faux positifs, balayage de seuils, règles nginx / fail2ban |
| `usurpation.py` | Vérification des robots connus : plages IP officielles (Google, Microsoft) + DNS inverse confirmé |
| `vulnerabilites.py` | Inventaire → CPE → NVD (6 s entre requêtes) ; alertes CERT-FR + avis du volet IA ; classement gravité × exposition |
| `main.py` | Chaîne complète, base SQLite, sorties CSV/JSON, résumé console |
| `tests/test_regles.py` | 6 tests pytest sur journaux fabriqués (robot poli, robot rapide, faux Googlebot…) |
| `data/observatoire_cyber.db` | Tables `controles`, `robot_incident`, `comparaison_familles`, `usurpation`, `detection_seuils`, `vulnerabilites`, `cves`, `trace_personnelle`, `collectes` |
| `data/brut/` | Journaux téléchargés, inventaire, réponses NVD / CERT-FR, plages IP officielles |
| `sorties/` | Fiche du robot, comparaison, seuils, vulnérabilités classées, trace, règles nginx / fail2ban |
| `livrables/` | Rapport du volet, carnet de bord, déclaration d'usage de l'IA, explications |

## Installation et lancement
```
python -m pip install -r requirements.txt
copy .env.example .env          (matricule, mot de passe, User-Agent de la fiche)
cd ..\site_wouri\Librairie_Wouri && python serveur.py      (dans une autre fenêtre)
python main.py --vider          # base vide, collecte, analyse complète (≈ 1 min avec la NVD)
python main.py --hors-ligne     # rejoue l'analyse sur data/brut sans réseau
python main.py --vider --sans-nvd   # démonstration rapide (≈ 15 s)
python -m pytest -q tests
```

## Respect des règles de collecte
- User-Agent de la fiche ; délai = max(1 s, Crawl-delay du robots.txt) ; 429 → `Retry-After`.
- `robots.txt` interdit `/dsi/` et `/compte` à tous les robots : ces pages privées sont lues **avec nos
  identifiants, à la demande de la direction** (autorisation nommée dans `AUTORISATIONS_EXPLICITES`,
  chaque accès est journalisé). Aucune autre page interdite n'est visitée.
- Identifiants dans `.env` (exclu de Git). Le code du site n'est ni modifié ni lu : tout passe par HTTP.
- NVD : 6 s entre requêtes (recommandation NIST), cache local ; clé facultative `NVD_API_KEY`.
- Testé sur 4 graines différentes et sur la version 2 du site (API `/dsi/api/v2/composants`).
