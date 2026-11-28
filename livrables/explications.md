# Explications — Volet cybersécurité, pas à pas (pour débutant)

## 0. À faire AVANT la soutenance (10 min)
1. Le site doit tourner : fenêtre PowerShell →
   `cd "C:\Users\hp\Desktop\scrapping de données\site_wouri\Librairie_Wouri"` puis `python serveur.py`
   (laisser la fenêtre ouverte). Il répond sur http://127.0.0.1:8000.
2. Si tu as ta fiche personnelle `fiche.env`, mets-la dans ce dossier du site, et recopie ton
   matricule et ton mot de passe dans le `.env` de `Volet_Cyber_Wouri` (sinon : mode entraînement
   E0000 / entrainement, déjà rempli).
3. Seconde fenêtre : `cd "C:\Users\hp\Desktop\scrapping de données\Volet_Cyber_Wouri"` puis
   `python main.py --vider` → le résumé doit s'afficher en moins d'une minute.

## 1. L'histoire en une phrase
Le 3 novembre, la boutique en ligne a ramé pendant plus d'une heure. On soupçonne un robot. Notre
travail : **lire le journal du serveur comme un enquêteur**, trouver le coupable, prouver ce qui le
distingue des clients et du robot de Bing, écrire une **règle** qui le bloquerait sans gêner personne,
vérifier s'il **se déguise** en robot connu, puis regarder **quelles failles connues** touchent les
logiciels de la librairie.

**Analogie de terrain** : sur un chantier, un camion fait 300 allers-retours en une heure sur la
même piste et la défonce ; les autres engins passent 5 fois. Pas besoin de lire la plaque (qui peut
être fausse) : son **comportement** suffit à le repérer.

## 2. Les mots à connaître
| Mot | Explication simple |
|---|---|
| **Journal d'accès (access log)** | une ligne par requête : IP, date, page demandée, code de réponse, taille, Referer, User-Agent |
| **IP** | l'adresse de l'ordinateur qui fait la requête |
| **User-Agent (UA)** | ce que le programme dit de lui-même (« je suis Firefox »). **Il peut mentir** |
| **Code 200 / 429 / 503** | 200 = OK ; 429 = « trop de requêtes, ralentis » ; 503 = serveur saturé |
| **Débit** | nombre de requêtes par minute ou par seconde |
| **Fenêtre glissante de 60 s** | on compte les requêtes des 60 dernières secondes, à chaque instant (pas « minute d'horloge ») |
| **Faux positif** | un innocent bloqué par la règle (un visiteur, bingbot) |
| **Usurpation** | un robot qui prétend être Googlebot sans l'être |
| **CVE** | numéro officiel d'une faille (ex. CVE-2023-44487) |
| **CVSS** | note de gravité de 0 à 10 (≥ 9 critique, ≥ 7 haute) |
| **CPE** | « nom normalisé » d'un logiciel + version, pour interroger la NVD (ex. `cpe:2.3:a:f5:nginx:1.24.0`) |
| **NVD** | la base américaine des failles (NIST), consultable par API |
| **CISA KEV** | liste américaine des failles **réellement exploitées** par des attaquants |
| **CSRF** | jeton caché dans un formulaire, qui prouve que l'envoi vient bien de la page du site |

## 3. La chaîne, étape par étape
`connexion → téléchargement des journaux + inventaire → profil de chaque IP → robot → règle + faux positifs → usurpation → failles (NVD, CERT-FR) → ma trace → base SQLite + rapport`

### Étape 1 — Se connecter et collecter (`client_wouri.py`)
- Le journal est dans l'**Espace DSI**, réservé aux connectés. Le programme ouvre `/connexion`,
  récupère le **jeton CSRF** caché, puis envoie matricule + mot de passe (lus dans `.env`, jamais
  dans le code). Le cookie de session est conservé par `requests.Session()`.
- Politesse : User-Agent de la fiche, **1 s** entre requêtes (le robots.txt demande `Crawl-delay: 1`),
  429 → on attend `Retry-After`.
- **Piège du sujet** : le robots.txt interdit `/dsi/` aux robots. Notre réponse : c'est l'espace privé
  de la DSI, on y entre **avec nos identifiants, à la demande de la direction** ; le code n'autorise que
  `/dsi/` et `/compte`, nommément, et l'écrit dans le journal. On ne touche à rien d'autre d'interdit.
- Chaque page porte un **jeton de contrôle** (balise `<meta name="wouri-controle">` ou champ JSON
  `controle`) : il est rangé dans la table `controles(chemin, jeton, jour)`, comme l'exige le sujet.
- L'inventaire est une page remplie par JavaScript : son script appelle l'API `/dsi/api/inventaire`.
  On appelle **directement cette API** (plus rapide et plus fiable qu'un navigateur). Si elle répond 404
  (version 2 du site), on bascule sur `/dsi/api/v2/composants`.
- Résultat : **9 requêtes, 0 × 429, 5 jetons**.

### Étape 2 — Trouver le robot (`journal.py`)
1. `lire()` découpe chaque ligne avec une expression régulière (format « combined »).
2. `profils_ip()` fait la fiche de chaque IP : nombre de requêtes, **débit maximal sur 60 s
   glissantes** (fonction `debit_max` avec une file `deque`), débit sur 1 s, codes, pages, part de CSS.
3. `identifier_robot()` prend l'IP au débit maximal le plus élevé **et vérifie que c'est une valeur
   aberrante** (≥ 10 × la médiane et ≥ 3 × la deuxième). **Aucune IP n'est écrite dans le code** :
   c'est indispensable car l'enseignant change la graine.

Résultat : **102.64.136.167**, `Go-http-client/2.0`, **12:23 → 13:31** (69 min), **22 506 requêtes**,
**348/min** au pic, 6/s, uniquement `/catalogue/page-1…20.html` avec tous les tris, et il a **ignoré
4 088 réponses 429** (721 × 503 = serveur à genoux).

### Étape 3 — Le comparer aux autres (`familles`, `synthese_famille`)
| | Robot | bingbot | Visiteurs |
|---|---|---|---|
| IP | 1 | 124 | 268 |
| Débit max par IP | 348/min | 2/min | 5/min |
| CSS chargé | 0 % | 0 % | 20 % |
| 429 reçus | 4 088 (ignorés) | 0 | 0 |
| Pages | catalogue en boucle | fiches livres | de tout |

### Étape 4 — La règle de détection (`detection.py`)
**R1 : plus de 60 requêtes de pages en 60 s pour une même IP → bloquée 10 min**, sauf robot
d'indexation vérifié. Pourquoi 60 ? Parce que **60/min = 1/s = le Crawl-delay du robots.txt** : un robot
poli ne le dépasse jamais. On **rejoue le journal** ligne par ligne comme si la règle était en place :
- robot détecté **après 12 s**, **98,1 %** de ses requêtes bloquées ;
- **0 faux positif** sur 392 IP légitimes et 1 355 requêtes légitimes.
Le **balayage** de 5 à 240/min montre que l'écart est énorme ; 60 garde une marge × 12 sur les humains.
Le code génère aussi la règle prête à l'emploi pour **nginx** et **fail2ban** (`sorties/regles/`).

### Étape 5 — Usurpation (`usurpation.py`)
Un UA se falsifie en une ligne ; une IP, non. On télécharge les **listes officielles d'IP** de Google
et Microsoft, et on vérifie que chaque « Googlebot »/« bingbot » du journal y figure. En plus, **DNS
inverse** : l'IP de bingbot donne `msnbot-…search.msn.com`. Ici : 124 bingbot **authentiques** ; le robot
de l'incident ne prétend être personne. Avec deux autres graines, le robot se dit « Googlebot » depuis
une IP hors Google → **USURPATION** (c'est testé automatiquement).

### Étape 6 — Les failles de l'inventaire (`vulnerabilites.py`)
Pour chaque logiciel (nginx 1.24.0, PHP 8.1.33…) : nom → **CPE** → **NVD** (6 s d'attente entre deux
appels, comme le demande le NIST) → liste des CVE avec leur note CVSS et le drapeau « exploitée »
(CISA KEV). Puis **CERT-FR** : 30 alertes (failles exploitées) + 60 avis du volet IA.
**Priorité = gravité × exposition (+2 si exploitée)** : un logiciel visible d'Internet compte double.
Classement : **1. PHP** (critique, Internet, 2 failles exploitées, alerte CERT-FR) · 2. Redis
(9,9 ; et un cache ne devrait jamais être exposé à Internet !) · 3. OpenSSL · 4. WordPress · 5. nginx
· 6. Python (interne).

### Étape 7 — Ma propre trace
Le site enregistre aussi **mes** passages : 85 requêtes à la dernière exécution (le nombre augmente à
chaque lancement), 0 × 429, 24/min au maximum → ma règle ne me
bloquerait pas. Mais on voit mon matricule dans le User-Agent, 3 variantes de contact (mes essais) et
des requêtes d'Edge sans mon UA (tests Playwright) : leçon = **un UA unique et stable partout**.

## 4. Démonstration (4 minutes)
```
cd "C:\Users\hp\Desktop\scrapping de données\Volet_Cyber_Wouri"
python main.py --vider
```
Montrer dans le résumé : la fiche du robot → la comparaison → la ligne
« robot détecté=True après 12.0 s … faux positifs : 0 IP » → le tableau des seuils → bingbot
« authentiques=124 » → le classement des vulnérabilités → « MA TRACE » → « 9 requêtes, 0 × 429 ».

Puis :
```
python -m pytest -q tests
```
→ `6 passed` (dont le test du faux Googlebot).

Base SQLite (classement des failles) :
```
python -c "import sqlite3;c=sqlite3.connect('data/observatoire_cyber.db');[print(r) for r in c.execute('SELECT rang,produit,version,exposition,score_max,nb_exploitees_kev,score_priorite FROM vulnerabilites ORDER BY rang')]"
```
Jetons de contrôle :
```
python -c "import sqlite3;c=sqlite3.connect('data/observatoire_cyber.db');[print(r) for r in c.execute('SELECT * FROM controles')]"
```

## 5. Les deux épreuves pratiques
**Épreuve 1 — nouvelle graine.** L'enseignant relance le site avec une autre graine. Toi :
`python main.py --vider`. Rien d'autre : aucune IP ni UA n'est codé, le robot est retrouvé par son
comportement. Répété sur 4 graines : 4/4, 0 faux positif (dont 2 faux Googlebot démasqués et un robot
déguisé en Chrome). Si les versions de l'inventaire changent, la NVD est réinterrogée (≈ 6 s par logiciel).

**Épreuve 2 — version 2 du site.** Déjà gérée pour l'inventaire (repli sur `/dsi/api/v2/composants`).
Si autre chose casse, regarder dans cet ordre : le formulaire de connexion (`connexion()` : nom du
champ `csrf`), les chemins des journaux (`CHEMIN_INCIDENT` dans `main.py`), le format des lignes du
journal (`RE_LIGNE` dans `journal.py`).

## 6. Questions probables et réponses
**Q1. Quel robot est responsable ?** 102.64.136.167, `Go-http-client/2.0`, le 3/11 de 12:23 à 13:31,
22 506 requêtes, 348/min au maximum, uniquement les 20 pages du catalogue avec tous les tris.

**Q2. Qu'est-ce qui le distingue de bingbot et des visiteurs ?** Le débit (348/min contre 2 et 5), une
seule IP, le catalogue en boucle, aucun CSS chargé, Referer toujours vide, et surtout il **ignore les
4 088 réponses 429**. Bingbot est lent, la nuit, vise les fiches livres et vient d'IP Microsoft vérifiées.

**Q3. Pourquoi une fenêtre glissante plutôt que « par minute » ?** Un pic à cheval sur deux minutes
d'horloge est coupé en deux : 345 au lieu de 348. La fenêtre glissante voit le vrai maximum.

**Q4. Comment as-tu trouvé le robot sans connaître son IP ?** Valeur aberrante du débit maximal par IP :
≥ 10 × la médiane et ≥ 3 × la deuxième IP. Ici 348 contre une médiane de 2 et une deuxième à 5.

**Q5. Pourquoi le seuil de 60/min ?** = 1 requête/s = Crawl-delay du robots.txt. Marge × 12 sur le
visiteur le plus actif (5/min). Le balayage prouve qu'aucun seuil de 5 à 240 ne crée de faux positif ici.

**Q6. Comment mesures-tu les faux positifs ?** Je rejoue le journal avec la règle et je compte les IP
et requêtes légitimes (visiteurs + bingbot) qui auraient été bloquées : 0/392 IP, 0/1 355 requêtes.

**Q7. Quelles sont les limites de ta règle ?** Un robot qui se répartit sur des centaines d'IP ou qui
reste à 59/min passe. Il faudrait combiner : part de CSS, 429 ignorés, Referer vide, limite globale,
réputation des IP.

**Q8. Comment sais-tu que bingbot est vrai ?** Son IP est dans la liste officielle publiée par Microsoft
(`bingbot.json`) et le DNS inverse donne `msnbot-…search.msn.com`. Le User-Agent seul ne prouve rien.

**Q9. Le robot usurpe-t-il un robot connu ?** Avec ma graine, non : il s'annonce comme la bibliothèque Go
par défaut. Avec d'autres graines, il se dit Googlebot depuis une IP hors Google → usurpation détectée.

**Q10. Tes trois mesures de protection ?** 1) Limite par IP + bannissement des récidivistes (nginx
`limit_req` + fail2ban) — le 429 seul ne suffit pas, il l'ignore ; 2) cache des pages du catalogue
(60 URL seulement !) ; 3) supervision avec alerte au-delà de 60/min, et vérification des robots par IP.

**Q11. Pourquoi tu accèdes à /dsi/ alors que le robots.txt l'interdit ?** Le robots.txt s'adresse aux
robots qui parcourent le site public. `/dsi/` est un espace privé où j'entre avec **mes** identifiants,
pour la mission que la direction m'a confiée. Le code n'autorise que ces chemins, nommément, et le
journalise. Je ne visite aucune autre page interdite (`/recherche` par exemple).

**Q12. Comment récupères-tu l'inventaire rendu en JavaScript ?** Le script de la page appelle l'API JSON
`/dsi/api/inventaire` (visible dans l'onglet Réseau des outils de développement). J'appelle cette API
directement avec ma session : moins de requêtes, pas de navigateur, données déjà structurées.

**Q13. Comment classes-tu les vulnérabilités ?** Gravité CVSS maximale (critique 4 … basse 1) × exposition
(Internet 2, interne 1), +2 si la faille est exploitée (CISA KEV ou alerte CERT-FR). PHP est premier :
critique, exposé, exploité.

**Q14. Peut-on se fier aux CVE de la NVD ?** Pas aveuglément : correspondance par version → faux
positifs (CVE-2020-29396 concerne Odoo, pas Python ; CVE-2026-31789 d'OpenSSL ne touche que le 32 bits) ;
et les distributions corrigent sans changer le numéro de version.

**Q15. Combien de requêtes ton volet envoie-t-il ?** 9 au site Wouri, 0 × 429 ; 6 à la NVD (une par
logiciel, 6 s d'écart) ; une fois pour toutes 33 au CERT-FR (mises en cache).

**Q16. Comment la Librairie pourrait-elle détecter ta collecte ?** Mon UA contient mon matricule ; mon
IP ; mon rythme régulier d'1 requête/s ; mes accès à `/dsi/` ; le journal `mes-acces.log` les liste tous.
Elle peut me limiter avec la même règle R1 ou désactiver mon compte.

**Q17. Change le seuil à 30.** → `detection.py`, ligne `SEUIL = 60` → `SEUIL = 30`, puis
`python main.py --hors-ligne`.

**Q18. Ajoute un signal : IP qui ne charge jamais de CSS.** → dans `journal.py`, la fiche contient déjà
`part_statique` ; filtre : `[p["ip"] for p in profils.values() if p["requetes"] > 50 and p["part_statique"] == 0]`.

**Q19. Montre que ta règle ne bloque pas un robot poli.** → `python -m pytest -q tests -k poli`
(600 requêtes à 1/s : jamais signalé).

**Q20. Qu'est-ce que tu as fait avec l'IA ?** Voir `declaration_usage_IA.md` : l'IA a écrit le code et
les documents ; j'ai exécuté, contrôlé les chiffres, lancé les tests et répété les épreuves.
