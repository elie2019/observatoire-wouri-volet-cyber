# Rapport — Volet cybersécurité
Observatoire du SI de la Librairie Wouri · Scraping de données M1 · KEYCE 2026-2027
Données : site en mode entraînement (compte E0000). Les résultats changent avec la graine ; le code,
lui, ne contient aucune valeur propre à une graine (testé sur 4 autres graines et sur la version 2).

## 1. Collecte
| Ressource | Chemin | Accès |
|---|---|---|
| Journal de l'incident | `/dsi/journaux/incident-2026-11-03.log` | connexion requise |
| Journal de mes accès | `/dsi/journaux/mes-acces.log` | connexion requise |
| Inventaire du SI | `/dsi/api/inventaire` (v2 : `/dsi/api/v2/composants`) — API JSON appelée par le JavaScript de `/dsi/inventaire` | connexion requise |

- Connexion par **formulaire** : on lit le jeton CSRF caché de `/connexion`, puis on envoie
  matricule + mot de passe (lus dans `.env`) ; le cookie de session est gardé par `requests.Session`.
- **robots.txt** : `Disallow: /recherche, /compte, /dsi/` ; `Crawl-delay: 1` ; GPTBot interdit partout.
  Les pages `/dsi/` sont privées : on y accède **avec nos identifiants, à la demande de la direction**.
  Le code n'autorise que ces préfixes, nommément, et journalise chaque accès. Délai : 1 s.
- **9 requêtes**, **0 réponse 429**, **5 jetons de contrôle** enregistrés dans `controles(chemin, jeton, jour)`.

## 2. Le robot de l'incident (version de base)
Méthode : profil de chaque IP (volume, débit maximal sur **60 s glissantes** et sur 1 s, codes de
réponse, pages, part de fichiers statiques). Le robot est l'IP au débit maximal le plus élevé, **valeur
aberrante** (≥ 10 × la médiane et ≥ 3 × la 2e IP). Aucune adresse n'est codée en dur.

| Élément | Résultat |
|---|---|
| Adresse IP | **102.64.136.167** |
| User-Agent | **`Go-http-client/2.0`** (valeur par défaut de la bibliothèque HTTP du langage Go) |
| Période | **3 novembre 2026, 12:23:00 → 13:31:59** (69 min : « plus d'une heure ») |
| Nombre de requêtes | **22 506** (93 % du journal de la journée, qui compte 24 152 lignes) |
| Débit moyen | 326 requêtes / min |
| Débit maximal | **348 requêtes / 60 s** (pic à partir de 12:55:37) ; **6 requêtes / s** |
| Pages visées | uniquement **`/catalogue/page-N.html`**, pages 1 à 20, avec tous les tris (`?tri=note`, `prix`, `titre`) |
| Codes de réponse | 17 697 × 200, **4 088 × 429** (ignorés : il continue), **721 × 503** (serveur saturé) |
| Usurpation | aucune : il ne se présente pas comme un robot connu |

À titre de comparaison : la 2e IP la plus active ne dépasse pas **5 requêtes / min** ; la médiane est 2.

## 3. Ce qui le distingue du robot d'indexation et des visiteurs (question 2)
| Critère | Robot de l'incident | Robot d'indexation (bingbot) | Visiteurs |
|---|---|---|---|
| Adresses IP | 1 | 124 (40.77.167.x), **vérifiées Microsoft** | 268 |
| Requêtes | 22 506 en 69 min | 178 sur 3 h 45 (02:00 → 05:44, heures creuses) | 1 468 sur la journée |
| Débit max par IP | **348 / min, 6 / s** | 2 / min | 5 / min |
| Requêtes par IP | 22 506 | ≤ 4 | ≤ 9 |
| Pages | catalogue seul, en boucle | fiches `/livre/…` (pages utiles à indexer) | accueil, recherche, catalogue, fiches |
| Fichiers statiques (CSS) | **0 %** | 0 % | **20 %** (un navigateur charge le style) |
| Réaction aux 429 | **ignore 4 088 refus** | jamais limité | jamais limité |
| Identité | UA de bibliothèque, aucun contact | UA déclaré + URL d'information, IP officielle | UA de navigateurs (6 modèles) |

## 4. Trois mesures de protection (version de base)
1. **Limiter le débit par IP et bannir les récidivistes.** Le site renvoie déjà 429, mais le robot
   les ignore : il faut une sanction qui coûte. nginx `limit_req` à 60 requêtes/min par IP (règle R1,
   fichier `sorties/regles/nginx_wouri.conf`) + **fail2ban** qui bannit 10 min une IP qui dépasse le
   seuil (`sorties/regles/fail2ban_*`).
2. **Mettre en cache les pages du catalogue** (micro-cache nginx de 30 à 60 s, ou CDN) : 22 506 requêtes
   sur seulement 20 pages × 3 tris = 60 URL distinctes. Servies depuis le cache, elles ne touchent plus
   l'application ni la base : plus de 503.
3. **Superviser et alerter** : compter chaque minute les requêtes par IP (c'est ce que fait
   l'observatoire) et alerter au-delà de 60/min ; publier un flux ou une API du catalogue pour les
   réutilisateurs légitimes, avec conditions d'usage. En complément : vérifier les robots d'indexation
   par leurs plages IP officielles (§ 6) plutôt que par leur User-Agent.

## 5. Règle de détection et faux positifs (version approfondie)
**Règle R1** : une IP est signalée dès qu'elle dépasse **60 requêtes de pages (hors `/static/`) sur
60 secondes glissantes**, sauf robot d'indexation **dont l'IP est vérifiée** ; elle est alors bloquée
10 minutes. **Pourquoi 60 ?** 60/min = 1 requête/s = exactement le `Crawl-delay: 1` du robots.txt :
un robot qui respecte les règles du site n'est jamais bloqué, un visiteur (≤ 5/min) non plus.

Mesure en rejouant le journal requête par requête (vérité terrain = familles du § 3) :
| | Résultat |
|---|---|
| Robot détecté | **oui, 12 s après sa 1re requête** |
| Requêtes du robot bloquées | **98,13 %** (22 086 / 22 506) |
| Faux positifs (IP légitimes signalées) | **0 / 392** (0 visiteur, 0 bingbot) |
| Requêtes légitimes bloquées | **0 / 1 355** |

Balayage des seuils (`sorties/detection_seuils.csv`) :
| Seuil (req/min) | 5 | 10 | 20 | 30 | **60** | 120 | 240 |
|---|---|---|---|---|---|---|---|
| Robot détecté | oui | oui | oui | oui | **oui** | oui | oui |
| Faux positifs (IP) | 0 | 0 | 0 | 0 | **0** | 0 | 0 |
| Requêtes du robot bloquées | 99,8 % | 99,7 % | 99,4 % | 99,1 % | **98,1 %** | 96,3 % | 92,5 % |

Sur ce journal, l'écart est si net (5 contre 348) que tout seuil entre 5 et 240 sépare parfaitement.
On ne prend pas le plus bas : **5/min bloquerait un humain qui ouvre plusieurs onglets ou un robot
poli**. 60 garde une marge de × 12 au-dessus des visiteurs et respecte le Crawl-delay. Sans la liste
blanche des robots vérifiés, le résultat est identique ici (bingbot ne fait que 2/min), mais elle
protège l'indexation si bingbot accélère.

**Limites de R1** : un robot qui répartit ses requêtes sur beaucoup d'IP (réseau de proxys) ou qui
reste juste sous 60/min n'est pas vu ; compléter par d'autres signaux (0 % de CSS, 100 % de Referer
vide, 429 ignorés) et par une limite globale.

**Généralisation** — rejouée sur 4 autres graines et sur la version 2 du site :
| Graine | Robot (UA) | Requêtes | Détecté après | Faux positifs | Usurpation |
|---|---|---|---|---|---|
| entraînement | Go-http-client/2.0 | 22 506 | 12 s | 0 | non |
| graine-alpha | HeadlessChrome/150 | 14 850 | 13 s | 0 | non |
| graine-beta | **Googlebot/2.1** | 28 794 | 11 s | 0 | **OUI** (IP hors plages Google ; DNS inverse d'un FAI) |
| graine-gamma | **Googlebot/2.1** | 26 928 | 11 s | 0 | **OUI** |
| graine-delta | Chrome/120 (UA de navigateur !) | 18 406 | 17 s | 0 | non |
| graine-v2 (site v2) | python-httpx/0.28.1 | 28 980 | 10 s | 0 | non |

Le cas *graine-delta* montre pourquoi la règle repose sur le **comportement** et pas sur le
User-Agent : ce robot se déguise en navigateur ordinaire.

## 6. Le robot usurpe-t-il l'identité d'un robot connu ?
Un User-Agent se falsifie en une ligne ; une adresse IP, non. Méthode recommandée par Google et
Microsoft : l'IP doit appartenir aux **plages officielles publiées** (`googlebot.json`,
`bingbot.json`) et, en complément, le **DNS inverse** doit donner `*.googlebot.com` /
`*.search.msn.com` puis se résoudre vers la même IP.

Avec la graine d'entraînement : le robot de l'incident (`Go-http-client`) **ne se réclame d'aucun
robot connu** : pas d'usurpation, il est simplement anonyme. Les **124 IP bingbot sont authentiques**
(dans les plages Microsoft ; ex. DNS : `msnbot-40-77-167-209.search.msn.com`).
Avec les graines *beta* et *gamma*, le robot s'annonce « Googlebot » depuis une IP hors des plages
Google : **usurpation détectée** (test automatisé `test_faux_googlebot_detecte`).

## 7. Inventaire × NVD × CERT-FR, classés par gravité et exposition
Méthode : nom + version → identifiant **CPE** (ex. `cpe:2.3:a:f5:nginx:1.24.0`) → API NVD 2.0
(`virtualMatchString`, 6 s entre requêtes). Gravité = meilleure métrique CVSS disponible (4.0 > 3.1 >
3.0 > 2.0). « Exploitée » = présente au catalogue **CISA KEV**. CERT-FR : 30 **alertes** (failles
activement exploitées) + 60 **avis** du volet IA, par CVE commune ou nom du produit.
**Priorité = poids de la gravité maximale (critique 4, haute 3, moyenne 2, basse 1) × exposition
(Internet 2, interne 1), + 2 si exploitée (KEV ou alerte CERT-FR).**

| Rang | Composant | Serveur / exposition | CVE | Critiques | Hautes | CVSS max | Exploitées | CERT-FR | Priorité |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **PHP 8.1.33** | srv-web-01 · Internet | 5 | 2 | 2 | 9,2 | **2** (CVE-2026-109618, -109619) | alerte ALE-014 + 3 avis | **10** |
| 2 | Redis 8.2.1 | srv-web-01 · Internet | 8 | 1 | 6 | **9,9** (CVE-2025-49844) | 0 | — | 8 |
| 3 | OpenSSL 3.0.17 | srv-web-01 · Internet | 39 | 4 | 19 | 9,8 | 0 | 6 avis | 8 |
| 4 | WordPress 6.2.6 | srv-blog · Internet | 2 | 0 | 2 | 8,1 | **2** (dont exécution de code à distance) | alerte ALE-007 | 8 |
| 5 | nginx 1.24.0 | srv-web-01 · Internet | 2 | 0 | 1 | 7,5 | **1** (CVE-2023-44487, HTTP/2 Rapid Reset) | alerte ALE-017 + 1 avis | 8 |
| 6 | Python 3.9.21 | srv-fichiers · interne | 17 | 0 | 4 | 8,8 | 0 | 1 avis | 3 |

Lecture : tout ce qui est exposé à Internet passe avant le composant interne ; PHP arrive en tête
parce qu'il cumule critique + exposé + exploité. **Redis exposé sur Internet** est en soi une anomalie
de configuration (un cache ne devrait jamais l'être) : le fermer au réseau public est la mesure la
plus rapide.

**Limites de ce croisement** (à dire à l'oral) :
- correspondance par version : faux positifs possibles. Ex. **CVE-2020-29396** est rattachée à Python
  par la NVD mais concerne un logiciel écrit en Python (Odoo) ; **CVE-2026-31789** (OpenSSL, 9,8) ne
  touche que les **systèmes 32 bits** ;
- les distributions Linux corrigent souvent sans changer de numéro de version (rétroportages) ;
- le croisement CERT-FR par nom de produit est large (un avis qui cite « PHP » parmi d'autres produits) ;
- pour Ubuntu (autres graines), la NVD renvoie des centaines de CVE du système : à filtrer.

## 8. Ma propre trace dans le journal (`mes-acces.log`)
| Élément | Valeur |
|---|---|
| Requêtes enregistrées à mon nom | 85 à la dernière exécution (depuis le 27/11, toutes mes sessions ; le nombre augmente à chaque exécution) |
| Adresse IP | 127.0.0.1 (site hébergé sur ma machine) |
| User-Agents | `ObservatoireWouri/1.0 (+E0000; …)` (3 variantes de contact au fil des essais) + **Edge** (tests Playwright) |
| Codes | 80 × 200, 5 × 302 (redirections de connexion) ; **0 × 429** |
| Débit maximal | 24 requêtes / min, 2 / s |
| Signalé par ma propre règle ? | **non** (24 < 60) |

Constats : mon matricule apparaît en clair dans le User-Agent (c'est voulu : le site doit pouvoir
m'identifier et me contacter) ; on voit mes essais successifs (3 contacts différents) — il faut **un
User-Agent unique et stable** ; les requêtes faites avec Edge pour Playwright ne portent pas mon
User-Agent : à corriger en le fixant dans le contexte du navigateur (`user_agent=` de `new_context`).

## 9. Réponses aux questions du sujet
- **Q2** — voir §§ 2 et 3 : 102.64.136.167, `Go-http-client/2.0`, 12:23 → 13:31, 22 506 requêtes,
  348/min ; il se distingue par son débit (× 70 un visiteur), son IP unique, son parcours en boucle du
  catalogue, l'absence de CSS et l'**ignorance des 4 088 réponses 429**.
- **Q3** — volet cybersécurité : **9 requêtes** au site Wouri par exécution (robots.txt, connexion ×2,
  `/dsi/`, `/dsi/journaux/`, 2 journaux, page + API d'inventaire), **0 réponse 429**. NVD : 6 requêtes
  (une par composant) ; CERT-FR : 3 pages de liste + 30 alertes, une seule fois (cache).
- **Q4** — composants à traiter d'abord (vulnérabilités) : PHP 8.1.33, puis Redis, OpenSSL, WordPress,
  nginx, enfin Python (interne). La fin de vie (endoflife.date) relève du volet ASI.
- **Q5** — la Librairie peut me détecter par : mon User-Agent unique, le matricule qu'il contient,
  mon IP, mon rythme régulier de 1 requête/s, mes accès à `/dsi/` interdits aux robots, et le journal
  `mes-acces.log` lui-même ; me limiter par R1 (au-delà de 60/min), par le 429 existant, ou en
  désactivant mon compte.
- **Q6** — dépendances à la structure du site : chemin et champ `csrf` du formulaire de connexion,
  chemins des journaux, format « combined » du journal (expression régulière `RE_LIGNE`), URL et
  champs de l'API d'inventaire (v1 `composants/produit/version…`, v2 `data.items/nom/version_installee…`,
  les deux sont gérés), balise `meta wouri-controle` des jetons.

## 10. Limites générales
Journal fictif et IP fictives (le DNS inverse renvoie des noms réels sans rapport) ; vérité terrain
des faux positifs établie par l'analyse multi-critères, pas par un étiquetage externe ; une seule
journée de trafic ; la NVD évolue chaque jour (résultats datés du 28/11/2026).
