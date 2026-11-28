"""Client HTTP poli pour le site de la Librairie Wouri (collecte uniquement par HTTP).

- User-Agent de la fiche : ObservatoireWouri/1.0 (+MATRICULE; contact)
- robots.txt lu et respecté ; Crawl-delay appliqué (délai = max(DELAI, Crawl-delay))
- 429 -> attente Retry-After ; 5xx / réseau -> attente exponentielle, 4 essais
- connexion par formulaire (jeton CSRF), identifiants lus dans .env
- chaque jeton de contrôle (balise meta « wouri-controle » ou champ JSON « controle »)
  est enregistré dans la table controles(chemin, jeton, jour)
"""
import json
import logging
import random
import re
import sqlite3
import time
from datetime import date
from urllib import robotparser
from urllib.parse import urljoin, urlparse

import requests

log = logging.getLogger("wouri")

# robots.txt interdit /dsi/ et /compte à TOUS les robots. Ces pages sont l'espace privé de la
# DSI : l'accès est fait avec NOS identifiants, à la demande explicite de la direction (sujet,
# § 1 et mission 3). On l'autorise donc nommément, on le journalise, et rien d'autre n'est permis.
AUTORISATIONS_EXPLICITES = ("/dsi/", "/compte")
RE_META = re.compile(r'<meta name="wouri-controle" content="([0-9a-f]+)"')


class ClientWouri:
    def __init__(self, base, user_agent, base_sqlite, delai=1.0, essais=4):
        self.base = base.rstrip("/")
        self.s = requests.Session()
        self.s.headers["User-Agent"] = user_agent
        self.ua = user_agent
        self.essais = essais
        self.dernier = 0.0
        self.stats = {"requetes": 0, "reponses_429": 0, "erreurs": 0, "acces_autorises_hors_robots": 0}
        self.robots = robotparser.RobotFileParser(self.base + "/robots.txt")
        self.robots.read()
        self.stats["requetes"] += 1                     # la lecture du robots.txt est une requête
        self.delai = max(delai, float(self.robots.crawl_delay(user_agent) or 0))
        self.db = sqlite3.connect(base_sqlite)
        self.db.execute("CREATE TABLE IF NOT EXISTS controles(chemin TEXT, jeton TEXT, jour TEXT, "
                        "PRIMARY KEY(chemin, jour))")

    # ----------------------------------------------------------------- requêtes
    def _autorise(self, chemin):
        if self.robots.can_fetch(self.ua, self.base + chemin):
            return True
        if chemin.startswith(AUTORISATIONS_EXPLICITES):
            self.stats["acces_autorises_hors_robots"] += 1
            log.info("accès authentifié autorisé par la DSI (hors robots.txt) : %s", chemin)
            return True
        return False

    def requete(self, methode, chemin, **kw):
        if not self._autorise(chemin):
            raise PermissionError(f"robots.txt interdit {chemin}")
        url = urljoin(self.base + "/", chemin.lstrip("/"))
        for essai in range(1, self.essais + 1):
            attente = self.delai - (time.monotonic() - self.dernier)
            if attente > 0:
                time.sleep(attente)
            self.dernier = time.monotonic()
            self.stats["requetes"] += 1
            try:
                r = self.s.request(methode, url, timeout=15, **kw)
            except requests.RequestException as e:
                self.stats["erreurs"] += 1
                time.sleep(2 ** essai + random.random())
                log.warning("réseau %s : %s", chemin, e)
                continue
            if r.status_code == 429:
                self.stats["reponses_429"] += 1
                pause = float(r.headers.get("Retry-After", "5"))
                log.warning("429 sur %s -> Retry-After %ss", chemin, pause)
                time.sleep(pause)
                continue
            if r.status_code >= 500:
                self.stats["erreurs"] += 1
                time.sleep(2 ** essai + random.random())
                continue
            r.encoding = "utf-8"
            self._noter_jeton(chemin, r)
            return r
        raise RuntimeError(f"échec après {self.essais} essais : {chemin}")

    def get(self, chemin, **kw):
        return self.requete("GET", chemin, **kw)

    # ----------------------------------------------------------------- jetons de contrôle
    def _noter_jeton(self, chemin, r):
        jeton = None
        if "html" in r.headers.get("Content-Type", ""):
            m = RE_META.search(r.text)
            jeton = m.group(1) if m else None
        elif "json" in r.headers.get("Content-Type", ""):
            try:
                d = r.json()
                jeton = d.get("controle") or d.get("meta", {}).get("controle")
            except ValueError:
                pass
        if jeton:
            chemin_complet = urlparse(r.url).path + (("?" + urlparse(r.url).query) if urlparse(r.url).query else "")
            self.db.execute("INSERT OR REPLACE INTO controles VALUES (?,?,?)",
                            (chemin_complet, jeton, date.today().isoformat()))
            self.db.commit()

    # ----------------------------------------------------------------- connexion
    def connexion(self, matricule, mot_de_passe):
        page = self.get("/connexion").text
        m = re.search(r'name="csrf" value="([^"]+)"', page)
        if not m:
            raise RuntimeError("jeton CSRF introuvable sur /connexion (structure du site changée ?)")
        r = self.requete("POST", "/connexion", allow_redirects=False,
                         data={"csrf": m.group(1), "matricule": matricule, "mot_de_passe": mot_de_passe})
        if r.status_code not in (302, 303) or "erreur" in r.headers.get("Location", ""):
            raise RuntimeError("connexion refusée : vérifier WOURI_MATRICULE / WOURI_MOT_DE_PASSE dans .env")
        log.info("connecté en tant que %s", matricule)

    # ----------------------------------------------------------------- ressources DSI
    def inventaire(self):
        """Version 1 : /dsi/api/inventaire ; version 2 du site : /dsi/api/v2/composants."""
        self.get("/dsi/inventaire")                      # la page (remplie en JavaScript) : jeton
        try:
            d = self.get("/dsi/api/inventaire").json()
            return d["composants"], d
        except (requests.HTTPError, KeyError, ValueError, RuntimeError):
            pass
        r = self.get("/dsi/api/v2/composants")
        d = r.json()
        comp = [{"produit": c["nom"], "libelle": c["description"], "version": c["version_installee"],
                 "serveur": c["hote"], "exposition": c["zone"]} for c in d["data"]["items"]]
        return comp, d

    def journal(self, chemin):
        r = self.get(chemin)
        if r.status_code != 200 or "text/plain" not in r.headers.get("Content-Type", ""):
            raise RuntimeError(f"journal inaccessible : {chemin} ({r.status_code})")
        return r.text


def json_brut(obj):
    return json.dumps(obj, ensure_ascii=False, indent=1)
