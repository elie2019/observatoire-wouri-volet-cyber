"""Croisement de l'inventaire du SI avec la NVD (NIST) et le CERT-FR, puis classement.

NVD : API 2.0, paramètre virtualMatchString = identifiant CPE produit:version.
      Sans clé : 5 requêtes / 30 s ; le NIST recommande 6 s entre deux requêtes -> DELAI_NVD = 6.
CERT-FR : alertes (vulnérabilités activement exploitées) + avis du volet IA s'ils sont présents.
Classement : priorité = gravité (CVSS max) × exposition (Internet / interne), + bonus si exploitée.
"""
import json
import logging
import re
import time
from pathlib import Path

import requests

log = logging.getLogger("vuln")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DELAI_NVD = 6.0

# nom du produit dans l'inventaire (= nom endoflife.date) -> partie CPE « type:éditeur:produit »
CPE = {
    "nginx": "a:f5:nginx", "postgresql": "a:postgresql:postgresql", "python": "a:python:python",
    "php": "a:php:php", "ubuntu": "o:canonical:ubuntu_linux", "openssl": "a:openssl:openssl",
    "redis": "a:redis:redis", "wordpress": "a:wordpress:wordpress", "apache": "a:apache:http_server",
    "mysql": "a:oracle:mysql", "mariadb": "a:mariadb:mariadb", "openssh": "a:openbsd:openssh",
    "tomcat": "a:apache:tomcat", "nodejs": "a:nodejs:node.js", "debian": "o:debian:debian_linux",
}
POIDS_GRAVITE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, None: 0}
POIDS_EXPOSITION = {"internet": 2, "interne": 1}


def _score(cve):
    """Meilleure métrique disponible : CVSS 4.0 > 3.1 > 3.0 > 2.0."""
    m = cve.get("metrics", {})
    for cle in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(cle):
            prim = next((x for x in m[cle] if x.get("type") == "Primary"), m[cle][0])
            d = prim["cvssData"]
            sev = d.get("baseSeverity") or prim.get("baseSeverity")
            return d.get("baseScore"), sev, cle.replace("cvssMetric", ""), d.get("attackVector") or d.get("accessVector")
    return None, None, None, None


def interroger_nvd(composant, cache: Path, user_agent, cle_api=None):
    """Toutes les CVE de la NVD qui concernent produit:version (pagination startIndex)."""
    produit = composant["produit"].lower()
    if produit not in CPE:
        log.warning("pas de CPE connu pour %s : composant non vérifié", produit)
        return None
    version = composant["version"]
    cpe = f"cpe:2.3:{CPE[produit]}:{version}"
    fichier = cache / f"{produit}_{version}.json"
    if fichier.exists():
        return json.loads(fichier.read_text(encoding="utf-8"))
    entetes = {"User-Agent": user_agent}
    if cle_api:
        entetes["apiKey"] = cle_api
    vulns, debut, total, requetes = [], 0, None, 0
    while total is None or debut < total:
        for essai in range(4):
            time.sleep(DELAI_NVD)
            requetes += 1
            r = requests.get(NVD, params={"virtualMatchString": cpe, "resultsPerPage": 2000, "startIndex": debut},
                             headers=entetes, timeout=90)
            if r.status_code in (403, 429, 503):           # limite de débit de la NVD
                time.sleep(int(r.headers.get("Retry-After", 30)))
                continue
            r.raise_for_status()
            break
        d = r.json()
        total = d["totalResults"]
        vulns += d["vulnerabilities"]
        debut += d["resultsPerPage"] or 1
        if debut > 10000:                                  # borne de sécurité
            break
    res = {"cpe": cpe, "total": total, "requetes": requetes, "cves": []}
    for v in vulns:
        c = v["cve"]
        score, sev, version_cvss, vecteur = _score(c)
        res["cves"].append({"id": c["id"], "publiee": c.get("published", "")[:10], "score": score,
                            "gravite": sev, "cvss": version_cvss, "vecteur": vecteur,
                            "exploitee_cisa_kev": bool(c.get("cisaExploitAdd")),
                            "resume": next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")[:200]})
    cache.mkdir(parents=True, exist_ok=True)
    fichier.write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")
    return res


def alertes_certfr(cache: Path, user_agent, pages=3, delai=2.0):
    """Alertes CERT-FR (failles exploitées) : liste paginée puis export JSON de chaque alerte."""
    fichier = cache / "alertes_certfr.json"
    if fichier.exists():
        return json.loads(fichier.read_text(encoding="utf-8"))
    s = requests.Session()
    s.headers["User-Agent"] = user_agent
    refs, alertes = [], []
    for n in range(1, pages + 1):
        time.sleep(delai)
        r = s.get(f"https://cert.cyber.gouv.fr/alerte/page/{n}/", timeout=30)
        if r.status_code != 200:
            break
        r.encoding = "utf-8"
        nouveaux = [x for x in dict.fromkeys(re.findall(r'/alerte/(CERTFR-\d{4}-ALE-\d+)/', r.text)) if x not in refs]
        if not nouveaux:
            break
        refs += nouveaux
    for ref in refs:
        time.sleep(delai)
        r = s.get(f"https://cert.cyber.gouv.fr/alerte/{ref}/json/", timeout=30)
        if r.status_code != 200:
            continue
        r.encoding = "utf-8"
        d = r.json()
        alertes.append({"reference": ref, "titre": d.get("title", ""),
                        "produits": [a.get("description", "") for a in d.get("affected_systems", [])],
                        "cves": [c.get("name") for c in d.get("cves", [])]})
    cache.mkdir(parents=True, exist_ok=True)
    fichier.write_text(json.dumps(alertes, ensure_ascii=False), encoding="utf-8")
    return alertes


def avis_volet_ia(chemin: Path):
    """Avis CERT-FR collectés par le volet IA (avis.jsonl), s'ils existent."""
    if not chemin.exists():
        return []
    return [json.loads(l) for l in chemin.read_text(encoding="utf-8").splitlines() if l.strip()]


def croiser_certfr(composant, cves_nvd, alertes, avis):
    produit = composant["produit"].lower()
    ids = {c["id"] for c in cves_nvd}
    motif = re.compile(rf"\b{re.escape(produit)}\b", re.I)
    res = []
    for a in alertes:
        communs = ids & set(a["cves"])
        if communs or motif.search(a["titre"] + " " + " ".join(a["produits"])):
            res.append({"source": "alerte", "reference": a["reference"], "titre": a["titre"],
                        "cves_communes": sorted(communs)})
    for a in avis:
        communs = ids & set(a.get("cves", []))
        if communs or motif.search(a.get("titre", "") + " " + " ".join(a.get("produits", []))):
            res.append({"source": "avis", "reference": a["reference"], "titre": a["titre"],
                        "cves_communes": sorted(communs)})
    return res


def classer(composant, nvd, certfr):
    cves = nvd["cves"] if nvd else []
    compte = {g: sum(1 for c in cves if c["gravite"] == g) for g in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    gravite_max = max((c["gravite"] for c in cves), key=lambda g: POIDS_GRAVITE.get(g, 0), default=None)
    score_max = max((c["score"] or 0 for c in cves), default=0)
    kev = sorted(c["id"] for c in cves if c["exploitee_cisa_kev"])
    alerte = any(x["source"] == "alerte" for x in certfr)
    expo = POIDS_EXPOSITION.get(composant["exposition"].strip().lower(), 1)
    priorite = POIDS_GRAVITE.get(gravite_max, 0) * expo + (2 if kev or alerte else 0)
    return {
        "produit": composant["produit"], "version": composant["version"], "serveur": composant["serveur"],
        "exposition": composant["exposition"], "cpe": nvd["cpe"] if nvd else None,
        "nb_cve": len(cves), "critiques": compte["CRITICAL"], "hautes": compte["HIGH"],
        "moyennes": compte["MEDIUM"], "basses": compte["LOW"],
        "gravite_max": gravite_max, "score_max": score_max,
        "exploitees_kev": kev, "nb_exploitees_kev": len(kev),
        "certfr": [f'{x["reference"]} ({x["source"]})' for x in certfr][:10], "alerte_certfr": alerte,
        "score_priorite": priorite,
        "top_cves": [f'{c["id"]} ({c["score"]})' for c in sorted(cves, key=lambda c: -(c["score"] or 0))[:5]],
    }
