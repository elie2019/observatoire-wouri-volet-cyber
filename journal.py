"""Analyse d'un journal d'accès au format « combined » (Apache / nginx).

Identification du robot responsable SANS valeur codée en dur : on calcule, pour chaque IP,
son volume, son débit maximal sur 60 s glissantes et sur 1 s, ses codes de réponse, ses pages.
Le robot de l'incident est l'IP dont le débit maximal est le plus élevé et très au-dessus
de toutes les autres (valeur aberrante). Cela marche quelle que soit la graine.
"""
import re
from collections import Counter, defaultdict, deque
from datetime import datetime
from statistics import median

RE_LIGNE = re.compile(r'(?P<ip>\S+) \S+ \S+ \[(?P<date>[^\]]+)\] "(?P<methode>\S+) (?P<chemin>\S+)[^"]*" '
                      r'(?P<statut>\d{3}) (?P<taille>\d+|-) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"')
MOTS_ROBOTS = re.compile(r"bot|crawl|spider|slurp|python|go-http|curl|wget|httpx|headless|scrapy", re.I)


def lire(texte):
    """Texte du journal -> liste de dicts ; lignes illisibles comptées à part."""
    lignes, illisibles = [], 0
    for brut in texte.splitlines():
        m = RE_LIGNE.match(brut)
        if not m:
            illisibles += bool(brut.strip())
            continue
        d = m.groupdict()
        d["t"] = datetime.strptime(d["date"], "%d/%b/%Y:%H:%M:%S %z")
        d["statique"] = d["chemin"].startswith("/static/")
        lignes.append(d)
    lignes.sort(key=lambda x: x["t"])
    return lignes, illisibles


def debit_max(instants, fenetre_s):
    """Nombre maximal de requêtes dans une fenêtre glissante ]t-fenetre, t]."""
    q, best, debut = deque(), 0, None
    for t in instants:
        q.append(t)
        while (t - q[0]).total_seconds() >= fenetre_s:
            q.popleft()
        if len(q) > best:
            best, debut = len(q), q[0]
    return best, debut


def gabarit(chemin):
    """/catalogue/page-12.html -> /catalogue/page-N.html (pour regrouper les pages visées)."""
    return re.sub(r"\d+", "N", chemin.split("?")[0])


def profils_ip(lignes):
    par_ip = defaultdict(list)
    for l in lignes:
        par_ip[l["ip"]].append(l)
    profils = {}
    for ip, ls in par_ip.items():
        instants = [l["t"] for l in ls if not l["statique"]]
        pm, debut_pic = debit_max(instants, 60)
        ps, _ = debit_max(instants, 1)
        profils[ip] = {
            "ip": ip, "requetes": len(ls), "debut": ls[0]["t"], "fin": ls[-1]["t"],
            "debit_max_min": pm, "debut_pic": debut_pic, "debit_max_s": ps,
            "user_agents": Counter(l["ua"] for l in ls),
            "statuts": Counter(l["statut"] for l in ls),
            "gabarits": Counter(gabarit(l["chemin"]) for l in ls),
            "chemins": Counter(l["chemin"] for l in ls),
            "part_statique": round(sum(l["statique"] for l in ls) / len(ls), 3),
            "referer_vide": round(sum(l["referer"] == "-" for l in ls) / len(ls), 3),
        }
    return profils


def identifier_robot(profils):
    """IP au débit maximal le plus élevé, à condition d'être une valeur aberrante (≥ 10 × la médiane
    et ≥ 3 × le 2e). Renvoie (ip, justification)."""
    tri = sorted(profils.values(), key=lambda p: p["debit_max_min"], reverse=True)
    med = median(p["debit_max_min"] for p in tri)
    premier, second = tri[0], tri[1] if len(tri) > 1 else {"debit_max_min": 0}
    aberrant = premier["debit_max_min"] >= 10 * max(med, 1) and premier["debit_max_min"] >= 3 * max(second["debit_max_min"], 1)
    return premier["ip"], {"debit_max_min": premier["debit_max_min"], "mediane_ip": med,
                           "second_ip": second.get("ip"), "second_debit": second["debit_max_min"],
                           "valeur_aberrante": aberrant}


def familles(profils, ip_robot):
    """Range chaque IP : robot de l'incident / robot d'indexation déclaré / autre robot déclaré / visiteur."""
    fam = {}
    for ip, p in profils.items():
        ua = p["user_agents"].most_common(1)[0][0]
        if ip == ip_robot:
            fam[ip] = "robot_incident"
        elif re.search(r"bingbot|googlebot|yandex|duckduck|applebot|baiduspider", ua, re.I):
            fam[ip] = "robot_indexation"
        elif MOTS_ROBOTS.search(ua):
            fam[ip] = "autre_robot"
        else:
            fam[ip] = "visiteur"
    return fam


def synthese_famille(profils, fam, nom):
    ps = [p for ip, p in profils.items() if fam[ip] == nom]
    if not ps:
        return None
    total = sum(p["requetes"] for p in ps)
    statuts, gab, uas = Counter(), Counter(), Counter()
    for p in ps:
        statuts.update(p["statuts"]); gab.update(p["gabarits"]); uas.update(p["user_agents"])
    return {
        "famille": nom, "nb_ip": len(ps), "requetes": total,
        "requetes_par_ip_max": max(p["requetes"] for p in ps),
        "debit_max_min_par_ip": max(p["debit_max_min"] for p in ps),
        "debit_max_s_par_ip": max(p["debit_max_s"] for p in ps),
        "part_statique": round(sum(p["part_statique"] * p["requetes"] for p in ps) / total, 3),
        "statuts": dict(statuts.most_common()), "pages": dict(gab.most_common(5)),
        "nb_user_agents": len(uas), "user_agent_principal": uas.most_common(1)[0][0],
        "debut": min(p["debut"] for p in ps).isoformat(), "fin": max(p["fin"] for p in ps).isoformat(),
    }


def fiche_robot(p, lignes):
    """Fiche demandée par le sujet : IP, UA, période, nombre de requêtes, débit max, pages visées."""
    nums = sorted({int(n) for l in lignes if l["ip"] == p["ip"]
                   for n in re.findall(r"page-(\d+)", l["chemin"])})
    duree = (p["fin"] - p["debut"]).total_seconds()
    return {
        "ip": p["ip"],
        "user_agent": p["user_agents"].most_common(1)[0][0],
        "nb_user_agents": len(p["user_agents"]),
        "debut": p["debut"].isoformat(), "fin": p["fin"].isoformat(),
        "duree_min": round(duree / 60, 1),
        "requetes": p["requetes"],
        "debit_moyen_min": round(p["requetes"] / max(duree / 60, 1 / 60), 1),
        "debit_max_min": p["debit_max_min"], "debut_pic": p["debut_pic"].isoformat() if p["debut_pic"] else None,
        "debit_max_s": p["debit_max_s"],
        "pages_visees": dict(p["gabarits"].most_common(5)),
        "numeros_de_page": f"{nums[0]} à {nums[-1]} ({len(nums)} pages distinctes)" if nums else "-",
        "pages_les_plus_demandees": dict(p["chemins"].most_common(5)),
        "statuts": dict(p["statuts"].most_common()),
        "part_statique": p["part_statique"], "referer_vide": p["referer_vide"],
    }


def requetes_par_minute(lignes, debut, fin):
    """Série minute par minute (toutes IP) pour le graphique de l'incident."""
    c = Counter(l["t"].strftime("%H:%M") for l in lignes if debut <= l["t"] <= fin)
    return sorted(c.items())
