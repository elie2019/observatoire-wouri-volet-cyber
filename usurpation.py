"""Le robot usurpe-t-il l'identité d'un robot connu ?

Un User-Agent se falsifie en une ligne ; une adresse IP, non. Méthode recommandée par Google
et Microsoft : vérifier que l'IP appartient aux PLAGES OFFICIELLES publiées (JSON), et, en
complément, la résolution DNS inverse puis directe (googlebot.com / search.msn.com).
"""
import ipaddress
import json
import re
import socket
from pathlib import Path

import requests

ROBOTS_CONNUS = {
    "googlebot": {"motif": r"googlebot", "plages": "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
                  "domaines": (".googlebot.com", ".google.com")},
    "bingbot": {"motif": r"bingbot|msnbot", "plages": "https://www.bing.com/toolbox/bingbot.json",
                "domaines": (".search.msn.com",)},
}


def charger_plages(dossier: Path, user_agent: str):
    """Télécharge (ou relit en cache) les plages officielles de chaque robot connu."""
    dossier.mkdir(parents=True, exist_ok=True)
    plages = {}
    for nom, info in ROBOTS_CONNUS.items():
        cache = dossier / f"{nom}.json"
        if not cache.exists():
            r = requests.get(info["plages"], headers={"User-Agent": user_agent}, timeout=30)
            r.raise_for_status()
            cache.write_text(r.text, encoding="utf-8")
        d = json.loads(cache.read_text(encoding="utf-8"))
        plages[nom] = [ipaddress.ip_network(p.get("ipv4Prefix") or p.get("ipv6Prefix"))
                       for p in d.get("prefixes", [])]
    return plages


def dns_confirme(ip, domaines, delai=3):
    """DNS inverse -> nom d'hôte ; le nom doit finir par un domaine officiel ET se résoudre vers l'IP."""
    socket.setdefaulttimeout(delai)
    try:
        nom = socket.gethostbyaddr(ip)[0]
    except OSError:
        return None, False
    ok = nom.endswith(domaines)
    if ok:
        try:
            ok = ip in socket.gethostbyname_ex(nom)[2]
        except OSError:
            ok = False
    return nom, ok


def verifier(profils, plages, avec_dns=True):
    """Pour chaque IP dont le User-Agent se réclame d'un robot connu : vérifiée ou usurpée."""
    resultats, dns_faits = [], {}
    for ip, p in sorted(profils.items(), key=lambda kv: -kv[1]["requetes"]):
        ua = p["user_agents"].most_common(1)[0][0]
        for nom, info in ROBOTS_CONNUS.items():
            if re.search(info["motif"], ua, re.I):
                adresse = ipaddress.ip_address(ip)
                dans_plage = any(adresse in reseau for reseau in plages[nom])
                # DNS limité à 5 IP par robot (lent) ; la vérification par plage porte sur toutes
                hote, dns_ok = None, None
                if avec_dns and dns_faits.get(nom, 0) < 5:
                    dns_faits[nom] = dns_faits.get(nom, 0) + 1
                    hote, dns_ok = dns_confirme(ip, info["domaines"])
                resultats.append({"ip": ip, "robot_annonce": nom, "user_agent": ua, "requetes": p["requetes"],
                                  "ip_dans_plages_officielles": dans_plage, "dns_inverse": hote,
                                  "dns_confirme": dns_ok,
                                  "verdict": "authentique" if dans_plage else "USURPATION"})
    return resultats
