"""Règle de détection du robot et mesure de ses faux positifs.

RÈGLE R1 (débit par IP) :
    une IP est signalée dès qu'elle dépasse SEUIL requêtes de pages (hors /static/)
    sur 60 secondes glissantes, SAUF si c'est un robot d'indexation dont l'IP est VÉRIFIÉE
    (plages officielles publiées par Google / Microsoft).
    Une fois signalée, elle est bloquée pendant BLOCAGE_S secondes (réponse 429).

Choix du seuil : 60 requêtes / minute = 1 requête par seconde, exactement le Crawl-delay: 1
du robots.txt. Un robot qui respecte le robots.txt ne dépasse donc jamais le seuil ;
un visiteur humain non plus (quelques pages par minute).
"""
from collections import defaultdict, deque
from datetime import timedelta

SEUIL = 60
FENETRE_S = 60
BLOCAGE_S = 600


def appliquer_regle(lignes, seuil=SEUIL, fenetre_s=FENETRE_S, blocage_s=BLOCAGE_S, ips_verifiees=frozenset()):
    """Rejoue le journal requête par requête. Renvoie {ip: instant du 1er signalement}
    et l'ensemble des indices de lignes qui auraient été bloquées."""
    fenetres, signalees, bloquees, fin_blocage = defaultdict(deque), {}, set(), {}
    for i, l in enumerate(lignes):
        ip, t = l["ip"], l["t"]
        if ip in ips_verifiees or l["statique"]:
            continue
        if ip in fin_blocage and t < fin_blocage[ip]:
            bloquees.add(i)
            continue
        q = fenetres[ip]
        q.append(t)
        while (t - q[0]).total_seconds() >= fenetre_s:
            q.popleft()
        if len(q) > seuil:
            signalees.setdefault(ip, t)
            fin_blocage[ip] = t + timedelta(seconds=blocage_s)
            bloquees.add(i)
    return signalees, bloquees


def mesurer(lignes, familles, ip_robot, seuil=SEUIL, ips_verifiees=frozenset()):
    """Matrice de confusion au niveau des IP et des requêtes (vérité = familles issues de l'analyse)."""
    signalees, bloquees = appliquer_regle(lignes, seuil, ips_verifiees=ips_verifiees)
    vp_ip = int(ip_robot in signalees)
    fp_ips = sorted(ip for ip in signalees if ip != ip_robot)
    n_legit_ip = sum(1 for ip, f in familles.items() if ip != ip_robot)
    req_robot = [i for i, l in enumerate(lignes) if l["ip"] == ip_robot and not l["statique"]]
    req_legit = [i for i, l in enumerate(lignes) if l["ip"] != ip_robot and not l["statique"]]
    bloq_robot = sum(1 for i in req_robot if i in bloquees)
    bloq_legit = sum(1 for i in req_legit if i in bloquees)
    debut_robot = lignes[req_robot[0]]["t"] if req_robot else None
    return {
        "seuil_req_par_min": seuil,
        "robot_detecte": bool(vp_ip),
        "delai_detection_s": round((signalees[ip_robot] - debut_robot).total_seconds(), 1) if vp_ip else None,
        "requetes_robot_bloquees": bloq_robot,
        "requetes_robot_total": len(req_robot),
        "taux_blocage_robot_%": round(100 * bloq_robot / len(req_robot), 2) if req_robot else 0,
        "ip_faux_positifs": len(fp_ips),
        "ip_legitimes": n_legit_ip,
        "taux_fp_ip_%": round(100 * len(fp_ips) / n_legit_ip, 2) if n_legit_ip else 0,
        "requetes_legitimes_bloquees": bloq_legit,
        "requetes_legitimes": len(req_legit),
        "taux_fp_requetes_%": round(100 * bloq_legit / len(req_legit), 3) if req_legit else 0,
        "familles_faux_positifs": sorted({familles[ip] for ip in fp_ips}),
        "exemples_fp": fp_ips[:5],
    }


def balayage_seuils(lignes, familles, ip_robot, ips_verifiees, seuils=(5, 10, 15, 20, 30, 60, 120, 240)):
    return [mesurer(lignes, familles, ip_robot, s, ips_verifiees) for s in seuils]


NGINX = """# --- Règle R1 traduite pour nginx (srv-web-01) ---------------------------------
# Robots d'indexation vérifiés exclus de la limite (plages officielles, à régénérer chaque semaine)
geo $robot_verifie {{
    default 0;
{plages}
}}
map $robot_verifie $cle_limite {{ 0 $binary_remote_addr; 1 ""; }}   # clé vide = pas de limite
limit_req_zone $cle_limite zone=pages:10m rate={seuil}r/m;
limit_req_status 429;

server {{
    location /static/ {{ }}                       # fichiers statiques : non limités
    location / {{
        limit_req zone=pages burst=20 nodelay;    # tolère une courte rafale d'un humain
        add_header Retry-After 60 always;
    }}
}}
"""

FAIL2BAN_FILTRE = """# /etc/fail2ban/filter.d/wouri-robot.conf
[Definition]
failregex = ^<HOST> \\S+ \\S+ \\[[^\\]]+\\] "GET /(?!static/)\\S* HTTP/[\\d.]+"
ignoreregex =
"""

FAIL2BAN_PRISON = """# /etc/fail2ban/jail.d/wouri-robot.local
[wouri-robot]
enabled  = true
filter   = wouri-robot
logpath  = /var/log/nginx/access.log
findtime = {fenetre}
maxretry = {seuil}
bantime  = {blocage}
ignoreip = 127.0.0.1/8 {ignore}
"""
