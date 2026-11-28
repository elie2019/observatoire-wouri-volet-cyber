"""Tests sur des journaux fabriqués (aucun réseau) :  python -m pytest -q tests"""
import ipaddress
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import detection as DET   # noqa: E402
import journal as J       # noqa: E402
import usurpation as U    # noqa: E402

T0 = datetime(2026, 11, 3, 12, 0, 0)


def ligne(ip, sec, chemin="/catalogue/page-1.html", ua="Mozilla/5.0 Firefox/146.0", statut=200):
    t = (T0 + timedelta(seconds=sec)).strftime("%d/%b/%Y:%H:%M:%S +0100")
    return f'{ip} - - [{t}] "GET {chemin} HTTP/1.1" {statut} 100 "-" "{ua}"'


def journal(*blocs):
    return J.lire("\n".join(l for b in blocs for l in b))[0]


def test_lecture_format_combined():
    lignes, illisibles = J.lire(ligne("1.2.3.4", 0) + "\nligne cassée")
    assert len(lignes) == 1 and illisibles == 1 and lignes[0]["ip"] == "1.2.3.4"


def test_robot_poli_1_requete_par_seconde_non_signale():
    """Un robot qui respecte Crawl-delay: 1 (60 req/min) ne doit pas être bloqué."""
    lignes = journal([ligne("9.9.9.9", s) for s in range(0, 600)])
    signalees, _ = DET.appliquer_regle(lignes)
    assert signalees == {}


def test_robot_rapide_signale_et_visiteur_epargne():
    robot = [ligne("6.6.6.6", s // 3) for s in range(900)]            # 3 req/s
    visiteur = [ligne("5.5.5.5", s * 7, chemin="/") for s in range(20)]
    lignes = journal(robot, visiteur)
    signalees, _ = DET.appliquer_regle(lignes)
    assert set(signalees) == {"6.6.6.6"}


def test_identification_sans_valeur_codee_en_dur():
    robot = [ligne("6.6.6.6", s // 5) for s in range(1000)]
    autres = [ligne(f"10.0.0.{i}", i * 30 + k * 9) for i in range(30) for k in range(5)]
    profils = J.profils_ip(journal(robot, autres))
    ip, preuve = J.identifier_robot(profils)
    assert ip == "6.6.6.6" and preuve["valeur_aberrante"]


def test_faux_googlebot_detecte():
    ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    profils = J.profils_ip(journal([ligne("185.206.111.113", 0, ua=ua)], [ligne("66.249.66.1", 1, ua=ua)]))
    plages = {"googlebot": [ipaddress.ip_network("66.249.64.0/19")], "bingbot": []}
    verdicts = {x["ip"]: x["verdict"] for x in U.verifier(profils, plages, avec_dns=False)}
    assert verdicts == {"185.206.111.113": "USURPATION", "66.249.66.1": "authentique"}


def test_fichiers_statiques_ignores():
    lignes = journal([ligne("7.7.7.7", s // 10, chemin="/static/style.css") for s in range(500)])
    assert DET.appliquer_regle(lignes)[0] == {}
