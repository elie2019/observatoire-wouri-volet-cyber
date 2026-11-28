"""Observatoire Wouri — Volet cybersécurité.

    python main.py --vider            # base vide, collecte HTTP complète, analyse
    python main.py --hors-ligne       # aucune requête : rejoue l'analyse sur data/brut
    python main.py --sans-nvd         # n'interroge pas la NVD (démonstration rapide)

Étapes : 1. collecte (site Wouri : journal du 3/11, journal de mes accès, inventaire)
         2. analyse du journal -> fiche du robot, comparaison robot / indexation / visiteurs
         3. vérification d'usurpation (plages IP officielles + DNS)
         4. règle de détection + faux positifs + balayage des seuils + règles nginx / fail2ban
         5. inventaire × NVD × CERT-FR -> classement gravité × exposition
         6. analyse de ma propre trace
"""
import argparse
import csv
import json
import logging
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import detection as DET
import journal as J
import usurpation as U
import vulnerabilites as V
from client_wouri import ClientWouri

ICI = Path(__file__).resolve().parent
DATA, BRUT, SORTIE, LOGS = ICI / "data", ICI / "data" / "brut", ICI / "sorties", ICI / "logs"
BASE = DATA / "observatoire_cyber.db"
CHEMIN_INCIDENT = "/dsi/journaux/incident-2026-11-03.log"
CHEMIN_MES_ACCES = "/dsi/journaux/mes-acces.log"


def charger_env(chemin=ICI / ".env"):
    if chemin.exists():
        for ligne in chemin.read_text(encoding="utf-8-sig").splitlines():
            if "=" in ligne and not ligne.lstrip().startswith("#"):
                k, v = ligne.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))


def ecrire_csv(nom, lignes):
    if not lignes:
        return
    cles = list(lignes[0].keys())
    with open(SORTIE / nom, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=cles, delimiter=";")
        w.writeheader()
        for l in lignes:
            w.writerow({k: (json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v)
                        for k, v in l.items()})


def table(con, nom, lignes):
    """Crée (ou remplace) une table SQLite à partir d'une liste de dicts."""
    con.execute(f"DROP TABLE IF EXISTS {nom}")
    if not lignes:
        return
    cles = list(lignes[0].keys())
    con.execute(f"CREATE TABLE {nom} ({', '.join(chr(34) + c + chr(34) for c in cles)})")   # "nom" entre guillemets
    con.executemany(f"INSERT INTO {nom} VALUES ({', '.join('?' * len(cles))})",
                    [[json.dumps(l[k], ensure_ascii=False, default=str) if isinstance(l[k], (list, dict)) else l[k]
                      for k in cles] for l in lignes])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--vider", action="store_true")
    p.add_argument("--hors-ligne", action="store_true")
    p.add_argument("--sans-nvd", action="store_true")
    a = p.parse_args()
    for d in (DATA, BRUT, SORTIE, LOGS, SORTIE / "regles"):
        d.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s",
                        handlers=[logging.FileHandler(LOGS / "observatoire_cyber.log", encoding="utf-8"),
                                  logging.StreamHandler()])
    log = logging.getLogger("main")
    charger_env()
    ua = os.environ.get("USER_AGENT", "ObservatoireWouri/1.0 (+E0000; contact)")
    debut = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if a.vider:
        BASE.unlink(missing_ok=True)
        if not a.hors_ligne:
            for f in ("incident.log", "mes-acces.log", "inventaire.json"):
                (BRUT / f).unlink(missing_ok=True)
        log.info("base vidée")

    # 1. Collecte ---------------------------------------------------------------------------
    stats = {"requetes": 0, "reponses_429": 0, "erreurs": 0, "acces_autorises_hors_robots": 0}
    if not a.hors_ligne:
        c = ClientWouri(os.environ.get("WOURI_URL", "http://127.0.0.1:8000"), ua, BASE,
                        delai=float(os.environ.get("DELAI_SECONDES", "1")))
        c.connexion(os.environ.get("WOURI_MATRICULE", "E0000"), os.environ.get("WOURI_MOT_DE_PASSE", "entrainement"))
        c.get("/dsi/")
        c.get("/dsi/journaux/")
        (BRUT / "incident.log").write_text(c.journal(CHEMIN_INCIDENT), encoding="utf-8")
        composants, brut_inv = c.inventaire()
        (BRUT / "inventaire.json").write_text(json.dumps(brut_inv, ensure_ascii=False, indent=1), encoding="utf-8")
        (BRUT / "mes-acces.log").write_text(c.journal(CHEMIN_MES_ACCES), encoding="utf-8")   # en dernier
        stats = c.stats
        c.db.close()
    inv = json.loads((BRUT / "inventaire.json").read_text(encoding="utf-8"))
    composants = inv.get("composants") or [
        {"produit": x["nom"], "libelle": x["description"], "version": x["version_installee"],
         "serveur": x["hote"], "exposition": x["zone"]} for x in inv["data"]["items"]]

    # 2. Analyse du journal --------------------------------------------------------------------
    lignes, illisibles = J.lire((BRUT / "incident.log").read_text(encoding="utf-8"))
    profils = J.profils_ip(lignes)
    ip_robot, preuve = J.identifier_robot(profils)
    fam = J.familles(profils, ip_robot)
    fiche = J.fiche_robot(profils[ip_robot], lignes)
    fiche["identification"] = preuve
    comparaison = [s for s in (J.synthese_famille(profils, fam, n) for n in
                               ("robot_incident", "robot_indexation", "autre_robot", "visiteur")) if s]
    t0, t1 = profils[ip_robot]["debut"], profils[ip_robot]["fin"]
    from datetime import timedelta
    serie = J.requetes_par_minute(lignes, t0 - timedelta(minutes=15), t1 + timedelta(minutes=15))

    # 3. Usurpation ---------------------------------------------------------------------------------
    plages = U.charger_plages(BRUT / "plages", ua)
    usurp = U.verifier(profils, plages, avec_dns=not a.hors_ligne)
    ips_verifiees = frozenset(x["ip"] for x in usurp if x["verdict"] == "authentique")
    robot_se_dit = [x for x in usurp if x["ip"] == ip_robot]
    fiche["usurpation"] = (robot_se_dit[0]["verdict"] + f' ({robot_se_dit[0]["robot_annonce"]})') if robot_se_dit \
        else "ne se réclame d'aucun robot connu"

    # 4. Détection + faux positifs -------------------------------------------------------------------
    mesure = DET.mesurer(lignes, fam, ip_robot, DET.SEUIL, ips_verifiees)
    balayage = DET.balayage_seuils(lignes, fam, ip_robot, ips_verifiees)
    sans_liste_blanche = DET.mesurer(lignes, fam, ip_robot, DET.SEUIL, frozenset())
    plages_bing = "\n".join(f"    {r} 1;" for r in plages["bingbot"]) + "\n" + \
                  "\n".join(f"    {r} 1;" for r in plages["googlebot"] if r.version == 4)
    (SORTIE / "regles" / "nginx_wouri.conf").write_text(DET.NGINX.format(plages=plages_bing, seuil=DET.SEUIL), encoding="utf-8")
    (SORTIE / "regles" / "fail2ban_filtre_wouri-robot.conf").write_text(DET.FAIL2BAN_FILTRE, encoding="utf-8")
    (SORTIE / "regles" / "fail2ban_prison_wouri-robot.local").write_text(DET.FAIL2BAN_PRISON.format(
        fenetre=DET.FENETRE_S, seuil=DET.SEUIL, blocage=DET.BLOCAGE_S,
        ignore=" ".join(str(r) for r in plages["bingbot"])), encoding="utf-8")

    # 5. Vulnérabilités -------------------------------------------------------------------------------
    alertes = [] if a.sans_nvd else V.alertes_certfr(BRUT / "certfr", ua)
    avis = V.avis_volet_ia(ICI.parent / "Volet_IA_CERTFR" / "data" / "avis.jsonl")
    classement, toutes_cves = [], []
    for comp in composants:
        nvd = None if a.sans_nvd else V.interroger_nvd(comp, BRUT / "nvd", ua, os.environ.get("NVD_API_KEY"))
        cert = V.croiser_certfr(comp, nvd["cves"] if nvd else [], alertes, avis)
        classement.append(V.classer(comp, nvd, cert))
        for cv in (nvd or {}).get("cves", []):
            toutes_cves.append({"produit": comp["produit"], "version": comp["version"], **cv})
    classement.sort(key=lambda x: (-x["score_priorite"], -x["score_max"]))
    for rang, x in enumerate(classement, 1):
        x["rang"] = rang

    # 6. Ma propre trace ------------------------------------------------------------------------------
    mes_lignes, _ = J.lire((BRUT / "mes-acces.log").read_text(encoding="utf-8"))
    trace = {}
    if mes_lignes:
        mp = J.profils_ip(mes_lignes)
        inst = [l["t"] for l in mes_lignes if not l["statique"]]
        sig, _ = DET.appliquer_regle(mes_lignes)
        trace = {"requetes": len(mes_lignes), "debut": mes_lignes[0]["t"].isoformat(),
                 "fin": mes_lignes[-1]["t"].isoformat(), "ip": sorted(mp),
                 "user_agents": dict(sum((x["user_agents"] for x in mp.values()), J.Counter()).most_common(5)),
                 "statuts": dict(sum((x["statuts"] for x in mp.values()), J.Counter()).most_common()),
                 "reponses_429": sum(1 for l in mes_lignes if l["statut"] == "429"),
                 "debit_max_min": J.debit_max(inst, 60)[0], "debit_max_s": J.debit_max(inst, 1)[0],
                 "pages": dict(J.Counter(J.gabarit(l["chemin"]) for l in mes_lignes).most_common(8)),
                 "signale_par_ma_regle": bool(sig), "seuil_regle": DET.SEUIL}

    # 7. Stockage ---------------------------------------------------------------------------------------
    con = sqlite3.connect(BASE)
    con.execute("CREATE TABLE IF NOT EXISTS controles(chemin TEXT, jeton TEXT, jour TEXT, PRIMARY KEY(chemin, jour))")
    table(con, "robot_incident", [fiche])
    table(con, "comparaison_familles", comparaison)
    table(con, "usurpation", usurp)
    table(con, "detection_seuils", balayage)
    table(con, "vulnerabilites", classement)
    table(con, "cves", toutes_cves)
    table(con, "trace_personnelle", [trace] if trace else [])
    con.execute("CREATE TABLE IF NOT EXISTS collectes(debut, fin, requetes, reponses_429, erreurs, acces_autorises_hors_robots)")
    con.execute("INSERT INTO collectes VALUES (?,?,?,?,?,?)", (debut, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                stats["requetes"], stats["reponses_429"], stats["erreurs"], stats["acces_autorises_hors_robots"]))
    con.commit()
    controles = con.execute("SELECT COUNT(*) FROM controles").fetchone()[0]
    con.close()

    (SORTIE / "fiche_robot.json").write_text(json.dumps(fiche, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    (SORTIE / "trace_personnelle.json").write_text(json.dumps(trace, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    (SORTIE / "mesure_regle.json").write_text(json.dumps({"avec_liste_blanche": mesure, "sans_liste_blanche": sans_liste_blanche},
                                                          ensure_ascii=False, indent=1), encoding="utf-8")
    ecrire_csv("comparaison_familles.csv", comparaison)
    ecrire_csv("usurpation.csv", usurp)
    ecrire_csv("detection_seuils.csv", balayage)
    ecrire_csv("vulnerabilites_classees.csv", classement)
    ecrire_csv("cves_inventaire.csv", toutes_cves)
    ecrire_csv("incident_par_minute.csv", [{"minute": m, "requetes": n} for m, n in serie])
    with open(DATA / "vulnerabilites.jsonl", "w", encoding="utf-8") as f:
        for x in classement:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")

    # 8. Résumé --------------------------------------------------------------------------------------------
    print("\n=== ROBOT DE L'INCIDENT ===")
    for k in ("ip", "user_agent", "debut", "fin", "duree_min", "requetes", "debit_max_min", "debit_max_s",
              "numeros_de_page", "statuts", "usurpation"):
        print(f"  {k:16} {fiche[k]}")
    print(f"  pages visées     {fiche['pages_visees']}")
    print(f"  lignes illisibles du journal : {illisibles}")
    print("\n=== COMPARAISON ===")
    for s in comparaison:
        print(f"  {s['famille']:17} IP={s['nb_ip']:4} req={s['requetes']:6} max/min/IP={s['debit_max_min_par_ip']:4} "
              f"statique={s['part_statique']:.0%} statuts={s['statuts']}")
    print(f"\n=== RÈGLE (> {DET.SEUIL} req/60 s par IP, robots vérifiés exclus) ===")
    print(f"  robot détecté={mesure['robot_detecte']} après {mesure['delai_detection_s']} s ; "
          f"requêtes robot bloquées {mesure['taux_blocage_robot_%']} % ; "
          f"faux positifs : {mesure['ip_faux_positifs']} IP / {mesure['requetes_legitimes_bloquees']} requêtes")
    print("  seuil  détecté  FP_IP  FP_req  robot_bloqué%")
    for b in balayage:
        print(f"  {b['seuil_req_par_min']:5}  {str(b['robot_detecte']):7}  {b['ip_faux_positifs']:5}  "
              f"{b['requetes_legitimes_bloquees']:6}  {b['taux_blocage_robot_%']}")
    print("\n=== USURPATION ===")
    for nom in sorted({x["robot_annonce"] for x in usurp}):
        xs = [x for x in usurp if x["robot_annonce"] == nom]
        print(f"  {nom}: {len(xs)} IP, authentiques={sum(x['verdict'] == 'authentique' for x in xs)}, "
              f"usurpations={sum(x['verdict'] == 'USURPATION' for x in xs)} ; DNS ex. {next((x['dns_inverse'] for x in xs if x['dns_inverse']), '-')}")
    print("\n=== VULNÉRABILITÉS (classement gravité × exposition) ===")
    for x in classement:
        print(f"  {x['rang']}. {x['produit']} {x['version']} [{x['exposition']}] CVE={x['nb_cve']} "
              f"crit={x['critiques']} haut={x['hautes']} max={x['score_max']} KEV={x['nb_exploitees_kev']} "
              f"CERT-FR={len(x['certfr'])} priorité={x['score_priorite']}")
    print("\n=== MA TRACE ===")
    print(" ", {k: trace.get(k) for k in ("requetes", "reponses_429", "debit_max_min", "debit_max_s", "signale_par_ma_regle")})
    print(f"\nCollecte Wouri : {stats['requetes']} requêtes, {stats['reponses_429']} × 429 ; "
          f"jetons de contrôle en base : {controles}")


if __name__ == "__main__":
    main()
