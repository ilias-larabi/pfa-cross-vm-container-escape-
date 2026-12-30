"""Pages du serveur central. Toute donnee venue d'un agent est echappee."""
import json
import time
from html import escape

from .correlation import ORDRE, TACTIQUES

e = lambda v: escape(str(v if v is not None else ""))
heure = lambda t: time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(t)) if t else "jamais"
ms = lambda v: f"{v:.0f} ms" if v is not None else "–"
gravite = lambda g: f"<span class='{e(g)}'>{e(g)}</span>"

CSS = """*{box-sizing:border-box}body{margin:0;background:#eef1f4;color:#17202b;font:16px/1.5 system-ui,sans-serif}
header{background:#17202b;color:#fff}header div{max-width:1180px;margin:auto;padding:14px 24px;display:flex;gap:24px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none}header a.ici{text-decoration:underline;text-underline-offset:6px}header form{margin-left:auto}
main{max-width:1180px;margin:auto;padding:28px 24px 60px}h1{font-size:28px;margin:0 0 20px}h2{font-size:20px;margin:36px 0 12px}
.k{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:16px}.k div{background:#fff;border-radius:10px;padding:16px 20px}
.k b{display:block;font-size:34px;line-height:1.2}.s{overflow-x:auto;background:#fff;border-radius:10px}table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:10px 14px;border-top:1px solid #e3e8ed;vertical-align:top}thead th{border:0;color:#46525f}main a{color:#1f5fd0}
.critique{color:#a3171f;font-weight:700}.haute{color:#a34a00;font-weight:700}.moyenne{color:#6b5600;font-weight:600}.faible,.muet{color:#46525f}
.n{font-variant-numeric:tabular-nums;white-space:nowrap}button{font:inherit;padding:6px 14px;border-radius:7px;border:1px solid #8a95a1;background:#fff;cursor:pointer}
input{font:inherit;padding:9px 12px;border:1px solid #8a95a1;border-radius:7px;width:100%}label{display:block;margin:14px 0 4px}
.c{max-width:380px;margin:12vh auto;background:#fff;border-radius:12px;padding:32px}.c button{width:100%;margin-top:20px;background:#17202b;color:#fff;padding:10px}
.a{display:flex;gap:10px;margin:18px 0}.erreur{color:#a3171f}@media print{header,.a{display:none}body{background:#fff}main{padding:0;max-width:none}.k div,.s{border:1px solid #ccc}tr{break-inside:avoid}}"""


def gabarit(titre, corps, s=None, ici="", rafraichir=False):
    nav = ""
    if s:
        liens = (("/", "Vue d'ensemble"), ("/constats", "Constats"), ("/mitre", "MITRE ATT&amp;CK"), ("/rapport", "Rapport"))
        nav = "<header><div><strong>IsolGuard</strong>" + "".join(
            f"<a href='{u}'{' class=ici' if u == ici else ''}>{t}</a>" for u, t in liens) + \
            f"<form method=post action=/deconnexion>{csrf(s)}<button>Déconnexion</button></form></div></header>"
    return (f"<!DOCTYPE html><html lang=fr><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"{'<meta http-equiv=refresh content=10>' if rafraichir else ''}<title>{titre} | IsolGuard</title>"
            f"<style>{CSS}</style>{nav}<main>{corps}</main></html>")


def csrf(s):
    return f"<input type=hidden name=csrf value='{e(s['csrf'])}'>"


def table(tete, lignes, vide):
    if not lignes:
        return f"<p class=muet>{vide}</p>"
    return (f"<div class=s><table><thead><tr>{''.join(f'<th>{t}</th>' for t in tete)}</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in l) + "</tr>" for l in lignes) + "</tbody></table></div>")


def connexion(erreur=""):
    return gabarit("Connexion", f"<form class=c method=post action=/connexion><h1>IsolGuard</h1><p class=erreur>{e(erreur)}</p>"
                   "<label for=u>Compte</label><input id=u name=compte autocomplete=username required>"
                   "<label for=p>Mot de passe</label><input id=p name=mdp type=password autocomplete=current-password required>"
                   "<button>Se connecter</button></form>")


def derniers_audits(db):
    return db.execute("SELECT * FROM audits WHERE id IN (SELECT MAX(id) FROM audits GROUP BY agent) ORDER BY agent").fetchall()


def chiffres(db):
    cibles = [c for a in derniers_audits(db) for c in json.loads(a["detail"])]
    m = db.execute("SELECT COUNT(*) n, AVG(detection_ms) d, AVG(reponse_ms) r FROM alertes WHERE reponse LIKE 'conteneur mis%'").fetchone()
    return {"score": round(sum(c["score"] for c in cibles) / len(cibles)) if cibles else None, "cibles": len(cibles),
            "agents": db.execute("SELECT COUNT(*) FROM agents").fetchone()[0],
            "ouverts": db.execute("SELECT COUNT(*) FROM incidents WHERE statut<>'clos'").fetchone()[0],
            "refus": db.execute("SELECT COUNT(DISTINCT agent||cible||t) FROM alertes WHERE reponse LIKE 'refusé%'").fetchone()[0],
            "pauses": m["n"], "detection": m["d"], "reponse": m["r"]}


def cartes(db):
    c = chiffres(db)
    v = [(f"{c['score']}/100" if c["score"] is not None else "–", "Score global"), (c["agents"], "Machines suivies"),
         (c["cibles"], "Cibles auditées"), (c["ouverts"], "Incidents non clos"), (c["pauses"], "Conteneurs mis en pause"),
         (c["refus"], "Pods refusés"), (ms(c["reponse"]), "Réponse moyenne (pause)")]
    return "<div class=k>" + "".join(f"<div><b>{a}</b>{b}</div>" for a, b in v) + "</div>"


def machines(db):
    scores = {a["agent"]: a for a in derniers_audits(db)}
    lignes = []
    for a in db.execute("SELECT * FROM agents ORDER BY nom"):
        actif = a["vu"] and time.time() - a["vu"] < 60
        sc = scores.get(a["nom"])
        lignes.append((e(a["nom"]), "active" if actif else "<span class=muet>silencieuse</span>", heure(a["vu"]),
                       f"{sc['score']}/100" if sc and sc["score"] is not None else "–"))
    return table(["Machine", "État", "Dernier contact", "Score"], lignes, "Aucune machine enrôlée.")


def incidents(db, limite=30):
    return table(["Incident", "Machine", "Gravité", "Alertes", "Début", "Statut"],
                 [(f"<a href='/incident/{i['id']}'>n° {i['id']}</a>", e(i["agent"]), gravite(i["gravite"]), i["n"],
                   heure(i["debut"]), e(i["statut"])) for i in db.execute(
                     "SELECT i.*, (SELECT COUNT(*) FROM alertes a WHERE a.incident=i.id) n FROM incidents i "
                     "ORDER BY statut='clos', id DESC LIMIT ?", (limite,))], "Aucun incident.")


def accueil(db, s):
    return gabarit("Vue d'ensemble", f"<h1>Vue d'ensemble</h1>{cartes(db)}<h2>Incidents</h2>{incidents(db)}"
                   f"<h2>Machines</h2>{machines(db)}", s, "/", True)


def lignes_constats(db):
    return [(e(a["agent"]), e(c["type"]), e(c["nom"]), c["score"], gravite(x["gravite"]), f"{e(x['regle'])} {e(x['titre'])}",
             e(x["correction"])) for a in derniers_audits(db) for c in sorted(json.loads(a["detail"]), key=lambda c: c["score"])
            for x in sorted(c["constats"], key=lambda x: -ORDRE[x["gravite"]])]


def constats(db, s):
    return gabarit("Constats", "<h1>Constats en cours</h1>" + table(
        ["Machine", "Type", "Cible", "Score", "Gravité", "Constat", "Correction"], lignes_constats(db), "Aucun constat."), s, "/constats")


def tableau_mitre(db):
    vus = {}
    for a in db.execute("SELECT mitre, COUNT(*) n FROM alertes WHERE mitre<>'' GROUP BY mitre"):
        vus.setdefault(a["mitre"], [0, 0])[0] = a["n"]
    for a in derniers_audits(db):
        for c in json.loads(a["detail"]):
            for x in c["constats"]:
                vus.setdefault(x["mitre"], [0, 0])[1] += 1
    return table(["Tactique", "Technique", "Alertes", "Constats en cours"],
                 sorted((e(TACTIQUES.get(t, "Autre")), e(t), n[0], n[1]) for t, n in vus.items()), "Aucune donnée.")


def mitre(db, s):
    return gabarit("MITRE ATT&CK".replace("&", "&amp;"), "<h1>Techniques MITRE ATT&amp;CK observées</h1>" + tableau_mitre(db), s, "/mitre")


def incident(db, s, numero, statuts):
    i = db.execute("SELECT * FROM incidents WHERE id=?", (numero,)).fetchone()
    if not i:
        return None
    al = db.execute("SELECT * FROM alertes WHERE incident=? ORDER BY t, id", (numero,)).fetchall()
    chaine = list(dict.fromkeys(TACTIQUES.get(a["mitre"], "Autre") for a in al))
    boutons = "".join(f"<button name=statut value='{t}'>{t.capitalize()}</button>" for t in statuts if t != i["statut"])
    actions = [(heure(a["t"]), e(a["compte"]), e(a["action"])) for a in
               db.execute("SELECT * FROM actions WHERE incident=? ORDER BY id", (numero,))]
    return gabarit(f"Incident {numero}", f"<h1>Incident n° {numero} : {e(i['agent'])}</h1><p>{gravite(i['gravite'])}, "
                   f"statut « {e(i['statut'])} », du {heure(i['debut'])} au {heure(i['fin'])}</p>"
                   f"<p>Tactiques observées, dans l'ordre : <strong>{' → '.join(e(c) for c in chaine)}</strong></p>"
                   f"<form class=a method=post action='/incident/{numero}/statut'>{csrf(s)}{boutons}</form><h2>Chronologie</h2>"
                   + table(["Heure", "Gravité", "Cible", "Alerte", "MITRE", "Réponse"], [
                       (heure(a["t"]), gravite(a["gravite"]), e(a["cible"]), e(a["titre"]), e(a["mitre"]), e(a["reponse"])) for a in al], "")
                   + "<h2>Actions</h2>" + table(["Heure", "Compte", "Action"], actions, "Aucune action."), s)


def rapport(db, s):
    evolution = [(heure(a["t"]), e(a["agent"]), f"{a['score']}/100") for a in
                 db.execute("SELECT * FROM audits WHERE score IS NOT NULL ORDER BY id DESC LIMIT 25")]
    return gabarit("Rapport", f"<h1>Rapport de sécurité de l'isolation</h1><p>Établi le {heure(time.time())} par {e(s['compte'])}. "
                   f"Pour un PDF : Ctrl+P.</p>{cartes(db)}<h2>Machines</h2>{machines(db)}<h2>Incidents</h2>{incidents(db, 100)}"
                   "<h2>Constats en cours</h2>" + table(["Machine", "Type", "Cible", "Score", "Gravité", "Constat", "Correction"],
                                                       lignes_constats(db), "Aucun constat.")
                   + f"<h2>Techniques MITRE ATT&amp;CK</h2>{tableau_mitre(db)}<h2>Évolution des scores</h2>"
                   + table(["Date", "Machine", "Score"], evolution, "Aucun audit."), s, "/rapport")
