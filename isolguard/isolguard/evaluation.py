"""Mesure la detection : conteneurs critiques (a detecter) et conteneurs normaux (a ignorer)."""
import json
import os
import statistics
import tempfile
import threading
import time

from . import collecte, journal, surveillance

CRITIQUES = {"privileged": ["--privileged"],
             "docker.sock": ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
             "racine de l'hôte": ["-v", "/:/hote:ro"]}
NORMAUX = {"défaut": [], "durci": ["--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--read-only"]}


def evaluer(image, essais, delai=5):
    chemin = os.path.join(tempfile.mkdtemp(), "eval.db")
    journal.ouvrir(chemin).close()
    threading.Thread(daemon=True, target=lambda: surveillance.surveiller(
        journal.ouvrir(chemin), True, essais * 2 * (delai + 5), silencieux=True)).start()
    time.sleep(2)
    db, lignes = journal.ouvrir(chemin), []
    for i in range(essais):
        for attendu, cas in ((True, CRITIQUES), (False, NORMAUX)):
            variante = list(cas)[i % len(cas)]
            nom = f"ig-eval-{i}-{'c' if attendu else 'n'}"
            collecte.executer(["docker", "run", "-d", "--name", nom, *cas[variante], image, "sleep", "60"], 60)
            try:
                a, fin = None, time.time() + (delai if attendu else 1.5)
                while a is None and time.time() < fin:
                    time.sleep(0.05)
                    a = db.execute("SELECT * FROM alertes WHERE cible=? AND gravite='critique'", (nom,)).fetchone()
                pause = collecte.conteneurs([nom])[0]["State"]["Paused"]
            finally:
                collecte.executer(["docker", "rm", "-f", nom], 60)
            lignes.append({"attendu": attendu, "variante": variante, "alerte": a is not None, "pause": pause,
                           "detection_ms": a and a["detection_ms"], "reponse_ms": a and a["reponse_ms"]})
    return lignes


def resumer(lignes):
    c, n = [x for x in lignes if x["attendu"]], [x for x in lignes if not x["attendu"]]
    mes = lambda k: [x[k] for x in c if x[k] is not None]
    stat = lambda v: {"mediane": round(statistics.median(v), 1), "max": round(max(v), 1)} if v else None
    return {"critiques": len(c), "detectes": sum(x["alerte"] for x in c), "mis_en_pause": sum(x["pause"] for x in c),
            "normaux": len(n), "fausses_alertes": sum(x["alerte"] or x["pause"] for x in n),
            "detection_ms": stat(mes("detection_ms")), "reponse_ms": stat(mes("reponse_ms"))}


def afficher(r):
    ms = lambda d: f"médiane {d['mediane']} ms, max {d['max']} ms" if d else "–"
    print(f"Conteneurs critiques : {r['detectes']}/{r['critiques']} détectés, {r['mis_en_pause']}/{r['critiques']} mis en pause")
    print(f"Conteneurs normaux   : {r['fausses_alertes']}/{r['normaux']} fausses alertes")
    print(f"Détection            : {ms(r['detection_ms'])}\nRéponse              : {ms(r['reponse_ms'])}")


def enregistrer(chemin, image, lignes):
    with open(chemin, "w", encoding="utf-8") as f:
        json.dump({"image": image, "resume": resumer(lignes), "essais": lignes}, f, ensure_ascii=False, indent=1)
