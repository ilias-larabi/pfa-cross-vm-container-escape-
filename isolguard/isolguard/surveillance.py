"""Detection en temps reel par les evenements Docker, avec reponse optionnelle (docker pause)."""
import json
import subprocess
import threading
import time

from . import collecte, journal, regles

ETIQUETTE_EXCLUE = "isolguard.ignore"


def traiter(db, ev, repondre, userns, dire=print):
    nom, cid = ev["Actor"]["Attributes"].get("name", "?"), ev["Actor"]["ID"]
    action, t0 = ev["Action"], ev["timeNano"] / 1e9
    ms = lambda: round((time.time() - t0) * 1000, 1)
    if ev["Actor"]["Attributes"].get(ETIQUETTE_EXCLUE) == "true":
        return
    if action.startswith("exec_create"):
        cmd = action.partition(":")[2].strip()
        journal.alerter(db, gravite="faible", cible=nom, titre=f"Commande exécutée : {cmd[:120]}",
                        mitre="T1609", detection_ms=ms())
        dire(f"[faible] {nom} : commande exécutée")
        return
    if action != "start":
        return
    try:
        constats = regles.auditer_conteneur(collecte.conteneurs([cid])[0], userns)
    except RuntimeError:                      # conteneur deja termine
        return
    graves = [c for c in constats if c.gravite == "critique"]
    if not graves:
        return
    detection, reponse, delai = ms(), "", None
    if repondre:
        try:
            collecte.executer(["docker", "pause", cid])
            reponse, delai = "conteneur mis en pause", ms()
        except RuntimeError as e:
            reponse = f"échec : {e}"
    for c in graves:
        journal.alerter(db, gravite=c.gravite, cible=nom, titre=c.titre, mitre=c.mitre, reponse=reponse,
                        detection_ms=detection, reponse_ms=delai)
        dire(f"[{c.gravite}] {nom} : {c.titre} | détection {detection} ms"
             + (f" | {reponse}" + (f" en {delai} ms" if delai else "") if reponse else ""))


def surveiller(db, repondre=False, duree=None, silencieux=False):
    userns = collecte.userns_actif()
    p = subprocess.Popen(["docker", "events", "--filter", "type=container", "--format", "{{json .}}"],
                         stdout=subprocess.PIPE, text=True)
    if duree:
        minuterie = threading.Timer(duree, p.terminate)
        minuterie.daemon = True
        minuterie.start()
    dire = (lambda m: None) if silencieux else (lambda m: print(m, flush=True))
    dire("Surveillance active " + ("avec réponse automatique" if repondre else "sans réponse"))
    try:
        for ligne in p.stdout:
            traiter(db, json.loads(ligne), repondre, userns, dire)
    except KeyboardInterrupt:
        p.terminate()
