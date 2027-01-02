"""Agent : audite sa machine et envoie constats et alertes au serveur central."""
import hashlib
import hmac
import http.client
import json
import os
import socket
import ssl
import threading
import time
import urllib.parse

from . import collecte, hote, journal, regles, surveillance

CONF = "/etc/isolguard/agent.json"


class Connexion(http.client.HTTPSConnection):
    """HTTPS dont le certificat est reconnu par son empreinte, recue a l'enrolement."""

    def __init__(self, hote_serveur, port, empreinte):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # remplace par le controle d'empreinte ci-dessous
        super().__init__(hote_serveur, port, timeout=15, context=ctx)
        self.empreinte = empreinte

    def connect(self):
        super().connect()
        recue = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
        if not hmac.compare_digest(recue, self.empreinte.lower()):
            self.close()
            raise ConnectionError("empreinte du serveur inattendue : envoi annulé")


def envoyer(conf, donnees):
    u = urllib.parse.urlsplit(conf["serveur"])
    c = Connexion(u.hostname, u.port or 443, conf["empreinte"])
    try:
        c.request("POST", "/api/v1/envoi", json.dumps(donnees).encode(),
                  {"Authorization": f"Bearer {conf['jeton']}", "Content-Type": "application/json"})
        r = c.getresponse()
        corps = r.read()
        if r.status != 200:
            raise RuntimeError(f"serveur : code {r.status}")
        return json.loads(corps)
    finally:
        c.close()


def auditer_local():
    try:
        userns = collecte.userns_actif()
        liste = [(c["Name"].lstrip("/"), regles.auditer_conteneur(c, userns)) for c in collecte.conteneurs()]
    except (RuntimeError, OSError):
        return None                            # pas de Docker sur cette machine
    return [{"type": "conteneur", "nom": n, "score": regles.score(c), "constats": [x.dict() for x in c],
             "non_verifie": []} for n, c in liste]


def cycle(db, conf, machine):
    try:
        hote.importer(db, machine)
    except (RuntimeError, OSError):
        pass                                   # auditd absent
    db.execute("CREATE TABLE IF NOT EXISTS envoi(dernier INTEGER)")
    dernier = (db.execute("SELECT MAX(dernier) FROM envoi").fetchone()[0]) or 0
    alertes = [dict(a) for a in db.execute("SELECT * FROM alertes WHERE id>? ORDER BY id LIMIT 500", (dernier,))]
    envoyer(conf, {"machine": machine, "audit": auditer_local(), "alertes": alertes})
    if alertes:                                # avance seulement si le serveur a tout accepte
        with db:
            db.execute("DELETE FROM envoi")
            db.execute("INSERT INTO envoi VALUES(?)", (alertes[-1]["id"],))
    return len(alertes)


def executer(conf, intervalle=10, repondre=False, une_fois=False):
    machine, db = socket.gethostname(), journal.ouvrir()
    if not une_fois:
        threading.Thread(daemon=True, target=_surveiller, args=(repondre,)).start()
    while True:
        try:
            n = cycle(db, conf, machine)
            print(f"{machine} : envoi accepté, {n} alerte(s)", flush=True)
        except (OSError, RuntimeError, ValueError) as e:
            print(f"{machine} : envoi reporté ({e})", flush=True)
            if une_fois:
                raise SystemExit(1)
        if une_fois:
            return
        time.sleep(intervalle)


def _surveiller(repondre):
    while True:
        try:
            surveillance.surveiller(journal.ouvrir(), repondre)
        except (RuntimeError, OSError):
            pass
        time.sleep(15)


def enregistrer(conf, chemin=CONF):
    os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
    with open(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(conf, f)
