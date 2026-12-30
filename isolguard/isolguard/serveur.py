"""Serveur central : recoit les agents, correle, affiche. HTTPS, jetons par agent, connexion administrateur."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from . import correlation, vues
from .regles import POIDS

DUREE_SESSION, MAX_CORPS = 8 * 3600, 2_000_000
STATUTS = ("ouvert", "en cours", "clos")
NOM = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,40}")


def ouvrir(dossier):
    db = sqlite3.connect(os.path.join(dossier, "serveur.db"), timeout=15)
    db.row_factory = sqlite3.Row
    db.executescript("""
      CREATE TABLE IF NOT EXISTS agents(nom TEXT PRIMARY KEY, secret TEXT, vu REAL);
      CREATE TABLE IF NOT EXISTS comptes(nom TEXT PRIMARY KEY, sel BLOB, hache BLOB);
      CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY, agent TEXT, t REAL, score INTEGER, detail TEXT);
      CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, agent TEXT, debut REAL, fin REAL, gravite TEXT, statut TEXT);
      CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY, t REAL, incident INTEGER, compte TEXT, action TEXT);
      CREATE TABLE IF NOT EXISTS alertes(id INTEGER PRIMARY KEY, agent TEXT, local INTEGER, t REAL, gravite TEXT,
        cible TEXT, titre TEXT, mitre TEXT, reponse TEXT, detection_ms REAL, reponse_ms REAL, incident INTEGER,
        UNIQUE(agent, local, t));""")
    return db


def hacher(mdp, sel):
    return hashlib.scrypt(mdp.encode(), salt=sel, n=2**14, r=8, p=1)


def initialiser(dossier, compte="admin"):
    """Cree le certificat et le compte administrateur. Rend le mot de passe, affiche une seule fois."""
    os.makedirs(dossier, mode=0o700, exist_ok=True)
    crt, cle = os.path.join(dossier, "serveur.crt"), os.path.join(dossier, "serveur.key")
    if not os.path.exists(crt):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-days", "365", "-subj", "/CN=isolguard", "-keyout", cle, "-out", crt], check=True, capture_output=True)
        os.chmod(cle, 0o600)
    mdp, sel, db = secrets.token_urlsafe(12), os.urandom(16), ouvrir(dossier)
    with db:
        db.execute("INSERT OR REPLACE INTO comptes VALUES(?,?,?)", (compte, sel, hacher(mdp, sel)))
    db.close()
    os.chmod(os.path.join(dossier, "serveur.db"), 0o600)
    return mdp


def empreinte(dossier):
    with open(os.path.join(dossier, "serveur.crt"), encoding="ascii") as f:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()


def enroler(db, nom):
    if not NOM.fullmatch(nom):
        raise ValueError("nom d'agent invalide")
    secret = secrets.token_urlsafe(32)
    with db:
        db.execute("INSERT INTO agents VALUES(?,?,NULL) ON CONFLICT(nom) DO UPDATE SET secret=excluded.secret",
                   (nom, hashlib.sha256(secret.encode()).hexdigest()))
    return f"{nom}.{secret}"


def agent_de(db, entete):
    nom, _, secret = (entete or "").removeprefix("Bearer ").rpartition(".")
    a = db.execute("SELECT * FROM agents WHERE nom=?", (nom,)).fetchone()
    attendu = a["secret"] if a else "0" * 64
    ok = hmac.compare_digest(hashlib.sha256(secret.encode()).hexdigest(), attendu)
    return nom if a and ok else None


def recevoir(db, agent, d):
    """Valide puis enregistre un envoi. Leve ValueError si une donnee est invalide : rien n'est alors ecrit."""
    texte = lambda v, n=300: str(v if v is not None else "")[:n]
    nombre = lambda v: None if v is None else float(v)
    cibles = d.get("audit")
    if cibles is not None:
        cibles = [{"type": texte(c["type"], 20), "nom": texte(c["nom"], 100), "score": max(0, min(100, int(c["score"]))),
                   "constats": [{k: texte(x[k]) for k in ("regle", "gravite", "titre", "correction", "mitre")}
                                for x in c["constats"][:100]]} for c in cibles[:500]]
    alertes = d.get("alertes") or []
    if any(a["gravite"] not in POIDS for a in alertes) or \
            any(x["gravite"] not in POIDS for c in cibles or [] for x in c["constats"]):
        raise ValueError("gravité inconnue")
    neuves, maintenant = 0, time.time()
    with db:
        db.execute("UPDATE agents SET vu=? WHERE nom=?", (maintenant, agent))
        if cibles is not None:
            score = round(sum(c["score"] for c in cibles) / len(cibles)) if cibles else None
            detail = json.dumps(cibles, ensure_ascii=False)
            p = db.execute("SELECT detail FROM audits WHERE agent=? ORDER BY id DESC LIMIT 1", (agent,)).fetchone()
            if not p or p["detail"] != detail:           # l'historique ne garde que les changements
                db.execute("INSERT INTO audits(agent,t,score,detail) VALUES(?,?,?,?)", (agent, maintenant, score, detail))
        for a in alertes[:500]:
            t = min(float(a["t"]), maintenant)
            n = db.execute("""INSERT OR IGNORE INTO alertes(agent,local,t,gravite,cible,titre,mitre,reponse,detection_ms,reponse_ms)
              VALUES(?,?,?,?,?,?,?,?,?,?)""", (agent, int(a["id"]), t, a["gravite"], texte(a["cible"], 100), texte(a["titre"]),
              texte(a["mitre"], 20), texte(a["reponse"], 100), nombre(a["detection_ms"]), nombre(a["reponse_ms"])))
            if n.rowcount:
                neuves += 1
                db.execute("UPDATE alertes SET incident=? WHERE id=?",
                           (correlation.rattacher(db, agent, t, a["gravite"]), n.lastrowid))
    return neuves


class Sessions:
    def __init__(self):
        self.actives, self.echecs, self.verrou = {}, {}, threading.Lock()

    def bloque(self, ip):
        with self.verrou:
            self.echecs[ip] = [t for t in self.echecs.get(ip, []) if t > time.time() - 300]
            return len(self.echecs[ip]) >= 5

    def connecter(self, db, ip, compte, mdp):
        c = db.execute("SELECT * FROM comptes WHERE nom=?", (compte,)).fetchone()
        h = hacher(mdp[:200], c["sel"] if c else b"0" * 16)
        if not (c and hmac.compare_digest(h, c["hache"])):
            with self.verrou:
                self.echecs.setdefault(ip, []).append(time.time())
            return None
        s = secrets.token_urlsafe(32)
        with self.verrou:
            self.actives[s] = {"compte": compte, "fin": time.time() + DUREE_SESSION, "csrf": secrets.token_urlsafe(24)}
        return s

    def lire(self, entete):
        try:
            s = SimpleCookie(entete or "").get("isolguard")
        except Exception:                      # cookie mal forme : pas de session
            return None, None
        x = self.actives.get(s.value) if s else None
        return (s.value, x) if x and x["fin"] > time.time() else (None, None)


def creer(dossier, adresse, port):
    sessions = Sessions()

    class Vue(BaseHTTPRequestHandler):
        timeout = 20

        def rendre(self, code, corps=b"", type_="text/html; charset=utf-8", **entetes):
            corps = corps.encode() if isinstance(corps, str) else corps
            self.send_response(code)
            for k, v in {"Content-Type": type_, "Content-Length": len(corps), "Cache-Control": "no-store",
                         "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                         "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                                    "base-uri 'none'; frame-ancestors 'none'",
                         **{k.replace("_", "-"): v for k, v in entetes.items()}}.items():
                self.send_header(k, str(v))
            self.end_headers()
            self.wfile.write(corps)

        def corps(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= MAX_CORPS:
                raise ValueError("taille")
            return self.rfile.read(n)

        def do_GET(self):
            db = ouvrir(dossier)
            try:
                _, s = sessions.lire(self.headers.get("Cookie"))
                if self.path == "/connexion":
                    return self.rendre(200, vues.connexion())
                if not s:
                    return self.rendre(303, Location="/connexion")
                m = re.fullmatch(r"/incident/(\d{1,9})", self.path)
                pages = {"/": vues.accueil, "/constats": vues.constats, "/mitre": vues.mitre, "/rapport": vues.rapport}
                if self.path in pages:
                    return self.rendre(200, pages[self.path](db, s))
                page = vues.incident(db, s, int(m.group(1)), STATUTS) if m else None
                return self.rendre(200, page) if page else self.rendre(404, "Page introuvable")
            finally:
                db.close()

        def do_POST(self):
            db = ouvrir(dossier)
            try:
                if self.path == "/api/v1/envoi":
                    agent = agent_de(db, self.headers.get("Authorization"))
                    if not agent:
                        return self.rendre(401, "{}", "application/json")
                    n = recevoir(db, agent, json.loads(self.corps()))
                    return self.rendre(200, json.dumps({"nouvelles": n}), "application/json")
                f = {k: v[0] for k, v in parse_qs(self.corps().decode()).items()}
                if self.path == "/connexion":
                    ip = self.client_address[0]
                    if sessions.bloque(ip):
                        return self.rendre(429, vues.connexion("Trop d'essais. Réessayez dans cinq minutes."))
                    jeton = sessions.connecter(db, ip, f.get("compte", ""), f.get("mdp", ""))
                    if not jeton:
                        return self.rendre(401, vues.connexion("Compte ou mot de passe incorrect."))
                    return self.rendre(303, Location="/", Set_Cookie=f"isolguard={jeton}; HttpOnly; Secure; SameSite=Strict; Path=/")
                cle, s = sessions.lire(self.headers.get("Cookie"))
                if not s or not hmac.compare_digest(f.get("csrf", ""), s["csrf"]):
                    return self.rendre(403, "Action refusée")
                if self.path == "/deconnexion":
                    sessions.actives.pop(cle, None)
                    return self.rendre(303, Location="/connexion")
                m = re.fullmatch(r"/incident/(\d{1,9})/statut", self.path)
                if m and f.get("statut") in STATUTS:
                    i = int(m.group(1))
                    with db:
                        if db.execute("UPDATE incidents SET statut=? WHERE id=?", (f["statut"], i)).rowcount:
                            db.execute("INSERT INTO actions(t,incident,compte,action) VALUES(?,?,?,?)",
                                       (time.time(), i, s["compte"], f"statut : {f['statut']}"))
                    return self.rendre(303, Location=f"/incident/{i}")
                return self.rendre(404, "Page introuvable")
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                return self.rendre(400, "{}", "application/json")
            finally:
                db.close()

        def log_message(self, *a):
            pass

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(os.path.join(dossier, "serveur.crt"), os.path.join(dossier, "serveur.key"))
    class Serveur(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, requete, client):       # client parti ou certificat refuse : pas une panne
            if not isinstance(sys.exception(), OSError):
                super().handle_error(requete, client)

    srv = Serveur((adresse, port), Vue)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv
