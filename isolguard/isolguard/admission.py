"""Controleur d'admission Kubernetes : refuse un pod dangereux ou non signe avant son demarrage."""
import json
import re
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import journal
from .regles import CAPS_DANGEREUSES, CHEMINS_SENSIBLES, Constat

BLOQUANTES = ("critique", "haute")
IMAGE_PAR_EMPREINTE = re.compile(r"[a-z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}")


def auditer_pod(spec):
    r = []
    ajoute = lambda *a, **k: r.append(Constat(*a, **k))
    for champ in ("hostPID", "hostIPC", "hostNetwork"):
        if spec.get(champ):
            ajoute("K02", "haute", f"{champ} : espace de l'hôte partagé", f"Retirer {champ}")
    for v in spec.get("volumes") or []:
        chemin = (v.get("hostPath") or {}).get("path")
        if chemin is not None:
            grave = chemin.rstrip("/") == "" or chemin.endswith(".sock") or \
                any(chemin == p or chemin.startswith(p + "/") for p in CHEMINS_SENSIBLES)
            ajoute("K03", "critique" if grave else "haute", f"Chemin de l'hôte monté : {chemin}", "Utiliser un volume")
    pod = spec.get("securityContext") or {}
    for c in conteneurs(spec):
        s, nom = c.get("securityContext") or {}, c.get("name", "?")
        caps = s.get("capabilities") or {}
        nettoie = lambda l: {x.upper().removeprefix("CAP_") for x in l or []}
        if s.get("privileged"):
            ajoute("K01", "critique", f"{nom} : conteneur privilégié", "Retirer privileged")
        for cap in sorted(nettoie(caps.get("add")) & CAPS_DANGEREUSES):
            ajoute("K04", "haute", f"{nom} : capacité dangereuse {cap}", f"Retirer {cap}")
        if (s.get("seccompProfile") or pod.get("seccompProfile") or {}).get("type") == "Unconfined":
            ajoute("K08", "haute", f"{nom} : seccomp désactivé", "seccompProfile: RuntimeDefault")
        if s.get("allowPrivilegeEscalation") is not False:
            ajoute("K05", "moyenne", f"{nom} : élévation de privilèges possible", "allowPrivilegeEscalation: false", "T1548")
        if not s.get("runAsNonRoot", pod.get("runAsNonRoot")):
            ajoute("K06", "moyenne", f"{nom} : root autorisé", "runAsNonRoot: true")
        if "ALL" not in nettoie(caps.get("drop")):
            ajoute("K07", "moyenne", f"{nom} : capacités par défaut conservées", "capabilities: drop: [ALL]")
        if not (c.get("resources") or {}).get("limits"):
            ajoute("K09", "faible", f"{nom} : aucune limite de ressources", "resources.limits", "T1499")
    return r


def conteneurs(spec):
    return [c for k in ("initContainers", "containers", "ephemeralContainers") for c in spec.get(k) or []]


class Signatures:
    """Verifie les signatures avec cosign. Seuls les succes sont gardes en memoire."""

    def __init__(self, options, delai=12, duree=600):
        self.options, self.delai, self.duree, self.valides, self.verrou = options, delai, duree, {}, threading.Lock()

    def constats(self, spec):
        r = []
        for c in conteneurs(spec):
            image = c.get("image", "")
            if not IMAGE_PAR_EMPREINTE.fullmatch(image):
                r.append(Constat("K10", "haute", f"Image non fixée par empreinte : {image}", "Utiliser image@sha256:...", "T1525"))
            elif not self.valide(image):
                r.append(Constat("K11", "critique", f"Signature absente ou non reconnue : {image}", "Publier par la CI du projet", "T1525"))
        return r

    def valide(self, image):
        with self.verrou:
            if self.valides.get(image, 0) > time.time():
                return True
        try:
            ok = subprocess.run(["cosign", "verify", *self.options, image], capture_output=True, timeout=self.delai,
                                stdin=subprocess.DEVNULL).returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False                         # en cas de doute, on refuse
        if ok:
            with self.verrou:
                self.valides[image] = time.time() + self.duree
        return ok


def decider(revue, signatures=None, strict=False):
    """Rend (reponse AdmissionReview, constats bloquants, nom du pod)."""
    req = revue["request"]
    objet = req.get("object") or {}
    meta, spec = objet.get("metadata") or {}, objet.get("spec") or {}
    constats = auditer_pod(spec) + (signatures.constats(spec) if signatures else [])
    bloquants = [c for c in constats if strict or c.gravite in BLOQUANTES]
    reponse = {"uid": req["uid"], "allowed": not bloquants}
    if bloquants:
        reponse["status"] = {"code": 403, "message": "IsolGuard : " + " ; ".join(f"[{c.regle}] {c.titre}" for c in bloquants)}
    elif constats:
        reponse["warnings"] = [f"IsolGuard [{c.regle}] {c.titre}"[:120] for c in constats][:8]
    nom = f"{req.get('namespace', '?')}/{meta.get('name') or meta.get('generateName', '?')}"
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": reponse}, bloquants, nom


def servir(port, certificat, cle, signatures, strict):
    class Vue(BaseHTTPRequestHandler):
        def do_POST(self):
            t0 = time.time()
            try:
                n = int(self.headers.get("Content-Length", 0))
                if self.path.partition("?")[0] != "/valider" or not 0 < n <= 4_000_000:
                    return self.send_error(400)
                revue = json.loads(self.rfile.read(n))
                reponse, bloquants, nom = decider(revue, signatures, strict)
            except (ValueError, KeyError, TypeError, AttributeError):
                return self.send_error(400)     # failurePolicy: Fail refuse alors le pod
            ms = round((time.time() - t0) * 1000, 1)
            if bloquants and not revue["request"].get("dryRun"):
                db = journal.ouvrir()
                for c in bloquants:
                    journal.alerter(db, t=t0, gravite=c.gravite, cible=nom, titre=c.titre, mitre=c.mitre,
                                    reponse="refusé avant démarrage", detection_ms=ms, reponse_ms=ms)
                db.close()
            print(f"{'REFUSE' if bloquants else 'ACCEPTE'} {nom} {ms} ms", flush=True)
            corps = json.dumps(reponse).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)

        def log_message(self, *a):
            pass

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certificat, cle)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Vue)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    print(f"Contrôleur d'admission sur 127.0.0.1:{port}, signatures {'exigées' if signatures else 'non exigées'}", flush=True)
    srv.serve_forever()
