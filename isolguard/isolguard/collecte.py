"""Collecte en lecture seule : Docker et VirtualBox."""
import json
import os
import shutil
import subprocess

VBOX = ["VBoxManage", "/mnt/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"]


def executer(cmd, delai=30):
    p = subprocess.run(cmd, capture_output=True, timeout=delai, stdin=subprocess.DEVNULL)
    if p.returncode:
        raise RuntimeError(p.stderr.decode("utf-8", "replace").strip()[:300])
    return p.stdout.decode("utf-8", "replace")


def conteneurs(ids=None):
    ids = ids or executer(["docker", "ps", "-q"]).split()
    return json.loads(executer(["docker", "inspect", *ids])) if ids else []


def userns_actif():
    return "name=userns" in executer(["docker", "info", "--format", "{{json .SecurityOptions}}"])


def vboxmanage():
    for v in VBOX:
        if shutil.which(v) or os.path.exists(v):
            return v
    raise RuntimeError("VBoxManage introuvable")


def lire_showvminfo(texte):
    vm = {}
    for ligne in texte.splitlines():
        cle, sep, val = ligne.strip().partition("=")
        if sep:
            vm[cle.strip('"')] = val.strip('"')
    return vm


def machines(prefixe=""):
    """Rend (machines lisibles, identifiants illisibles) : une VM inaccessible ne bloque pas l'audit."""
    v, lues, illisibles = vboxmanage(), [], []
    lignes = [l.strip() for l in executer([v, "list", "vms"]).splitlines() if l.strip().endswith("}")]
    noms = [l.rsplit(" ", 1)[1] for l in lignes if l.startswith('"' + prefixe)]
    for n in noms:
        try:
            lues.append(lire_showvminfo(executer([v, "showvminfo", n, "--machinereadable"])))
        except RuntimeError:
            illisibles.append(n)
    return lues, illisibles
