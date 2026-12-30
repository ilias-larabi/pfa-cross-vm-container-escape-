"""Alertes de l'hote : lit auditd et les ajoute au journal, une seule fois chacune."""
import re
import subprocess

from . import journal

CLES = {
    "nsenter_exec": ("haute", "Entrée dans les espaces de noms d'un autre processus (nsenter)", "T1611"),
    "mount_attempt": ("haute", "Montage d'un système de fichiers", "T1611"),
    "modprobe_exec": ("haute", "Commande de module noyau", "T1547.006"),
    "strace_exec": ("moyenne", "Traçage de processus (strace)", "T1055.008"),
}


def evenements(brut):
    """Rend (identifiant, date, commande) pour chaque appel systeme, sans le chargement des regles."""
    for ligne in brut.splitlines():
        if "type=SYSCALL" not in ligne:
            continue
        ident = re.search(r"audit\((\d+\.\d+):(\d+)\)", ligne)
        comm = re.search(r'comm="([^"]*)"', ligne)
        if comm and comm.group(1) == "auditctl":
            continue
        if ident:
            yield f"{ident.group(1)}:{ident.group(2)}", float(ident.group(1)), comm.group(1) if comm else "?"


def importer(db, machine):
    db.execute("CREATE TABLE IF NOT EXISTS audit_vus(id TEXT PRIMARY KEY)")
    total = 0
    for cle, (gravite, titre, mitre) in CLES.items():
        p = subprocess.run(["ausearch", "--input-logs", "-k", cle, "--format", "raw"], capture_output=True, text=True)
        if p.returncode and "no matches" not in p.stderr:
            raise RuntimeError(p.stderr.strip() or "ausearch a échoué")
        for ident, t, comm in evenements(p.stdout):
            with db:
                neuf = db.execute("INSERT OR IGNORE INTO audit_vus VALUES(?)", (ident,)).rowcount
            if neuf:
                journal.alerter(db, t=t, gravite=gravite, cible=machine, titre=f"{titre} : {comm}", mitre=mitre)
                total += 1
    return total
