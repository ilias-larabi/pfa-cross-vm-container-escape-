"""Regles d'audit : une fonction par type de cible, un constat par ecart."""
from dataclasses import dataclass, asdict

POIDS = {"critique": 40, "haute": 20, "moyenne": 8, "faible": 3}
CAPS_DANGEREUSES = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "NET_ADMIN",
                    "DAC_READ_SEARCH", "DAC_OVERRIDE", "BPF"}
CHEMINS_SENSIBLES = ("/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/var/lib/docker", "/usr", "/home")


@dataclass
class Constat:
    regle: str
    gravite: str
    titre: str
    correction: str
    mitre: str = "T1611"

    def dict(self):
        return asdict(self)


def auditer_conteneur(c, userns=False):
    """c : un objet de `docker inspect`. userns : userns-remap actif sur le demon."""
    h, conf, r = c.get("HostConfig") or {}, c.get("Config") or {}, []
    ajoute = lambda *a, **k: r.append(Constat(*a, **k))
    montages = [m for m in c.get("Mounts") or [] if m.get("Type") == "bind"]
    ajouts = {x.upper().removeprefix("CAP_") for x in h.get("CapAdd") or []}
    retraits = {x.upper().removeprefix("CAP_") for x in h.get("CapDrop") or []}
    opts = h.get("SecurityOpt") or []

    if any(m["Source"].endswith("docker.sock") for m in montages):
        ajoute("D01", "critique", "docker.sock monté dans le conteneur", "Passer par un proxy en lecture seule")
    if h.get("Privileged"):
        ajoute("D02", "critique", "Conteneur privilégié", "Retirer privileged: true")
    for m in montages:
        s = m["Source"]
        if s == "/":
            ajoute("D04", "critique", "Racine de l'hôte montée", "Retirer ce montage")
        elif not s.endswith("docker.sock") and any(s == p or s.startswith(p + "/") for p in CHEMINS_SENSIBLES[:-1]):
            ajoute("D04", "haute", f"Chemin sensible de l'hôte monté : {s}", "Utiliser un volume Docker")
    if h.get("PidMode") == "host":
        ajoute("D03", "haute", "Espace PID de l'hôte partagé", "Retirer pid: host")
    if h.get("NetworkMode") == "host":
        ajoute("D10", "haute", "Réseau de l'hôte partagé", "Utiliser un réseau dédié")
    if h.get("IpcMode") == "host":
        ajoute("D15", "haute", "Espace IPC de l'hôte partagé", "Retirer ipc: host")
    for cap in sorted(ajouts & CAPS_DANGEREUSES):
        ajoute("D05", "haute", f"Capacité dangereuse ajoutée : {cap}", f"Retirer {cap} de cap_add")
    if any(o.replace("=", ":") == "seccomp:unconfined" for o in opts):
        ajoute("D08", "haute", "Seccomp désactivé", "Rétablir le profil seccomp")
    if not h.get("Privileged") and "ALL" not in retraits:
        ajoute("D06", "moyenne", "Capacités par défaut conservées", "cap_drop: [ALL], puis ajouter le nécessaire")
    if not any(o.startswith("no-new-privileges") and not o.endswith("false") for o in opts):
        ajoute("D07", "moyenne", "Élévation de privilèges possible", "security_opt: no-new-privileges:true", "T1548")
    if (conf.get("User") or "0").split(":")[0] in ("0", "root") and not userns:
        ajoute("D09", "moyenne", "Processus root, sans userns-remap", "Définir user: ou activer userns-remap")
    if not h.get("Memory") or not h.get("PidsLimit") or h.get("PidsLimit") < 0:
        ajoute("D11", "faible", "Mémoire ou nombre de processus non limité", "mem_limit et pids_limit", "T1499")
    for port, liens in (h.get("PortBindings") or {}).items():
        if any((x.get("HostIp") or "0.0.0.0") in ("0.0.0.0", "::") for x in liens or []):
            ajoute("D12", "faible", f"Port {port} publié sur toutes les interfaces", "Publier sur 127.0.0.1", "T1190")
    if not h.get("ReadonlyRootfs"):
        ajoute("D14", "faible", "Système de fichiers modifiable", "read_only: true", "T1105")
    return r


# cle showvminfo --machinereadable, valeurs sures, regle, gravite, titre, options modifyvm
REGLES_VM = [
    ("clipboard", {"disabled"}, "V01", "moyenne", "Presse-papiers partagé avec l'hôte", "--clipboard-mode=disabled"),
    ("draganddrop", {"disabled"}, "V02", "moyenne", "Glisser-déposer partagé avec l'hôte", "--drag-and-drop=disabled"),
    ("vrde", {"off"}, "V05", "haute", "Bureau à distance VRDE actif", "--vrde=off"),
    ("nested-hw-virt", {"off"}, "V06", "moyenne", "Virtualisation imbriquée active", "--nested-hw-virt=off"),
    ("accelerate3d", {"off"}, "V08", "moyenne", "Accélération 3D exposée à la VM", "--accelerate-3d=off"),
]


def auditer_vm(vm):
    """vm : dictionnaire issu de showvminfo. Rend (constats, controles non verifiables)."""
    r, inconnus = [], []
    for cle, surs, regle, grav, titre, opt in REGLES_VM:
        if cle not in vm:
            inconnus.append(cle)      # une cle absente n'est jamais comptee comme conforme
        elif vm[cle].lower() not in surs:
            r.append(Constat(regle, grav, titre, opt))
    for k, v in vm.items():
        if k.startswith("SharedFolderNameMachineMapping"):
            r.append(Constat("V03", "haute", f"Dossier de l'hôte partagé : {v}", f"sharedfolder:{v}"))
        if k.startswith("nic") and k[3:].isdigit() and v == "bridged":
            r.append(Constat("V04", "moyenne", f"Carte {k[3:]} pontée sur le réseau physique",
                             f"--nic{k[3:]}=intnet", "T1021"))
    return r, inconnus


def reseaux_vm(vm):
    """Reseaux qui relient des VM entre elles (le NAT simple les isole deja)."""
    prefixes = ("intnet", "hostonlyadapter", "hostonly-network", "bridgeadapter", "nat-network")
    return {f"{p}:{v}" for k, v in vm.items() for p in prefixes
            if k.startswith(p) and k[len(p):].isdigit() and v not in ("", "none")}


def auditer_zones(cibles, zones, autorises=()):
    """Deux cibles de zones differentes sur un meme reseau : chemin lateral possible.
    cibles : {nom: ensemble de reseaux}, zones : {nom: zone}, autorises : couples de zones reliees volontairement."""
    permis = {frozenset(x) for x in autorises}
    r, noms = {}, sorted(n for n in cibles if zones.get(n))
    for i, a in enumerate(noms):
        for b in noms[i + 1:]:
            communs = cibles[a] & cibles[b]
            if communs and zones[a] != zones[b] and frozenset((zones[a], zones[b])) not in permis:
                for x, y in ((a, b), (b, a)):
                    r.setdefault(x, []).append(Constat(
                        "R01", "haute", f"Réseau {sorted(communs)[0]} partagé avec {y} (zone {zones[y]})",
                        "Séparer les zones sur des réseaux distincts", "T1021"))
    return r


def score(constats):
    s = max(0, 100 - sum(POIDS[c.gravite] for c in constats))
    return min(s, 49) if any(c.gravite == "critique" for c in constats) else s
