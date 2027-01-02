"""IsolGuard : audit, correction et surveillance de l'isolation des VM et des conteneurs."""
import argparse
import json
import os
import socket
import sys

from . import admission, agent, collecte, evaluation, hote, journal, regles, serveur, surveillance, tableau


def auditer(args):
    zones = json.load(open(args.zones, encoding="utf-8")) if args.zones else {}
    autorises = zones.pop("_autorises", [])
    cibles, reseaux, notes = [], {}, []
    if not args.vm_seulement:
        try:
            userns = collecte.userns_actif()
            for c in collecte.conteneurs():
                nom = c["Name"].lstrip("/")
                cibles.append(("conteneur", nom, regles.auditer_conteneur(c, userns), []))
                reseaux[nom] = {f"docker:{n}" for n in c["NetworkSettings"]["Networks"] if n not in ("none", "host")}
                zones.setdefault(nom, (c["Config"].get("Labels") or {}).get("isolguard.zone"))
        except (RuntimeError, OSError) as e:
            notes.append(f"Docker non audité : {e}")
    if not args.conteneurs_seulement:
        try:
            vms = [collecte.lire_showvminfo(open(f, encoding="utf-8").read()) for f in args.fichier_vm or []]
            if not vms:
                vms, illisibles = collecte.machines(args.vm_prefixe)
                notes += [f"VM inaccessible, non auditée : {n}" for n in illisibles]
            for vm in vms:
                constats, inconnus = regles.auditer_vm(vm)
                cibles.append(("VM", vm.get("name", "?"), constats, inconnus))
                reseaux[vm.get("name", "?")] = regles.reseaux_vm(vm)
        except (RuntimeError, OSError) as e:
            notes.append(f"VirtualBox non audité : {e}")
    lateral = regles.auditer_zones(reseaux, zones, autorises)
    resultat = [{"type": t, "nom": n, "score": regles.score(c + lateral.get(n, [])),
                 "constats": [x.dict() for x in c + lateral.get(n, [])], "non_verifie": i} for t, n, c, i in cibles]
    return resultat, notes


def cmd_audit(args):
    resultat, notes = auditer(args)
    for n in notes:
        print("ATTENTION", n, file=sys.stderr)
    if not resultat:
        sys.exit("Aucune cible auditée")
    total = round(sum(c["score"] for c in resultat) / len(resultat))
    if args.json:
        print(json.dumps({"score": total, "cibles": resultat}, ensure_ascii=False, indent=1))
    else:
        for c in sorted(resultat, key=lambda c: c["score"]):
            print(f"\n{c['type']} {c['nom']} : {c['score']}/100")
            for x in c["constats"]:
                print(f"  [{x['gravite']:8}] {x['regle']} {x['titre']}")
            if c["non_verifie"]:
                print("  [non vérifié]", ", ".join(c["non_verifie"]))
        print(f"\nScore global : {total}/100 ({len(resultat)} cibles)")
    db = journal.ouvrir()
    journal.enregistrer(db, args.etiquette, total, resultat)
    if args.seuil is not None and total < args.seuil:
        sys.exit(2)


def cmd_corriger(args):
    """Affiche les corrections, sans jamais les appliquer."""
    resultat, _ = auditer(args)
    for c in resultat:
        if not c["constats"]:
            continue
        print(f"\n# {c['type']} {c['nom']}")
        for x in c["constats"]:
            if x["correction"].startswith("--"):
                print(f'VBoxManage modifyvm "{c["nom"]}" {x["correction"]}')
            elif x["correction"].startswith("sharedfolder:"):
                print(f'VBoxManage sharedfolder remove "{c["nom"]}" --name="{x["correction"][13:]}"')
            else:
                print(f"- {x['regle']} : {x['correction']}")


def cmd_evaluer(args):
    lignes = evaluation.evaluer(args.image, args.essais)
    evaluation.afficher(evaluation.resumer(lignes))
    if args.sortie:
        evaluation.enregistrer(args.sortie, args.image, lignes)


def cmd_hote(args):
    try:
        print(f"{hote.importer(journal.ouvrir(), socket.gethostname())} nouvelle(s) alerte(s) auditd")
    except (RuntimeError, OSError) as e:
        sys.exit(f"auditd non lu : {e}")


def cmd_admission(args):
    options = []
    if args.identite:
        options = ["--certificate-identity", args.identite, "--certificate-oidc-issuer", args.emetteur]
    elif args.cle_publique:
        options = ["--key", args.cle_publique] + (["--insecure-ignore-tlog=true"] if args.sans_journal else [])
    admission.servir(args.port, args.certificat, args.cle, admission.Signatures(options) if options else None, args.strict)


def cmd_serveur(args):
    crt = os.path.join(args.dossier, "serveur.crt")
    if args.action == "init":
        print(f"Compte : admin\nMot de passe : {serveur.initialiser(args.dossier)}\nIl ne sera plus affiché.")
        return
    if not os.path.exists(crt):
        sys.exit("Lancez d'abord : serveur init")
    if args.action == "lancer":
        print(f"Serveur central sur https://{args.adresse}:{args.port}", flush=True)
        serveur.creer(args.dossier, args.adresse, args.port).serve_forever()
    if not args.nom:
        sys.exit("Précisez --nom")
    db = serveur.ouvrir(args.dossier)
    if args.action == "enroler":
        jeton = serveur.enroler(db, args.nom)
        print("À exécuter sur la machine à suivre :\nsudo isolguard rejoindre --serveur "
              f"{args.url} --empreinte {serveur.empreinte(args.dossier)} --jeton {jeton} && sudo systemctl restart isolguard-agent")
    elif args.action == "importer":
        with open(args.fichier, encoding="utf-8-sig") as f:
            donnees = json.load(f)
        serveur.enroler(db, args.nom)      # source sans agent : son jeton n'est jamais communiqué
        serveur.recevoir(db, args.nom, {"audit": donnees["cibles"]})
        print(f"Audit importé pour {args.nom} : {donnees['score']}/100")


def cmd_rejoindre(args):
    conf = {"serveur": args.serveur, "empreinte": args.empreinte, "jeton": args.jeton}
    try:
        agent.envoyer(conf, {"alertes": []})
    except (OSError, RuntimeError) as e:
        sys.exit(f"Connexion refusée, rien n'est enregistré : {e}")
    agent.enregistrer(conf, args.conf)
    print("Machine enrôlée")


def cmd_agent(args):
    with open(args.conf, encoding="utf-8") as f:
        conf = json.load(f)
    agent.executer(conf, args.intervalle, args.repondre, args.une_fois)


def main(argv=None):
    p = argparse.ArgumentParser(prog="isolguard", description=__doc__)
    s = p.add_subparsers(dest="cmd", required=True)
    for nom, f in (("audit", cmd_audit), ("corriger", cmd_corriger)):
        q = s.add_parser(nom)
        q.add_argument("--zones", help="JSON {nom: zone}")
        q.add_argument("--fichier-vm", action="append", help="sortie showvminfo --machinereadable")
        q.add_argument("--vm-prefixe", default="", help="n'auditer que les VM dont le nom commence ainsi")
        g = q.add_mutually_exclusive_group()
        g.add_argument("--vm-seulement", action="store_true")
        g.add_argument("--conteneurs-seulement", action="store_true")
        q.set_defaults(f=f)
        if nom == "audit":
            q.add_argument("--json", action="store_true")
            q.add_argument("--etiquette", default="")
            q.add_argument("--seuil", type=int, help="code retour 2 si le score est inférieur")
    q = s.add_parser("surveiller")
    q.add_argument("--repondre", action="store_true", help="met en pause les conteneurs critiques")
    q.add_argument("--duree", type=int)
    q.set_defaults(f=lambda a: surveillance.surveiller(journal.ouvrir(), a.repondre, a.duree))
    q = s.add_parser("evaluer", help="mesure détection, fausses alertes et délais")
    q.add_argument("--image", default="alpine:latest")
    q.add_argument("--essais", type=int, default=20)
    q.add_argument("--sortie", help="fichier JSON des résultats")
    q.set_defaults(f=cmd_evaluer)
    q = s.add_parser("hote", help="importe les alertes auditd (sudo)")
    q.set_defaults(f=cmd_hote)
    q = s.add_parser("admission", help="contrôleur d'admission Kubernetes")
    q.add_argument("--port", type=int, default=8443)
    q.add_argument("--certificat", required=True)
    q.add_argument("--cle", required=True)
    q.add_argument("--identite", help="workflow GitHub autorisé à signer (keyless)")
    q.add_argument("--emetteur", default="https://token.actions.githubusercontent.com")
    q.add_argument("--cle-publique", help="clé publique cosign, si pas d'identité")
    q.add_argument("--sans-journal", action="store_true", help="lab hors ligne : ignore le journal de transparence")
    q.add_argument("--strict", action="store_true", help="bloque aussi les constats moyens et faibles")
    q.set_defaults(f=cmd_admission)
    q = s.add_parser("serveur", help="serveur central")
    q.add_argument("action", choices=["init", "lancer", "enroler", "importer"])
    q.add_argument("--dossier", default="/var/lib/isolguard")
    q.add_argument("--adresse", default="127.0.0.1")
    q.add_argument("--port", type=int, default=9443)
    q.add_argument("--nom", help="nom de la machine")
    q.add_argument("--url", default="https://127.0.0.1:9443", help="adresse du serveur vue par la machine")
    q.add_argument("--fichier", help="sortie de audit --json")
    q.set_defaults(f=cmd_serveur)
    q = s.add_parser("rejoindre", help="enrôle cette machine auprès du serveur")
    for o in ("--serveur", "--empreinte", "--jeton"):
        q.add_argument(o, required=True)
    q.add_argument("--conf", default=agent.CONF)
    q.set_defaults(f=cmd_rejoindre)
    q = s.add_parser("agent", help="agent permanent")
    q.add_argument("--conf", default=agent.CONF)
    q.add_argument("--intervalle", type=int, default=10)
    q.add_argument("--repondre", action="store_true", help="met en pause les conteneurs critiques")
    q.add_argument("--une-fois", action="store_true")
    q.set_defaults(f=cmd_agent)
    q = s.add_parser("tableau")
    q.add_argument("--port", type=int, default=8090)
    q.set_defaults(f=lambda a: tableau.servir(a.port))
    a = p.parse_args(argv)
    a.f(a)


if __name__ == "__main__":
    main()
