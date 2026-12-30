import unittest
from unittest import mock

from isolguard import collecte, evaluation, hote, journal, regles, tableau

SUR = {"HostConfig": {"CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges:true"], "Memory": 1, "PidsLimit": 50,
                      "ReadonlyRootfs": True, "NetworkMode": "n"}, "Config": {"User": "1000"}, "Mounts": []}
VM_SURE = 'name="a"\nclipboard="disabled"\ndraganddrop="disabled"\nvrde="off"\nnested-hw-virt="off"\naccelerate3d="off"\nnic1="nat"\n'


def avec(**h):
    return {**SUR, "HostConfig": {**SUR["HostConfig"], **h}}


def ids(constats):
    return {c.regle for c in constats}


class Conteneurs(unittest.TestCase):
    def test_conforme(self):
        self.assertEqual(regles.auditer_conteneur(SUR), [])

    def test_chaque_ecart(self):
        cas = {"D02": avec(Privileged=True), "D03": avec(PidMode="host"), "D10": avec(NetworkMode="host"),
               "D15": avec(IpcMode="host"), "D05": avec(CapAdd=["CAP_SYS_ADMIN"]), "D06": avec(CapDrop=None),
               "D07": avec(SecurityOpt=[]), "D11": avec(Memory=0), "D14": avec(ReadonlyRootfs=False),
               "D08": avec(SecurityOpt=["no-new-privileges:true", "seccomp=unconfined"]),
               "D12": avec(PortBindings={"80/tcp": [{"HostIp": "", "HostPort": "80"}]}),
               "D09": {**SUR, "Config": {"User": ""}},
               "D01": {**SUR, "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock"}]},
               "D04": {**SUR, "Mounts": [{"Type": "bind", "Source": "/etc"}]}}
        for regle, c in cas.items():
            with self.subTest(regle):
                self.assertEqual(ids(regles.auditer_conteneur(c)), {regle})

    def test_userns_compense_root(self):
        self.assertEqual(regles.auditer_conteneur({**SUR, "Config": {"User": "0"}}, userns=True), [])

    def test_critique_plafonne(self):
        self.assertLess(regles.score(regles.auditer_conteneur(avec(Privileged=True))), 50)


class Machines(unittest.TestCase):
    def test_conforme(self):
        self.assertEqual(regles.auditer_vm(collecte.lire_showvminfo(VM_SURE)), ([], []))

    def test_ecarts(self):
        t = VM_SURE.replace('clipboard="disabled"', 'clipboard="bidirectional"').replace('"nat"', '"bridged"')
        c, _ = regles.auditer_vm(collecte.lire_showvminfo(t + 'SharedFolderNameMachineMapping1="docs"\n'))
        self.assertEqual(ids(c), {"V01", "V03", "V04"})

    def test_cle_absente_signalee(self):
        self.assertEqual(regles.auditer_vm({"name": "a"})[1][0], "clipboard")

    def test_vm_inaccessible_ignoree(self):
        def faux(cmd, delai=30):
            if cmd[1] == "list":
                return '"a" {1}\r\n"<inaccessible>" {2}\r\n'
            if cmd[2] == "{2}":
                raise RuntimeError("The object functionality is limited")
            return VM_SURE
        with mock.patch.object(collecte, "executer", faux), mock.patch.object(collecte, "vboxmanage", lambda: "v"):
            lues, illisibles = collecte.machines()
            filtrees = collecte.machines("a")
        self.assertEqual(([v["name"] for v in lues], illisibles), (["a"], ["{2}"]))
        self.assertEqual((len(filtrees[0]), filtrees[1]), (1, []))

    def test_zones(self):
        r = {"web": {"intnet:plat"}, "db": {"intnet:plat"}, "x": {"intnet:autre"}}
        z = {"web": "dmz", "db": "interne", "x": "dmz"}
        self.assertEqual(set(regles.auditer_zones(r, z)), {"web", "db"})
        self.assertEqual(regles.auditer_zones(r, {**z, "db": "dmz"}), {})
        self.assertEqual(regles.auditer_zones(r, z, [["interne", "dmz"]]), {})


class Mesures(unittest.TestCase):
    def test_auditd_ignore_chargement(self):
        b = ('type=SYSCALL msg=audit(17.5:9): comm="strace" key="strace_exec"\n'
             'type=SYSCALL msg=audit(18.5:10): comm="auditctl" key="strace_exec"\n')
        self.assertEqual(list(hote.evenements(b)), [("17.5:9", 17.5, "strace")])

    def test_resume(self):
        x = {"detection_ms": 10, "reponse_ms": 20}
        r = evaluation.resumer([{"attendu": True, "alerte": True, "pause": True, **x},
                                {"attendu": True, "alerte": False, "pause": False, "detection_ms": None, "reponse_ms": None},
                                {"attendu": False, "alerte": True, "pause": True, **x}])
        self.assertEqual((r["detectes"], r["critiques"], r["fausses_alertes"]), (1, 2, 1))


class Tableau(unittest.TestCase):
    def test_echappement(self):
        db = journal.ouvrir(":memory:")
        journal.alerter(db, gravite="critique", cible="<script>", titre="x")
        self.assertNotIn("<script>", tableau.page(db))


if __name__ == "__main__":
    unittest.main()
