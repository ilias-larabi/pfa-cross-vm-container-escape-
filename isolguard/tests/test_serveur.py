import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse
import http.client
import re
import ssl
import time

from isolguard import agent, journal, serveur, vues


def alerte(i, t=None, g="critique", **k):
    return {"id": i, "t": t or time.time(), "gravite": g, "cible": "c", "titre": "<b>x", "mitre": "T1611", "reponse": "",
            "detection_ms": None, "reponse_ms": None, **k}


class Reception(unittest.TestCase):
    def setUp(self):
        self.db = serveur.ouvrir(tempfile.mkdtemp())
        self.jeton = serveur.enroler(self.db, "vm-app")

    def tearDown(self):
        self.db.close()

    def test_jetons(self):
        self.assertEqual(serveur.agent_de(self.db, "Bearer " + self.jeton), "vm-app")
        for j in ("", "Bearer ", "Bearer vm-app.", "Bearer vm-app.faux", "Bearer autre." + self.jeton.split(".")[1]):
            self.assertIsNone(serveur.agent_de(self.db, j))
        serveur.enroler(self.db, "vm-app")
        self.assertIsNone(serveur.agent_de(self.db, "Bearer " + self.jeton))
        with self.assertRaises(ValueError):
            serveur.enroler(self.db, "../x y")

    def test_doublons_et_correlation(self):
        t = time.time() - 5000
        lot = [alerte(1, t, "haute"), alerte(2, t + 60), alerte(3, t + 3000, "moyenne"), alerte(4, t + 4500, "faible")]
        self.assertEqual(serveur.recevoir(self.db, "vm-app", {"alertes": lot}), 4)
        self.assertEqual(serveur.recevoir(self.db, "vm-app", {"alertes": lot}), 0)
        i = self.db.execute("SELECT gravite FROM incidents ORDER BY id").fetchall()
        self.assertEqual([x["gravite"] for x in i], ["critique", "moyenne"])

    def test_envoi_invalide_rejete_en_entier(self):
        for lot in ([alerte(1), alerte(2, g="inconnue")], [alerte(1), {"id": 2}]):
            with self.assertRaises((ValueError, KeyError)):
                serveur.recevoir(self.db, "vm-app", {"alertes": lot})
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM alertes").fetchone()[0], 0)

    def test_pages_echappees(self):
        c = {"type": "VM", "nom": "<script>", "score": 10, "constats": [
            {"regle": "R", "gravite": "haute", "titre": "<script>", "correction": "<script>", "mitre": "<script>"}]}
        serveur.recevoir(self.db, "vm-app", {"audit": [c], "alertes": [alerte(1, titre="<script>", cible="<script>")]})
        s = {"csrf": "k", "compte": "admin"}
        for p in (vues.accueil, vues.constats, vues.mitre, vues.rapport):
            self.assertNotIn("<script>", p(self.db, s))
        self.assertNotIn("<script>", vues.incident(self.db, s, 1, serveur.STATUTS))


class BoutEnBout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.mdp = serveur.initialiser(cls.d)
        cls.srv = serveur.creer(cls.d, "127.0.0.1", 0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        db = serveur.ouvrir(cls.d)
        cls.conf = {"serveur": f"https://127.0.0.1:{cls.port}", "empreinte": serveur.empreinte(cls.d),
                    "jeton": serveur.enroler(db, "vm-app")}
        db.close()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def demande(self, methode, chemin, corps=None, **entetes):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=10)
        c.request(methode, chemin, urllib.parse.urlencode(corps) if corps else None, entetes)
        r = c.getresponse()
        t = r.read().decode()
        c.close()
        return r.status, t, r.headers

    def test_agent(self):
        base = journal.ouvrir(tempfile.mkdtemp() + "/j.db")
        journal.alerter(base, gravite="critique", cible="x", titre="y", mitre="T1611")
        with mock.patch.object(agent.hote, "importer", side_effect=OSError), \
                mock.patch.object(agent, "auditer_local", return_value=None):
            self.assertEqual([agent.cycle(base, self.conf, "vm-app") for _ in range(2)], [1, 0])
        base.close()

    def test_empreinte_et_jeton(self):
        with self.assertRaises(ConnectionError):
            agent.envoyer({**self.conf, "empreinte": "0" * 64}, {})
        with self.assertRaises(RuntimeError):
            agent.envoyer({**self.conf, "jeton": "vm-app.faux"}, {})

    def test_connexion(self):
        for p in ("/", "/constats", "/rapport", "/incident/1"):
            self.assertEqual(self.demande("GET", p)[0], 303)
        self.assertEqual(self.demande("POST", "/connexion", {"compte": "admin", "mdp": "faux"})[0], 401)
        code, _, h = self.demande("POST", "/connexion", {"compte": "admin", "mdp": self.mdp})
        self.assertEqual(code, 303)
        cookie = h["Set-Cookie"].split(";")[0]
        code, page, _ = self.demande("GET", "/", Cookie=cookie)
        self.assertEqual(code, 200)
        jeton = re.search(r"name=csrf value='([^']+)'", page).group(1)
        self.assertEqual(self.demande("POST", "/incident/1/statut", {"statut": "clos"}, Cookie=cookie)[0], 403)
        self.assertEqual(self.demande("POST", "/incident/1/statut", {"statut": "clos", "csrf": jeton}, Cookie=cookie)[0], 303)
        self.assertEqual(self.demande("POST", "/deconnexion", {"csrf": jeton}, Cookie=cookie)[0], 303)
        self.assertEqual(self.demande("GET", "/", Cookie=cookie)[0], 303)


if __name__ == "__main__":
    unittest.main()
