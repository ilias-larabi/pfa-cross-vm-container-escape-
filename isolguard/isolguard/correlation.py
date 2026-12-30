"""Correlation : regroupe les alertes d'une meme machine en incidents."""
FENETRE = 600                      # secondes sans nouvelle alerte avant d'ouvrir un autre incident
ORDRE = {"faible": 0, "moyenne": 1, "haute": 2, "critique": 3}
TACTIQUES = {                      # technique -> tactique ATT&CK principale dans ce projet
    "T1190": "Accès initial", "T1609": "Exécution", "T1610": "Exécution", "T1525": "Persistance",
    "T1547.006": "Persistance", "T1548": "Élévation de privilèges", "T1611": "Élévation de privilèges",
    "T1055.008": "Élévation de privilèges", "T1021": "Mouvement latéral", "T1105": "Commande et contrôle",
    "T1499": "Impact"}


def rattacher(db, agent, t, gravite):
    """Rend l'identifiant de l'incident auquel rattacher l'alerte, ou None pour une alerte faible isolee."""
    i = db.execute("SELECT * FROM incidents WHERE agent=? AND statut<>'clos' AND ? BETWEEN debut-? AND fin+? "
                   "ORDER BY id DESC LIMIT 1", (agent, t, FENETRE, FENETRE)).fetchone()
    if i:
        pire = max(i["gravite"], gravite, key=ORDRE.get)
        db.execute("UPDATE incidents SET debut=MIN(debut,?), fin=MAX(fin,?), gravite=? WHERE id=?", (t, t, pire, i["id"]))
        return i["id"]
    if ORDRE[gravite] < ORDRE["moyenne"]:
        return None
    return db.execute("INSERT INTO incidents(agent,debut,fin,gravite,statut) VALUES(?,?,?,?,'ouvert')",
                      (agent, t, t, gravite)).lastrowid
