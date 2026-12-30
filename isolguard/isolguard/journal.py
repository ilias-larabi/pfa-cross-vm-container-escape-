"""Historique SQLite : audits et alertes."""
import json
import os
import sqlite3
import time

BASE = os.environ.get("ISOLGUARD_DB", os.path.expanduser("~/.isolguard.db"))


def ouvrir(chemin=None):
    db = sqlite3.connect(chemin or BASE)
    db.row_factory = sqlite3.Row
    db.executescript("""
      CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY, t REAL, etiquette TEXT, score INTEGER, detail TEXT);
      CREATE TABLE IF NOT EXISTS alertes(id INTEGER PRIMARY KEY, t REAL, gravite TEXT, cible TEXT, titre TEXT,
        mitre TEXT, reponse TEXT, detection_ms REAL, reponse_ms REAL);""")
    return db


def enregistrer(db, etiquette, score, detail):
    with db:
        db.execute("INSERT INTO audits(t,etiquette,score,detail) VALUES(?,?,?,?)",
                   (time.time(), etiquette, score, json.dumps(detail, ensure_ascii=False)))


def alerter(db, **a):
    a = {"t": time.time(), "reponse": "", "detection_ms": None, "reponse_ms": None, "mitre": "", **a}
    with db:
        db.execute("""INSERT INTO alertes(t,gravite,cible,titre,mitre,reponse,detection_ms,reponse_ms)
          VALUES(:t,:gravite,:cible,:titre,:mitre,:reponse,:detection_ms,:reponse_ms)""", a)
