"""Tableau de bord local, en lecture seule."""
import json
import time
from html import escape as e
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import journal

CSS = """*{box-sizing:border-box}body{margin:0;background:#eef1f4;color:#17202b;font:16px/1.5 system-ui,sans-serif}
main{max-width:1180px;margin:auto;padding:32px 24px}h1{font-size:28px;margin:0}h2{font-size:20px;margin:40px 0 12px}
.k{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-top:24px}
.k div{background:#fff;border-radius:10px;padding:18px 20px}.k b{display:block;font-size:36px;line-height:1.2}
.s{overflow-x:auto;background:#fff;border-radius:10px}table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:10px 14px;border-top:1px solid #e3e8ed;vertical-align:top}thead th{border:0;color:#46525f}
.critique{color:#a3171f;font-weight:700}.haute{color:#a34a00;font-weight:700}.moyenne{color:#6b5600}.faible{color:#46525f}
.n{font-variant-numeric:tabular-nums;white-space:nowrap}"""


def page(db):
    audits = db.execute("SELECT * FROM audits ORDER BY id DESC LIMIT 12").fetchall()
    alertes = db.execute("SELECT * FROM alertes ORDER BY id DESC LIMIT 25").fetchall()
    m = db.execute("SELECT COUNT(*) n, AVG(detection_ms) d, AVG(reponse_ms) r FROM alertes WHERE gravite='critique'").fetchone()
    h = lambda t: time.strftime("%d/%m %H:%M:%S", time.localtime(t))
    ms = lambda v: f"{v:.0f} ms" if v is not None else "–"
    detail = json.loads(audits[0]["detail"]) if audits else []
    lignes = "".join(
        f"<tr><td>{e(c['type'])}</td><td>{e(c['nom'])}</td><td class=n>{c['score']}</td><td class='{e(x['gravite'])}'>"
        f"{e(x['gravite'])}</td><td>{e(x['regle'])} {e(x['titre'])}</td><td>{e(x['correction'])}</td></tr>"
        for c in sorted(detail, key=lambda c: c["score"]) for x in c["constats"])
    tableau = lambda tete, corps: (f"<div class=s><table><thead><tr>{''.join(f'<th>{x}</th>' for x in tete)}</tr></thead>"
                                   f"<tbody>{corps}</tbody></table></div>") if corps else "<p>Aucune donnée.</p>"
    return f"""<!DOCTYPE html><html lang=fr><meta charset=utf-8><meta http-equiv=refresh content=5>
<meta name=viewport content="width=device-width"><title>IsolGuard</title><style>{CSS}</style><main>
<h1>IsolGuard : isolation des VM et des conteneurs</h1><div class=k>
<div><b>{audits[0]['score'] if audits else '–'}/100</b>Score global</div>
<div><b>{len(detail)}</b>Cibles auditées</div><div><b>{m['n']}</b>Alertes critiques</div>
<div><b>{ms(m['d'])}</b>Détection moyenne</div><div><b>{ms(m['r'])}</b>Réponse moyenne</div></div>
<h2>Alertes</h2>{tableau(['Heure','Gravité','Cible','Alerte','MITRE','Réponse'], ''.join(
    f"<tr><td class=n>{h(a['t'])}</td><td class='{e(a['gravite'])}'>{e(a['gravite'])}</td><td>{e(a['cible'])}</td>"
    f"<td>{e(a['titre'])}</td><td>{e(a['mitre'])}</td><td>{e(a['reponse'])}</td></tr>" for a in alertes))}
<h2>Constats du dernier audit</h2>{tableau(['Type','Cible','Score','Gravité','Constat','Correction'], lignes)}
<h2>Historique</h2>{tableau(['Date','Étiquette','Score'], ''.join(
    f"<tr><td class=n>{h(a['t'])}</td><td>{e(a['etiquette'])}</td><td class=n>{a['score']}</td></tr>" for a in audits))}
</main></html>"""


class Vue(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            return self.send_error(404)
        db = journal.ouvrir()
        corps = page(db).encode()
        db.close()
        self.send_response(200)
        for k, v in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(corps))),
                     ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(corps)

    def log_message(self, *a):
        pass


def servir(port=8090):
    print(f"Tableau de bord : http://127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Vue).serve_forever()
