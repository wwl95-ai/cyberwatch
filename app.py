"""Site CyberWatch : API JSON + dashboard + collecte planifiée (prêt pour l'hébergement)."""
import os, threading, time, logging
from flask import Flask, jsonify, request, send_file
import collector

app = Flask(__name__)
collector.init()
logging.basicConfig(level=logging.INFO)
_last, _lock = [0], threading.Lock()

def run_collect():
    with _lock:
        if time.time() - _last[0] < 300:   # anti-abus : 1 collecte / 5 min max
            return {"info": "déjà à jour (collecte de moins de 5 min)"}
        _last[0] = time.time()
        return collector.collect()

def loop():
    time.sleep(30)  # laisse le site démarrer avant la 1re collecte
    while True:
        logging.info("Collecte : %s", run_collect())
        time.sleep(int(os.environ.get("COLLECT_INTERVAL", 3600)))

threading.Thread(target=loop, daemon=True).start()

@app.get("/")
def index(): return send_file("index.html")

@app.get("/api/vulns")
def vulns():
    q, sql, p = request.args, "SELECT * FROM vulns WHERE 1=1", []
    for w in q.get("q", "").split()[:6]:   # chaque mot doit apparaître quelque part dans la fiche
        w = w.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        sql += " AND (" + " OR ".join(f"{col} LIKE ? ESCAPE '\\'" for col in ("cve", "title", "vendor", "product", "description", "categories")) + ")"
        p += [f"%{w}%"] * 6
    if q.get("severity"): sql += " AND severity=?"; p.append(q["severity"])
    cs = [c for c in q.getlist("category") if c][:13]   # plusieurs catégories : une fiche est gardée si elle est dans l'une d'elles
    if cs: sql += " AND (" + " OR ".join("categories LIKE ?" for _ in cs) + ")"; p += [f"%{c}%" for c in cs]
    if q.get("kev") == "1": sql += " AND kev=1"
    with collector.db() as c:
        return jsonify([dict(r) for r in c.execute(sql + " ORDER BY published DESC LIMIT 200", p)])

@app.get("/api/stats")
def stats():
    with collector.db() as c:
        one = lambda s: c.execute(s).fetchone()[0]
        return jsonify(total=one("SELECT COUNT(*) FROM vulns"), kev=one("SELECT COUNT(*) FROM vulns WHERE kev=1"),
            critical=one("SELECT COUNT(*) FROM vulns WHERE severity='CRITIQUE'"),
            today=one("SELECT COUNT(*) FROM vulns WHERE first_seen >= date('now')"),
            by_severity={r[0]: r[1] for r in c.execute("SELECT severity, COUNT(*) FROM vulns GROUP BY 1")},
            alerts=[dict(r) for r in c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 15")])

@app.get("/api/categories")
def categories():
    with collector.db() as c:
        rows = [r[0] or "" for r in c.execute("SELECT categories FROM vulns")]
    names = list(collector.CATS) + ["Général"]
    return jsonify([{"name": n, "count": sum(n in [x.strip() for x in r.split(",")] for r in rows)} for n in names])

@app.get("/api/digest")
def digest():
    p = request.args.get("period", "day")
    if p not in collector.LABELS: return jsonify(error="période invalide"), 400
    return jsonify(collector.digest(p, ai=request.args.get("ai") == "1"))

_lastmail = [0]

@app.post("/api/digest/email")
def digest_email():
    p = request.args.get("period", "day")
    if p not in collector.LABELS: return jsonify(ok=False, message="Période invalide"), 400
    if time.time() - _lastmail[0] < 60: return jsonify(ok=False, message="Patientez 1 minute entre deux envois."), 429
    _lastmail[0] = time.time()
    d = collector.digest(p, ai=request.args.get("ai") == "1")
    lines = [d["text"], ""] + [f"- {x['cve']} [{x['severity']}] CVSS {x['cvss'] if x['cvss'] is not None else 'n/c'} : {(x['title'] or '')[:100]}" for x in d["top"]]
    res = collector.send_notify(f"CyberWatch - Résumé {d['label']}", "\n".join(lines), html=collector.digest_html(d))
    return jsonify(ok=res == "ok", message="Résumé envoyé ✅" if res == "ok" else res)

VERSION = "2026-12-10e"

@app.get("/api/diag")
def diag():
    e = os.environ.get
    return jsonify(version=VERSION, discord=bool(e("DISCORD_WEBHOOK_URL")), brevo=bool(e("BREVO_API_KEY")),
                   brevo_sender=bool(e("BREVO_SENDER")), resend=bool(e("RESEND_API_KEY")), mail_to=bool(e("MAIL_TO")),
                   openai=bool(e("OPENAI_API_KEY")))

@app.get("/api/test-send")
def test_send():
    if time.time() - _lastmail[0] < 60: return jsonify(ok=False, message="Patientez 1 minute entre deux envois."), 429
    _lastmail[0] = time.time()
    res = collector.send_notify("CyberWatch - test", "Ceci est un message de test.")
    return jsonify(ok=res == "ok", message="Envoyé ✅" if res == "ok" else res)

@app.post("/api/collect")
def collect_now(): return jsonify(run_collect())

@app.post("/api/summarize/<cve>")
def summarize(cve):
    t, err = collector.ai_summary(cve)
    if t is None and not err: return jsonify(error="CVE inconnue"), 404
    return jsonify(summary=t, error=err)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0" if os.environ.get("PORT") else "127.0.0.1", port=port)
