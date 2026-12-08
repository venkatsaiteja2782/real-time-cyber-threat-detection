import os, sqlite3, json, hmac
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-deploying")
DB_PATH = os.environ.get("DB_PATH", "threats.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ChangeThisAdminPassword!")
AGENT_TOKEN = os.environ.get("AGENT_TOKEN", "ChangeThisAgentToken!")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            source TEXT NOT NULL,
            message TEXT NOT NULL,
            details TEXT NOT NULL
        )""")

def logged_in():
    return session.get("logged_in") is True

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not logged_in():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        supplied = request.headers.get("X-Agent-Token", "")
        if not hmac.compare_digest(supplied, AGENT_TOKEN):
            return jsonify({"error": "Unauthorized agent"}), 401
        return fn(*args, **kwargs)
    return wrapper

@app.route("/")
def home():
    if not logged_in():
        return redirect(url_for("login"))
    return render_template("index.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        password = request.form.get("password", "")
        if hmac.compare_digest(password, ADMIN_PASSWORD):
            session["logged_in"] = True
            return redirect(url_for("home"))
        flash("Incorrect password. Please try again.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/api/events", methods=["POST"])
@token_required
def ingest_events():
    payload = request.get_json(silent=True) or {}
    events = payload.get("events", [])
    if not isinstance(events, list):
        return jsonify({"error": "events must be a list"}), 400
    accepted = 0
    with db() as c:
        for e in events[:100]:
            if not isinstance(e, dict):
                continue
            severity = str(e.get("severity", "info")).lower()
            if severity not in ("info", "low", "medium", "high", "critical"):
                severity = "info"
            c.execute("""INSERT INTO events
                (created_at,event_type,severity,source,message,details)
                VALUES (?,?,?,?,?,?)""",
                (datetime.now(timezone.utc).isoformat(),
                 str(e.get("event_type", "activity"))[:80],
                 severity, str(e.get("source", "Windows PC"))[:120],
                 str(e.get("message", "Activity observed"))[:500],
                 json.dumps(e.get("details", {}))[:4000]))
            accepted += 1
    return jsonify({"accepted": accepted})

@app.route("/api/dashboard")
@login_required
def dashboard_data():
    with db() as c:
        rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100").fetchall()
        total = c.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
        threats = c.execute("SELECT COUNT(*) n FROM events WHERE severity IN ('high','critical')").fetchone()["n"]
        counts = c.execute("SELECT severity, COUNT(*) n FROM events GROUP BY severity").fetchall()
    return jsonify({
        "events": [dict(r) for r in rows],
        "total": total,
        "threats": threats,
        "severity": {r["severity"]: r["n"] for r in counts}
    })

@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "Real-Time Threat Detection"})

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
