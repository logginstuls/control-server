# app.py  -- Control server con panel web para administrar usuarios/IPs
import os, json, sqlite3, logging
from datetime import datetime
from functools import wraps
from flask import Flask, request, jsonify, abort, render_template, redirect, url_for, session, flash
import bcrypt, ipaddress
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv()

DB_PATH = os.getenv("CONTROL_DB", "control.db")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", None)  # token que configuras en .env
SECRET_KEY = os.getenv("SECRET_KEY", None) or os.urandom(24).hex()
APP_HOST = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT = int(os.getenv("APP_PORT", 5000))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

logging.basicConfig(level=LOG_LEVEL)
logger = logging.getLogger("control_server")

app = Flask(__name__)
app.secret_key = SECRET_KEY

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)
limiter.init_app(app)


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        allowed_ips TEXT,
        notes TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    db.commit()
    db.close()
    logger.info("DB inicializada en %s", DB_PATH)

# ---------- util ----------
def parse_ip_list(text):
    if not text:
        return []
    text = text.strip()
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return [str(x) for x in data]
    except Exception:
        pass
    return [p.strip() for p in text.split(",") if p.strip()]

def ip_allowed(client_ip, allowed_list):
    if not allowed_list:
        return False
    try:
        cip = ipaddress.ip_address(client_ip)
    except Exception:
        return False
    for a in allowed_list:
        try:
            if "/" in a:
                net = ipaddress.ip_network(a, strict=False)
                if cip in net:
                    return True
            else:
                if cip == ipaddress.ip_address(a):
                    return True
        except Exception:
            continue
    return False

# ---------- admin auth (session) ----------
def require_admin_login(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("admin_logged"):
            return f(*args, **kwargs)
        return redirect(url_for("admin_login", next=request.path))
    return wrapper

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """
    Login simple para el panel de administración. No es usuario/contraseña: se usa el ADMIN_TOKEN
    (colócalo en .env). Esto evita crear un sistema de usuarios adicionales y protege el panel.
    """
    if request.method == "POST":
        token = request.form.get("admin_token", "")
        if not ADMIN_TOKEN:
            flash("ADMIN_TOKEN no configurado en el servidor.", "danger")
            return render_template("admin_login.html")
        if token == ADMIN_TOKEN:
            session["admin_logged"] = True
            flash("Acceso concedido.", "success")
            next_url = request.args.get("next") or url_for("admin_index")
            return redirect(next_url)
        else:
            flash("Token admin incorrecto.", "danger")
    return render_template("admin_login.html")

@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_logged", None)
    flash("Sesión cerrada.", "info")
    return redirect(url_for("admin_login"))

# ---------- admin UI routes ----------
@app.route("/admin/")
@require_admin_login
def admin_index():
    db = get_db()
    rows = db.execute("SELECT id, username, active, allowed_ips, notes, created_at FROM users ORDER BY id DESC").fetchall()
    db.close()
    users = []
    for r in rows:
        users.append({
            "id": r["id"],
            "username": r["username"],
            "active": bool(r["active"]),
            "allowed_ips": parse_ip_list(r["allowed_ips"]) if r["allowed_ips"] else [],
            "notes": r["notes"],
            "created_at": r["created_at"]
        })
    return render_template("admin_index.html", users=users)

@app.route("/admin/create", methods=["GET", "POST"])
@require_admin_login
def admin_create():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ips_raw = request.form.get("allowed_ips", "")
        notes = request.form.get("notes", "")
        if not username or not password:
            flash("username y password son obligatorios.", "danger")
            return render_template("admin_create.html")
        allowed = parse_ip_list(ips_raw)
        ph = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        db = get_db()
        try:
            db.execute("INSERT INTO users (username, password_hash, active, allowed_ips, notes) VALUES (?, ?, ?, ?, ?)",
                       (username, ph, 1, json.dumps(allowed), notes))
            db.commit()
            flash("Usuario creado.", "success")
            return redirect(url_for("admin_index"))
        except sqlite3.IntegrityError:
            flash("El username ya existe.", "danger")
        finally:
            db.close()
    return render_template("admin_create.html")

@app.route("/admin/edit/<int:user_id>", methods=["GET", "POST"])
@require_admin_login
def admin_edit(user_id):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        db.close()
        flash("Usuario no encontrado.", "danger")
        return redirect(url_for("admin_index"))
    if request.method == "POST":
        password = request.form.get("password", "")
        active = 1 if request.form.get("active") == "on" else 0
        ips_raw = request.form.get("allowed_ips", "")
        notes = request.form.get("notes", "")
        fields = []
        vals = []
        if password:
            ph = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
            fields.append("password_hash = ?")
            vals.append(ph)
        fields.append("active = ?"); vals.append(active)
        fields.append("allowed_ips = ?"); vals.append(json.dumps(parse_ip_list(ips_raw)))
        fields.append("notes = ?"); vals.append(notes)
        vals.append(datetime.utcnow().isoformat())
        vals.append(user_id)
        db.execute(f"UPDATE users SET {', '.join(fields)}, updated_at = ? WHERE id = ?", (*vals[:-2], vals[-2], vals[-1]))
        db.commit()
        db.close()
        flash("Usuario actualizado.", "success")
        return redirect(url_for("admin_index"))
    # GET
    user = {
        "id": row["id"],
        "username": row["username"],
        "active": bool(row["active"]),
        "allowed_ips": parse_ip_list(row["allowed_ips"]),
        "notes": row["notes"]
    }
    db.close()
    return render_template("admin_edit.html", user=user)

@app.route("/admin/delete/<int:user_id>", methods=["POST"])
@require_admin_login
def admin_delete(user_id):
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    db.close()
    flash("Usuario eliminado.", "info")
    return redirect(url_for("admin_index"))

# ---------- endpoint cliente JSON ----------
@app.route("/client/auth", methods=["POST"])
@limiter.limit("10 per minute")
def client_auth():
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    # si estás detrás de proxy, configurar nginx para pasar X-Real-IP y leerlo aquí:
    client_ip = request.remote_addr or request.environ.get('HTTP_X_FORWARDED_FOR', '').split(',')[0].strip()
    if not username or not password:
        return jsonify({"ok": False, "reason": "missing_fields"}), 400
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    db.close()
    if not row:
        return jsonify({"ok": False, "reason": "no_user"}), 401
    if not row["active"]:
        return jsonify({"ok": False, "reason": "inactive"}), 403
    stored_hash = row["password_hash"].encode("utf-8")
    if not bcrypt.checkpw(password.encode("utf-8"), stored_hash):
        return jsonify({"ok": False, "reason": "bad_creds"}), 401
    allowed = parse_ip_list(row["allowed_ips"])
    if not ip_allowed(client_ip, allowed):
        return jsonify({"ok": False, "reason": "ip_not_allowed", "client_ip": client_ip}), 403
    return jsonify({"ok": True, "username": username, "client_ip": client_ip})

if __name__ == "__main__":
    init_db()
    # en desarrollo:
    app.run(host=APP_HOST, port=APP_PORT)
