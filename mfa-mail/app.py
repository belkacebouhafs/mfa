"""Portail web avec double authentification par code à usage unique envoyé par e-mail.

Flux :
  1. /login   : identifiant + mot de passe (1er facteur)
  2. le serveur génère un code à 6 chiffres et l'envoie par e-mail (2e facteur)
  3. /verify  : l'utilisateur saisit le code ; si valide, la session est ouverte
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import time
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DB_PATH", BASE_DIR / "auth.db"))

# --- Paramètres de sécurité -------------------------------------------------
OTP_TTL = int(os.environ.get("OTP_TTL", 300))             # validité du code (s)
OTP_MAX_ATTEMPTS = int(os.environ.get("OTP_MAX_ATTEMPTS", 5))
OTP_RESEND_DELAY = int(os.environ.get("OTP_RESEND_DELAY", 30))
LOGIN_MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", 5))
LOCKOUT_SECONDS = int(os.environ.get("LOCKOUT_SECONDS", 300))
PENDING_TTL = 600  # délai max entre le mot de passe et la saisie du code (s)

# --- Paramètres e-mail --------------------------------------------------------
MAIL_BACKEND = os.environ.get("MAIL_BACKEND", "smtp")    # "smtp" ou "console"
SMTP_HOST = os.environ.get("SMTP_HOST", "localhost")
SMTP_PORT = int(os.environ.get("SMTP_PORT", 25))
SMTP_STARTTLS = os.environ.get("SMTP_STARTTLS", "0") == "1"
SMTP_TLS_VERIFY = os.environ.get("SMTP_TLS_VERIFY", "1") == "1"
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
MAIL_FROM = os.environ.get("MAIL_FROM", "portail@localhost")


def load_secret_key() -> str:
    """Clé de signature des sessions et de hachage des codes."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_file = BASE_DIR / "secret.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32))
        key_file.chmod(0o600)
    return key_file.read_text().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,  # session ouverte : 30 min
)
logging.basicConfig(level=logging.INFO)

# --- Base de données ---------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS otp_codes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    username TEXT,
    event TEXT NOT NULL,
    ip TEXT
);
"""


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as con:
        con.executescript(SCHEMA)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def audit(event: str, username: str | None = None) -> None:
    db = get_db()
    db.execute("INSERT INTO audit (ts, username, event, ip) VALUES (?, ?, ?, ?)",
               (int(time.time()), username, event, request.remote_addr))
    db.commit()
    app.logger.info("AUDIT event=%s user=%s ip=%s", event, username, request.remote_addr)


# --- Codes à usage unique ----------------------------------------------------
def hash_code(user_id: int, code: str) -> str:
    """Le code n'est jamais stocké en clair : HMAC-SHA256 avec la clé serveur."""
    return hmac.new(app.config["SECRET_KEY"].encode(),
                    f"{user_id}:{code}".encode(), hashlib.sha256).hexdigest()


def create_otp(user_id: int) -> str:
    code = f"{secrets.randbelow(10 ** 6):06d}"  # CSPRNG, pas random
    now = int(time.time())
    db = get_db()
    db.execute("UPDATE otp_codes SET used = 1 WHERE user_id = ? AND used = 0", (user_id,))
    db.execute("INSERT INTO otp_codes (user_id, code_hash, created_at, expires_at) "
               "VALUES (?, ?, ?, ?)", (user_id, hash_code(user_id, code), now, now + OTP_TTL))
    db.commit()
    return code


def send_code_by_mail(to_addr: str, username: str, code: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = "Votre code de vérification"
    msg["From"] = MAIL_FROM
    msg["To"] = to_addr
    msg.set_content(
        f"Bonjour {username},\n\n"
        f"Votre code de vérification est : {code}\n\n"
        f"Il est valable {OTP_TTL // 60} minutes et ne peut être utilisé qu'une seule fois.\n"
        "Si vous n'êtes pas à l'origine de cette connexion, ignorez ce message "
        "et changez votre mot de passe.\n"
    )
    if MAIL_BACKEND == "console":  # développement uniquement
        app.logger.warning("MAIL (console) à %s : code = %s", to_addr, code)
        return
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as smtp:
        if SMTP_STARTTLS:
            ctx = ssl.create_default_context()
            if not SMTP_TLS_VERIFY:  # certificat auto-signé sur le réseau local
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            smtp.starttls(context=ctx)
        if SMTP_USER:
            smtp.login(SMTP_USER, SMTP_PASSWORD)
        smtp.send_message(msg)


# --- Protection CSRF, en-têtes de sécurité ----------------------------------
def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf() -> None:
    if request.method == "POST":
        expected = session.get("csrf")
        sent = request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Jeton CSRF invalide")


@app.after_request
def security_headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return resp


# --- Routes ------------------------------------------------------------------
DUMMY_HASH = generate_password_hash("mot-de-passe-factice")  # égalise les temps de réponse
GENERIC_ERROR = "Identifiant ou mot de passe incorrect."


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def get_pending_user():
    """Utilisateur ayant passé le 1er facteur et attendant son code."""
    uid = session.get("pending_uid")
    if not uid or time.time() - session.get("pending_at", 0) > PENDING_TTL:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.route("/")
def index():
    return redirect(url_for("dashboard" if session.get("uid") else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    now = int(time.time())

    if user and user["locked_until"] > now:
        audit("login_locked", username)
        flash(GENERIC_ERROR, "error")
        return render_template("login.html"), 401

    password_ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
    if not (user and password_ok):
        if user:
            failures = user["failed_logins"] + 1
            if failures >= LOGIN_MAX_FAILURES:
                db.execute("UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?",
                           (now + LOCKOUT_SECONDS, user["id"]))
            else:
                db.execute("UPDATE users SET failed_logins = ? WHERE id = ?",
                           (failures, user["id"]))
            db.commit()
        audit("login_failed", username)
        flash(GENERIC_ERROR, "error")
        return render_template("login.html"), 401

    # 1er facteur validé -> envoi du code
    db.execute("UPDATE users SET failed_logins = 0 WHERE id = ?", (user["id"],))
    db.commit()
    code = create_otp(user["id"])
    try:
        send_code_by_mail(user["email"], user["username"], code)
    except (OSError, smtplib.SMTPException) as exc:
        app.logger.error("Échec d'envoi du mail : %s", exc)
        audit("otp_mail_failed", username)
        flash("Impossible d'envoyer le code. Contactez l'administrateur.", "error")
        return render_template("login.html"), 503

    session.clear()  # nouvelle session : évite la fixation de session
    session["pending_uid"] = user["id"]
    session["pending_at"] = time.time()
    audit("otp_sent", username)
    flash("Un code de vérification vous a été envoyé par e-mail.", "info")
    return redirect(url_for("verify"))


@app.route("/verify", methods=["GET", "POST"])
def verify():
    user = get_pending_user()
    if user is None:
        session.clear()
        return redirect(url_for("login"))
    if request.method == "GET":
        return render_template("verify.html", ttl_minutes=OTP_TTL // 60)

    code = re.sub(r"\s", "", request.form.get("code", ""))
    db = get_db()
    now = int(time.time())
    otp = db.execute("SELECT * FROM otp_codes WHERE user_id = ? AND used = 0 "
                     "ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()

    if otp is None or otp["expires_at"] < now:
        audit("otp_expired", user["username"])
        flash("Code expiré. Demandez un nouveau code.", "error")
        return render_template("verify.html", ttl_minutes=OTP_TTL // 60), 400

    attempts = otp["attempts"] + 1
    db.execute("UPDATE otp_codes SET attempts = ? WHERE id = ?", (attempts, otp["id"]))
    db.commit()

    valid = (re.fullmatch(r"\d{6}", code) is not None
             and hmac.compare_digest(hash_code(user["id"], code), otp["code_hash"]))
    if valid:
        db.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (otp["id"],))
        db.commit()
        audit("login_success", user["username"])
        session.clear()
        session["uid"] = user["id"]
        session["username"] = user["username"]
        session.permanent = True
        return redirect(url_for("dashboard"))

    audit("otp_failed", user["username"])
    if attempts >= OTP_MAX_ATTEMPTS:
        db.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (otp["id"],))
        db.commit()
        session.clear()
        flash("Trop de tentatives. Recommencez la connexion.", "error")
        return redirect(url_for("login"))
    flash(f"Code incorrect. Tentatives restantes : {OTP_MAX_ATTEMPTS - attempts}.", "error")
    return render_template("verify.html", ttl_minutes=OTP_TTL // 60), 401


@app.route("/resend", methods=["POST"])
def resend():
    user = get_pending_user()
    if user is None:
        session.clear()
        return redirect(url_for("login"))
    last = get_db().execute("SELECT created_at FROM otp_codes WHERE user_id = ? "
                            "ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
    if last and time.time() - last["created_at"] < OTP_RESEND_DELAY:
        flash(f"Patientez {OTP_RESEND_DELAY} secondes avant de redemander un code.", "error")
        return redirect(url_for("verify"))
    code = create_otp(user["id"])
    try:
        send_code_by_mail(user["email"], user["username"], code)
        audit("otp_resent", user["username"])
        flash("Un nouveau code a été envoyé.", "info")
    except (OSError, smtplib.SMTPException) as exc:
        app.logger.error("Échec d'envoi du mail : %s", exc)
        flash("Impossible d'envoyer le code.", "error")
    return redirect(url_for("verify"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", username=session["username"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


init_db()

if __name__ == "__main__":
    cert, key = os.environ.get("TLS_CERT"), os.environ.get("TLS_KEY")
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", 5000)),
            ssl_context=(cert, key) if cert and key else None)
